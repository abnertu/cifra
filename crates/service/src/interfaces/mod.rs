//! The five D-Bus interfaces, chapter 13 of the draft.
//!
//! Each interface serves all of its objects. A call names its object with its path, and
//! the keyring or the table of the client decides whether that object exists.

mod collection;
mod item;
mod prompt;
mod service;
mod session;

use std::mem;
use std::sync::Arc;

use operculum_transport::Transport;
use serde::{Deserialize, Serialize};
use zbus::fdo::DBusProxy;
use zbus::message::Header;
use zbus::names::{BusName, UniqueName};
use zbus::wire::Type;
use zbus::{ObjectPath, OwnedObjectPath, OwnedVariant};
use zeroize::Zeroize;

pub use collection::Collection;
pub use item::Item;
pub use prompt::Prompt;
pub use service::Service;
pub use session::Session;

use crate::clients::Clients;
use crate::error::Error;
use crate::keyring::{Attributes, Secret};
use crate::owner::Owner;
use crate::path;

/// The `Secret` struct of the draft. The memory loses its value when the struct goes. It has
/// no `Debug`, because the algorithm `plain` hides nothing.
#[derive(Serialize, Deserialize, Type)]
pub struct WireSecret {
    /// The session that encodes the secret.
    pub session: OwnedObjectPath,
    /// The parameters of the algorithm for this secret, such as the IV.
    pub parameters: Vec<u8>,
    /// The secret, encrypted unless the algorithm is `plain`.
    pub value: Vec<u8>,
    /// The type of the content, such as `text/plain`.
    pub content_type: String,
}

impl Drop for WireSecret {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// What each interface works with.
#[derive(Clone)]
pub struct Context {
    /// The way to the keyring.
    pub owner: Owner,
    /// The sessions and the prompts.
    pub clients: Arc<Clients>,
    /// The bus, which knows the clients that are still there.
    pub bus: DBusProxy<'static>,
}

impl Context {
    /// The algorithm of a session of `client`.
    fn session(
        &self,
        client: &UniqueName<'_>,
        session: &ObjectPath<'_>,
    ) -> Result<Arc<Transport>, Error> {
        path::name(session, path::SESSIONS)
            .and_then(|name| self.clients.sessions.get(client, name))
            .ok_or_else(no_session)
    }

    /// Decode a secret that `client` sent.
    fn open(&self, client: &UniqueName<'_>, mut secret: WireSecret) -> Result<Secret, Error> {
        let session = self.session(client, &secret.session)?;

        Ok(Secret {
            value: session.open(&secret.parameters, mem::take(&mut secret.value))?,
            content_type: mem::take(&mut secret.content_type),
        })
    }

    /// Forget a client that left before its new session or prompt was in the table. The
    /// signal of its end came too early to remove that entry.
    async fn forget_if_gone(&self, client: &UniqueName<'_>) -> Result<(), Error> {
        let there = self
            .bus
            .name_has_owner(BusName::Unique(client.as_ref()))
            .await;
        if !matches!(there, Ok(true)) {
            self.clients.forget(client);
        }

        Ok(there.map(|_| ())?)
    }
}

/// Encode a secret for the client of `session`.
fn seal(
    transport: &Transport,
    session: OwnedObjectPath,
    secret: Secret,
) -> Result<WireSecret, Error> {
    let mut sealed = transport.seal(&secret.value)?;

    Ok(WireSecret {
        session,
        parameters: sealed.parameters,
        value: mem::take(&mut sealed.value),
        content_type: secret.content_type,
    })
}

/// The client that sent a call. The bus writes this field, so no client can take the name of another.
fn caller<'header>(header: &'header Header<'_>) -> Result<&'header UniqueName<'header>, Error> {
    header
        .sender()
        .ok_or_else(|| Error::fault("the bus named no sender"))
}

fn no_session() -> Error {
    Error::NoSession("the session does not exist".to_owned())
}

/// The value of a property that a client gives for a new object.
fn label(value: OwnedVariant) -> Result<String, Error> {
    String::try_from(value).map_err(|_| Error::invalid("a label is a string"))
}

/// The attributes that a client gives for a new object.
fn attributes(value: OwnedVariant) -> Result<Attributes, Error> {
    Attributes::try_from(value).map_err(|_| Error::invalid("attributes are a map of strings"))
}
