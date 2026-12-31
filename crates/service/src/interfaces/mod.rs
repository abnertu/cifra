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
use std::time::Duration;

use cifra_store::Secret;
use cifra_transport::Transport;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::UnboundedSender;
use zbus::fdo::DBusProxy;
use zbus::message::Header;
use zbus::names::{BusName, UniqueName};
use zbus::object_server::SignalEmitter;
use zbus::wire::Type;
use zbus::{Connection, ObjectPath, OwnedObjectPath, OwnedVariant};
use zeroize::Zeroize;

use collection::Collection;
use item::Item;
use prompt::Prompt;
use service::Service;
use session::Session;

use crate::clients::Clients;
use crate::error::Error;
use crate::guard::GuardedServer;
use crate::keyring::{Attributes, ItemId};
use crate::owner::{Change, Owner};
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

/// Serve each interface.
///
/// An object that exists only as a registered path answers with an error of zbus when it is
/// gone. These interfaces answer for each path, so a client gets the errors of the draft.
pub async fn serve(server: &GuardedServer<'_>, context: Context) -> zbus::Result<()> {
    server.at(path::ROOT, Service(context.clone())).await?;
    for parent in [path::COLLECTIONS, path::ALIASES] {
        let collections = Collection(context.clone());
        // A stopped collection has `Locked` and no `Items`, so `GetAll` gives no part of it.
        server.below(parent, collections, Some("Items")).await?;
    }

    let items = Item(context.clone());
    server
        .below(path::COLLECTIONS, items, Some("Locked"))
        .await?;
    server
        .below(path::SESSIONS, Session(context.clone()), None)
        .await?;

    server.below(path::PROMPTS, Prompt(context), None).await
}

/// The signals of an unlock come in groups of this size, with a pause after each group. libsecret
/// answers each signal with a call, and the bus limits the calls that wait for an answer. Above the
/// limit, a client keeps an empty label.
const BURST: usize = 16;
const PAUSE: Duration = Duration::from_millis(5);

/// Tell the clients to read each of these items again.
pub async fn tell_items(connection: &Connection, items: &[ItemId]) -> zbus::Result<()> {
    for some in items.chunks(BURST) {
        for id in some {
            let parent = path::child(path::COLLECTIONS, &id.collection);
            let emitter = SignalEmitter::new(connection, parent)?;
            Collection::item_changed(&emitter, path::item(id).into()).await?;
        }

        tokio::time::sleep(PAUSE).await;
    }

    Ok(())
}

/// Send the signal of a change. The items of an unlock go to `readable`.
pub async fn emit(
    connection: &Connection,
    change: Change,
    readable: &UnboundedSender<Vec<ItemId>>,
) -> zbus::Result<()> {
    match &change {
        Change::Collection(name) | Change::Served(name) | Change::Stopped(name) => {
            let emitter = SignalEmitter::new(connection, path::ROOT)?;
            let collection = path::child(path::COLLECTIONS, name).into();

            match change {
                Change::Served(_) => Service::collection_created(&emitter, collection).await,
                Change::Stopped(_) => Service::collection_deleted(&emitter, collection).await,
                _ => Service::collection_changed(&emitter, collection).await,
            }
        }
        Change::Unlocked {
            client,
            prompt,
            opened,
        } => {
            let emitter = SignalEmitter::new(connection, path::child(path::PROMPTS, prompt))?;

            prompt::complete(emitter, client.inner().clone().into(), opened.clone()).await
        }
        Change::Readable(items) => {
            // The receiver ends only with the daemon, and then nobody listens.
            let _ = readable.send(items.clone());

            Ok(())
        }
        Change::Created(id) | Change::Changed(id) | Change::Deleted(id) => {
            let parent = path::child(path::COLLECTIONS, &id.collection);
            let emitter = SignalEmitter::new(connection, parent)?;
            let item = path::item(id).into();

            match change {
                Change::Created(_) => Collection::item_created(&emitter, item).await,
                Change::Deleted(_) => Collection::item_deleted(&emitter, item).await,
                _ => Collection::item_changed(&emitter, item).await,
            }
        }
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

        let value = session.open(&secret.parameters, mem::take(&mut secret.value))?;

        Ok(Secret::new(&secret.content_type, value)?)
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
    secret: &Secret,
) -> Result<WireSecret, Error> {
    let mut sealed = transport.seal(secret.value())?;

    Ok(WireSecret {
        session,
        parameters: sealed.parameters,
        value: mem::take(&mut sealed.value),
        content_type: secret.content_type().to_owned(),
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
