use zbus::message::Header;
use zbus::names::BusName;
use zbus::object_server::SignalEmitter;
use zbus::{OwnedObjectPath, Variant, interface};

use super::{Context, caller};
use crate::error::Error;
use crate::path;

/// The prompts of all clients. Each client reaches only its own.
pub struct Prompt(pub Context);

/// Tell the client of a prompt that it ended. An empty list is that of a dismissed prompt.
///
/// Another client can still wait on this path, so only the owner of the prompt hears it.
pub async fn complete(
    emitter: SignalEmitter<'_>,
    client: BusName<'_>,
    opened: Vec<OwnedObjectPath>,
) -> zbus::Result<()> {
    let emitter = emitter.set_destination(client);

    Prompt::completed(&emitter, opened.is_empty(), Variant::from(opened)).await
}

fn no_prompt() -> Error {
    Error::NoSuchObject("the prompt does not exist".to_owned())
}

#[interface(name = "org.freedesktop.Secret.Prompt")]
impl Prompt {
    /// Wait for the unlock of the screen or for `cifra unlock`. The daemon shows no dialog, and the
    /// wait has no time limit. `Completed` comes at the first unlock that opens one of the objects.
    async fn prompt(
        &self,
        window_id: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), Error> {
        let _ = window_id;
        let client = caller(&header)?.to_owned();
        let name = path::name(emitter.path(), path::PROMPTS)
            .ok_or_else(no_prompt)?
            .to_owned();
        // One job looks at the lock and begins the wait, so no unlock passes between the two.
        let exists = self
            .0
            .owner
            .ask(move |owned| Ok(owned.wait_for_unlock(&client, &name)))
            .await?;

        if exists { Ok(()) } else { Err(no_prompt()) }
    }

    /// Dismiss the prompt.
    async fn dismiss(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), Error> {
        let client = caller(&header)?;
        path::name(emitter.path(), path::PROMPTS)
            .and_then(|name| self.0.clients.prompts.remove(client, name))
            .ok_or_else(no_prompt)?;

        Ok(complete(emitter, client.to_owned().into(), Vec::new()).await?)
    }

    /// The prompt ended, and its object is gone. The result holds the objects that are open, with
    /// the paths of `Unlock`.
    #[zbus(signal)]
    async fn completed(
        emitter: &SignalEmitter<'_>,
        dismissed: bool,
        result: Variant<'_>,
    ) -> zbus::Result<()>;
}
