use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{OwnedObjectPath, Variant, interface};

use super::{Context, caller};
use crate::error::Error;
use crate::path;

/// The prompts of all clients. Each client reaches only its own.
pub struct Prompt(pub Context);

impl Prompt {
    /// End the prompt as if the user cancelled it.
    async fn complete(
        &self,
        header: &Header<'_>,
        emitter: &SignalEmitter<'_>,
    ) -> Result<(), Error> {
        let client = caller(header)?;
        path::name(emitter.path(), path::PROMPTS)
            .and_then(|name| self.0.clients.prompts.remove(client, name))
            .ok_or_else(|| Error::NoSuchObject("the prompt does not exist".to_owned()))?;
        // Each prompt is one of `Unlock`, whose result is the list of the opened objects.
        let opened = Vec::<OwnedObjectPath>::new();

        Ok(Self::completed(emitter, true, Variant::from(opened)).await?)
    }
}

#[interface(name = "org.freedesktop.Secret.Prompt")]
impl Prompt {
    /// Complete the prompt as dismissed, because the daemon cannot ask the user yet.
    async fn prompt(
        &self,
        window_id: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), Error> {
        let _ = window_id;

        self.complete(&header, &emitter).await
    }

    /// Dismiss the prompt.
    async fn dismiss(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), Error> {
        self.complete(&header, &emitter).await
    }

    /// The prompt ended, and its object is gone. The result holds the objects that it opened.
    #[zbus(signal)]
    async fn completed(
        emitter: &SignalEmitter<'_>,
        dismissed: bool,
        result: Variant<'_>,
    ) -> zbus::Result<()>;
}
