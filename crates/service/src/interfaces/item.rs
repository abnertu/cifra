use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{OwnedObjectPath, interface};

use super::{Context, WireSecret, caller, seal};
use crate::error::Error;
use crate::keyring::{Attributes, Edit, ItemInfo};
use crate::path;

/// The items of all collections.
pub struct Item(pub Context);

impl Item {
    async fn info(&self, emitter: &SignalEmitter<'_>) -> Result<ItemInfo, Error> {
        let id = path::parse_item(emitter.path())?;

        self.0
            .owner
            .ask(move |owned| owned.keyring().item(&id))
            .await
    }

    async fn edit(&self, emitter: &SignalEmitter<'_>, edit: Edit) -> Result<(), Error> {
        let id = path::parse_item(emitter.path())?;

        self.0.owner.ask(move |owned| owned.edit(id, edit)).await
    }
}

#[interface(name = "org.freedesktop.Secret.Item")]
impl Item {
    /// Delete the item. This needs no prompt, so the answer is `/`.
    #[zbus(out_args("prompt"))]
    async fn delete(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<OwnedObjectPath, Error> {
        let id = path::parse_item(emitter.path())?;
        self.0.owner.ask(move |owned| owned.delete(id)).await?;

        Ok(path::none())
    }

    /// Return the secret, encoded for the session.
    #[zbus(out_args("secret"))]
    async fn get_secret(
        &self,
        session: OwnedObjectPath,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(WireSecret,), Error> {
        let transport = self.0.session(caller(&header)?, &session)?;
        let id = path::parse_item(emitter.path())?;
        let secret = self
            .0
            .owner
            .ask(move |owned| owned.keyring().secret(&id))
            .await?;

        Ok((seal(&transport, session, &secret)?,))
    }

    /// Replace the secret.
    async fn set_secret(
        &self,
        secret: WireSecret,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), Error> {
        let secret = self.0.open(caller(&header)?, secret)?;

        self.edit(&emitter, Edit::Secret(secret)).await
    }

    /// Whether the collection of the item is locked.
    #[zbus(property(emits_changed_signal = "false"))]
    async fn locked(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<bool, Error> {
        Ok(self.info(&emitter).await?.locked)
    }

    /// The names and values that find the item. They are not secret.
    #[zbus(property)]
    async fn attributes(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<Attributes, Error> {
        let info = self.info(&emitter).await?;

        Ok(info
            .meta
            .attributes()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect())
    }

    #[zbus(property)]
    async fn set_attributes(
        &self,
        attributes: Attributes,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), Error> {
        self.edit(&emitter, Edit::Attributes(attributes)).await
    }

    /// The label that a program shows.
    #[zbus(property)]
    async fn label(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<String, Error> {
        Ok(self.info(&emitter).await?.meta.label().to_owned())
    }

    #[zbus(property)]
    async fn set_label(
        &self,
        label: String,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), Error> {
        self.edit(&emitter, Edit::Label(label)).await
    }

    /// The time of the creation, in seconds since 1970.
    #[zbus(property(emits_changed_signal = "const"))]
    async fn created(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<u64, Error> {
        Ok(self.info(&emitter).await?.created)
    }

    /// The time of the last change, in seconds since 1970.
    #[zbus(property(emits_changed_signal = "false"))]
    async fn modified(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<u64, Error> {
        Ok(self.info(&emitter).await?.modified)
    }
}
