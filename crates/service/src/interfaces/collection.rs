use std::collections::HashMap;

use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{ObjectPath, OwnedObjectPath, OwnedVariant, interface};

use super::{Context, WireSecret, attributes, caller, label};
use crate::error::Error;
use crate::keyring::{self, Attributes, CollectionInfo, NewItem};
use crate::path;

/// The collections, at their own paths and at the paths of their aliases.
pub struct Collection(pub Context);

impl Collection {
    async fn info(&self, emitter: &SignalEmitter<'_>) -> Result<CollectionInfo, Error> {
        let path = emitter.path().to_string();

        self.0
            .owner
            .ask(move |owned| {
                let name = path::parse_collection(owned.keyring(), &path)?;

                owned.keyring().collection(&name)
            })
            .await
    }

    /// The label and the lock, which a stopped collection has too.
    async fn front(&self, emitter: &SignalEmitter<'_>) -> Result<(String, bool), Error> {
        let path = emitter.path().to_string();

        self.0
            .owner
            .ask(move |owned| {
                let name = path::parse_collection(owned.keyring(), &path)?;

                owned.keyring().front(&name)
            })
            .await
    }
}

#[interface(name = "org.freedesktop.Secret.Collection")]
impl Collection {
    /// Always answer `NotSupported`.
    #[zbus(out_args("prompt"))]
    async fn delete(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<OwnedObjectPath, Error> {
        self.info(&emitter).await?;

        Err(Error::not_supported("the end of a collection"))
    }

    /// Find the items of this collection that have each of the attributes. The newest one comes first.
    #[zbus(out_args("results"))]
    async fn search_items(
        &self,
        attributes: Attributes,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<Vec<OwnedObjectPath>, Error> {
        let path = emitter.path().to_string();
        let found = self
            .0
            .owner
            .ask(move |owned| {
                let name = path::parse_collection(owned.keyring(), &path)?;

                owned.keyring().search(&name, &attributes)
            })
            .await?;

        Ok(found.iter().map(|item| path::item(&item.id)).collect())
    }

    /// Store a secret. With `replace`, it takes the place of an item that has exactly the
    /// same attributes.
    ///
    /// The properties `org.freedesktop.Secret.Item.Label` and
    /// `org.freedesktop.Secret.Item.Attributes` describe the item. The daemon ignores each other one.
    #[zbus(out_args("item", "prompt"))]
    async fn create_item(
        &self,
        mut properties: HashMap<String, OwnedVariant>,
        secret: WireSecret,
        replace: bool,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(OwnedObjectPath, OwnedObjectPath), Error> {
        let secret = self.0.open(caller(&header)?, secret)?;
        let label = properties
            .remove("org.freedesktop.Secret.Item.Label")
            .map(label)
            .transpose()?;
        let attributes = properties
            .remove("org.freedesktop.Secret.Item.Attributes")
            .map(attributes)
            .transpose()?;
        let item = NewItem {
            meta: keyring::meta(&label.unwrap_or_default(), &attributes.unwrap_or_default())?,
            secret,
        };
        let path = emitter.path().to_string();
        let id = self
            .0
            .owner
            .ask(move |owned| {
                let name = path::parse_collection(owned.keyring(), &path)?;

                owned.store(&name, item, replace)
            })
            .await?;

        Ok((path::item(&id), path::none()))
    }

    /// The paths of the items, the oldest first.
    #[zbus(property(emits_changed_signal = "false"))]
    async fn items(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<Vec<OwnedObjectPath>, Error> {
        Ok(self
            .info(&emitter)
            .await?
            .items
            .iter()
            .map(path::item)
            .collect())
    }

    /// The label that a program shows.
    #[zbus(property)]
    async fn label(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<String, Error> {
        Ok(self.front(&emitter).await?.0)
    }

    #[zbus(property)]
    async fn set_label(
        &self,
        label: String,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), Error> {
        let path = emitter.path().to_string();

        self.0
            .owner
            .ask(move |owned| {
                let name = path::parse_collection(owned.keyring(), &path)?;

                owned.rename(&name, label)
            })
            .await
    }

    /// Whether the collection refuses its secrets and each change.
    #[zbus(property(emits_changed_signal = "false"))]
    async fn locked(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<bool, Error> {
        Ok(self.front(&emitter).await?.1)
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

    /// The collection has a new item.
    #[zbus(signal)]
    pub async fn item_created(
        emitter: &SignalEmitter<'_>,
        item: ObjectPath<'_>,
    ) -> zbus::Result<()>;

    /// An item was deleted.
    #[zbus(signal)]
    pub async fn item_deleted(
        emitter: &SignalEmitter<'_>,
        item: ObjectPath<'_>,
    ) -> zbus::Result<()>;

    /// The label, the attributes or the secret of an item changed. An unlock sends it for each item,
    /// because a client can read the label again.
    #[zbus(signal)]
    pub async fn item_changed(
        emitter: &SignalEmitter<'_>,
        item: ObjectPath<'_>,
    ) -> zbus::Result<()>;
}
