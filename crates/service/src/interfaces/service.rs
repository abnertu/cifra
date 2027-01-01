use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use cifra_transport::{DH, PLAIN, Transport};
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{ObjectPath, OwnedObjectPath, OwnedVariant, Variant, interface};

use super::{Context, WireSecret, caller, label, seal};
use crate::clients::Wait;
use crate::error::Error;
use crate::keyring::{Attributes, Refusal};
use crate::path;

/// The object that manages the sessions and the collections.
pub struct Service(pub Context);

#[interface(name = "org.freedesktop.Secret.Service")]
impl Service {
    /// Open a session, which encodes the secrets on the bus. It ends with its client.
    ///
    /// The algorithm `plain` takes and returns an empty string. The algorithm
    /// `dh-ietf1024-sha256-aes128-cbc-pkcs7` takes and returns a public key as bytes.
    ///
    /// A client can have 4096 open sessions. A further one gets `LimitsExceeded`.
    #[zbus(out_args("output", "result"))]
    async fn open_session(
        &self,
        algorithm: &str,
        input: Variant<'_>,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(OwnedVariant, OwnedObjectPath), Error> {
        let client = caller(&header)?;
        let (transport, output) = match algorithm {
            PLAIN => (Transport::Plain, Variant::from("")),
            DH => {
                let key = Vec::<u8>::try_from(input)
                    .map_err(|_| Error::invalid("a public key is an array of bytes"))?;
                let (transport, public) = Transport::agree(&key)?;

                (transport, Variant::from(public))
            }
            _ => return Err(Error::not_supported("this algorithm")),
        };

        let output = output.try_into_owned()?;
        let session = self.0.clients.sessions.add(client, transport.into())?;
        self.0.forget_if_gone(client).await?;

        Ok((output, path::child(path::SESSIONS, &session)))
    }

    /// Return the collection that has the alias, and set the given properties on it.
    ///
    /// The daemon cannot create another collection yet, and then answers `NotSupported`.
    #[zbus(out_args("collection", "prompt"))]
    async fn create_collection(
        &self,
        mut properties: HashMap<String, OwnedVariant>,
        alias: String,
    ) -> Result<(OwnedObjectPath, OwnedObjectPath), Error> {
        let new_label = properties
            .remove("org.freedesktop.Secret.Collection.Label")
            .map(label)
            .transpose()?;
        let found = self
            .0
            .owner
            .ask(move |owned| {
                let Some(collection) = owned.keyring().alias(&alias)? else {
                    return Ok(None);
                };

                // The alias of a stopped collection has an answer, and the collection has none.
                owned.keyring().collection(&collection)?;
                if let Some(label) = new_label {
                    owned.rename(&collection, label)?;
                }

                Ok(Some(collection))
            })
            .await?;
        let collection = found.ok_or_else(|| Error::not_supported("a new collection"))?;

        Ok((path::child(path::COLLECTIONS, &collection), path::none()))
    }

    /// Find the items of all collections that have each of the attributes. The newest one comes first.
    ///
    /// While a file of the store has a fault, the answer is `IOError` and no empty list. A client
    /// would otherwise take the fault for a new keyring.
    #[zbus(out_args("unlocked", "locked"))]
    async fn search_items(
        &self,
        attributes: Attributes,
    ) -> Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>), Error> {
        self.0
            .owner
            .ask(move |owned| {
                let keyring = owned.keyring();
                keyring.ready()?;
                let (mut unlocked, mut locked) = (Vec::new(), Vec::new());
                for collection in keyring.collections() {
                    let found = keyring.search(&collection, &attributes)?;
                    let list = if keyring.collection(&collection)?.locked {
                        &mut locked
                    } else {
                        &mut unlocked
                    };
                    list.extend(found);
                }

                Ok([unlocked, locked]
                    .map(|mut list| {
                        list.sort_by_key(|item| Reverse(item.modified));

                        list.iter().map(|item| path::item(&item.id)).collect()
                    })
                    .into())
            })
            .await
    }

    /// Return the objects that are open. A prompt covers the others.
    ///
    /// The answer leaves out a path without an object. A stopped collection gives a prompt for each
    /// path below it. The prompt names each path only once. A client can have 4096 open prompts, and a
    /// further one gets `LimitsExceeded`.
    #[zbus(out_args("unlocked", "prompt"))]
    async fn unlock(
        &self,
        objects: Vec<OwnedObjectPath>,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(Vec<OwnedObjectPath>, OwnedObjectPath), Error> {
        let client = caller(&header)?;
        let (locked, unlocked): (Vec<_>, Vec<_>) = self
            .0
            .owner
            .ask(move |owned| {
                let known = objects.into_iter().filter_map(|object| {
                    let locked = owned.is_locked(&object).ok()?;

                    Some((object, locked))
                });

                Ok(known.partition(|(_, locked)| *locked))
            })
            .await?;
        let paths = |found: Vec<_>| found.into_iter().map(|(object, _)| object).collect();
        let (mut locked, unlocked): (Vec<OwnedObjectPath>, _) = (paths(locked), paths(unlocked));
        // A prompt can live for hours, so it keeps each path only once.
        let mut seen = HashSet::new();
        locked.retain(|object| seen.insert(object.clone()));
        if locked.is_empty() {
            return Ok((unlocked, path::none()));
        }

        let prompt = self.0.clients.prompts.add(
            client,
            Wait {
                objects: locked,
                is_asked: false,
            },
        )?;
        self.0.forget_if_gone(client).await?;

        Ok((unlocked, path::child(path::PROMPTS, &prompt)))
    }

    /// Lock the collections, or the collections of the items. No lock needs a prompt.
    ///
    /// The collection `session` stays open. The answer leaves it out, and also a path
    /// without an object.
    #[zbus(out_args("locked", "prompt"))]
    async fn lock(
        &self,
        objects: Vec<OwnedObjectPath>,
    ) -> Result<(Vec<OwnedObjectPath>, OwnedObjectPath), Error> {
        let locked = self
            .0
            .owner
            .ask(move |owned| {
                let mut locked = Vec::new();
                for object in objects {
                    let result = owned
                        .collection_of(&object)
                        .and_then(|collection| owned.lock(&collection));
                    if result == Ok(true) {
                        locked.push(object);
                    }
                }

                Ok(locked)
            })
            .await?;

        Ok((locked, path::none()))
    }

    /// Return the secrets of several items, encoded for the session.
    ///
    /// The answer leaves out a locked item, and also a path without an item. While a file of the
    /// store has a fault, the answer is `IOError`.
    #[zbus(out_args("secrets"))]
    async fn get_secrets(
        &self,
        items: Vec<OwnedObjectPath>,
        session: OwnedObjectPath,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<HashMap<OwnedObjectPath, WireSecret>, Error> {
        let transport = self.0.session(caller(&header)?, &session)?;
        let found: Vec<_> = self
            .0
            .owner
            .ask(move |owned| {
                let keyring = owned.keyring();
                keyring.ready()?;
                let mut secrets = Vec::new();
                for item in items {
                    match path::parse_item(&item).and_then(|id| keyring.secret(&id)) {
                        Ok(secret) => secrets.push((item, secret)),
                        Err(Refusal::IsLocked | Refusal::NoSuchObject) => {}
                        // A lost secret must not look like a missing item.
                        Err(refusal) => return Err(refusal),
                    }
                }

                Ok(secrets)
            })
            .await?;

        found
            .into_iter()
            .map(|(item, secret)| Ok((item, seal(&transport, session.clone(), &secret)?)))
            .collect()
    }

    /// Return the collection with the alias, or `/` when no collection has it. A collection whose file
    /// has a fault keeps its alias.
    #[zbus(out_args("collection"))]
    async fn read_alias(&self, name: String) -> Result<OwnedObjectPath, Error> {
        let collection = self
            .0
            .owner
            .ask(move |owned| owned.keyring().alias(&name))
            .await?;

        Ok(collection.map_or_else(path::none, |name| path::child(path::COLLECTIONS, &name)))
    }

    /// Always answer `NotSupported`. The alias `default` belongs to the collection `login`, and
    /// the alias `session` to the collection `session`.
    #[expect(clippy::unused_self, reason = "zbus calls each method on its object")]
    fn set_alias(&self, name: &str, collection: ObjectPath<'_>) -> Result<(), Error> {
        let _ = (name, collection);

        Err(Error::not_supported("a change of an alias"))
    }

    /// The paths of the collections. One whose file has a fault is not among them.
    #[zbus(property(emits_changed_signal = "false"))]
    async fn collections(&self) -> Result<Vec<OwnedObjectPath>, Error> {
        let names = self
            .0
            .owner
            .ask(|owned| Ok(owned.keyring().collections()))
            .await?;

        Ok(names
            .iter()
            .map(|name| path::child(path::COLLECTIONS, name))
            .collect())
    }

    /// The daemon serves a collection again whose file had a fault. It creates none yet.
    #[zbus(signal)]
    pub async fn collection_created(
        emitter: &SignalEmitter<'_>,
        collection: ObjectPath<'_>,
    ) -> zbus::Result<()>;

    /// The daemon stopped a collection, because its file has a fault. It deletes none yet.
    #[zbus(signal)]
    pub async fn collection_deleted(
        emitter: &SignalEmitter<'_>,
        collection: ObjectPath<'_>,
    ) -> zbus::Result<()>;

    /// The label or the lock of a collection changed.
    #[zbus(signal)]
    pub async fn collection_changed(
        emitter: &SignalEmitter<'_>,
        collection: ObjectPath<'_>,
    ) -> zbus::Result<()>;
}
