//! The durable keyring against the one in memory, and what a client hears of a failed write.
//!
//! The file system is the model of the crate `store`, which can fail each call.

#[cfg(test)]
#[path = "../../store/tests/support/fault_fs.rs"]
mod fault_fs;

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;
    use std::{env, fs, process, thread};

    use cifra_crypto::{Cost, Guarded, SecretBytes};
    use cifra_service::keyring::{
        Applied, Attributes, Edit, ItemId, Keyring, NewItem, Refusal, Stored,
    };
    use cifra_service::{DurableKeyring, MemoryKeyring, WireSecret};
    use cifra_store::{Meta, Secret, Store};
    use futures_util::StreamExt;
    use rustix::io::Errno;
    use zbus::connection::Builder;
    use zbus::proxy::{self, CacheProperties};
    use zbus::{Connection, OwnedObjectPath, OwnedVariant, Proxy, Variant};

    use crate::fault_fs::{Fault, FaultFs};

    const LOGIN: &str = "login";

    fn password() -> Guarded {
        Guarded::fill(9, |bytes| {
            bytes.copy_from_slice(b"synthetic");

            Ok::<_, cifra_crypto::Fault>(9)
        })
        .unwrap()
    }

    fn new_store() -> FaultFs {
        let directory = FaultFs::default();
        let store = Store::on(directory.clone()).hold().unwrap();
        store.fill(&password(), Cost::FLOOR, 1).unwrap();

        directory
    }

    fn open(keyring: &mut DurableKeyring, directory: &FaultFs) {
        let unlocked = Store::on(directory.clone()).unlock(&password());
        keyring.open(unlocked).unwrap();
    }

    fn keyring(directory: &FaultFs) -> DurableKeyring {
        DurableKeyring::with_clock(Store::on(directory.clone()).hold().unwrap(), time)
    }

    /// The clock of both keyrings. The newest item of a search comes first, so a second that
    /// passes between the two would be a difference.
    static TIME: AtomicU64 = AtomicU64::new(1);

    fn time() -> u64 {
        TIME.load(Ordering::Relaxed)
    }

    /// Numbers that depend on the seed alone (xorshift).
    struct Random(u64);

    impl Random {
        fn below(&mut self, end: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;

            usize::try_from(self.0 >> 16).unwrap() % end
        }

        /// Up to `most` pairs from a few names and values, so that items share them.
        fn attributes(&mut self, most: usize) -> Attributes {
            (0..self.below(most + 1))
                .map(|_| {
                    let name = ["one", "two", "three"][self.below(3)];

                    (name.to_owned(), self.below(2).to_string())
                })
                .collect()
        }

        fn text(&mut self) -> String {
            format!("synthetic {}", self.below(1000))
        }

        /// Two equal values, because no secret has a copy.
        fn twice<T>(&mut self, make: impl Fn(&mut Self) -> T) -> [T; 2] {
            let mut same = Self(self.0);

            [make(&mut same), make(self)]
        }

        fn item(&mut self) -> NewItem {
            let (label, attributes) = (self.text(), self.attributes(3));
            let pairs = attributes
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()));

            NewItem {
                meta: Meta::new(&label, pairs).unwrap(),
                secret: self.secret(),
            }
        }

        fn secret(&mut self) -> Secret {
            Secret::new(&self.text(), SecretBytes::new(self.text().into())).unwrap()
        }

        fn edit(&mut self) -> Edit {
            match self.below(3) {
                0 => Edit::Label(self.text()),
                1 => Edit::Attributes(self.attributes(3)),
                _ => Edit::Secret(self.secret()),
            }
        }
    }

    /// An item as a client reads it.
    #[derive(Debug, PartialEq)]
    struct Content {
        label: String,
        attributes: Vec<(String, String)>,
        kind: String,
        value: Vec<u8>,
    }

    fn contents(keyring: &dyn Keyring) -> (String, Vec<Content>) {
        let login = keyring.collection(LOGIN).unwrap();
        let items = login
            .items
            .iter()
            .map(|id| {
                let meta = keyring.item(id).unwrap().meta;
                let secret = keyring.secret(id).unwrap();

                Content {
                    label: meta.label().to_owned(),
                    attributes: meta
                        .attributes()
                        .map(|(name, value)| (name.to_owned(), value.to_owned()))
                        .collect(),
                    kind: secret.content_type().to_owned(),
                    value: secret.value().expose().to_vec(),
                }
            })
            .collect();

        (login.label, items)
    }

    /// The places of the found items in the collection. The names of the two keyrings differ.
    fn search(keyring: &dyn Keyring, attributes: &Attributes) -> Vec<usize> {
        let items = keyring.collection(LOGIN).unwrap().items;

        keyring
            .search(LOGIN, attributes)
            .unwrap()
            .iter()
            .map(|found| items.iter().position(|id| *id == found.id).unwrap())
            .collect()
    }

    /// The kind of an answer.
    fn kind<T>(result: Result<Applied<T>, Refusal>, name: impl Fn(T) -> &'static str) -> String {
        match result {
            Ok(applied) => {
                assert!(applied.durable);

                name(applied.value).to_owned()
            }
            Err(refusal) => format!("{refusal:?}"),
        }
    }

    /// Make one random change in both keyrings, and return both answers.
    fn change(
        random: &mut Random,
        durable: &mut DurableKeyring,
        memory: &mut MemoryKeyring,
    ) -> [String; 2] {
        let ids =
            [&*durable as &dyn Keyring, memory].map(|keyring| keyring.collection(LOGIN).unwrap());
        // One place behind the end is an item that does not exist.
        let place = random.below(ids[0].items.len() + 1);
        let [ours, theirs] = ids.map(|collection| {
            collection
                .items
                .get(place)
                .cloned()
                .unwrap_or_else(|| ItemId {
                    collection: LOGIN.to_owned(),
                    name: "none".to_owned(),
                })
        });
        match random.below(18) {
            0..=6 => {
                let replace = random.below(2) == 0;
                let stored = |stored| match stored {
                    Stored::Created(_) => "created",
                    Stored::Replaced(_) => "replaced",
                };
                let [one, other] = random.twice(Random::item);

                [
                    kind(durable.store(LOGIN, one, replace), stored),
                    kind(memory.store(LOGIN, other, replace), stored),
                ]
            }
            7..=11 => {
                let [one, other] = random.twice(Random::edit);

                [
                    kind(durable.edit(&ours, one), |()| "edited"),
                    kind(memory.edit(&theirs, other), |()| "edited"),
                ]
            }
            12..=16 => [
                kind(durable.delete(&ours), |()| "deleted"),
                kind(memory.delete(&theirs), |()| "deleted"),
            ],
            _ => {
                let label = random.text();

                [
                    kind(durable.rename(LOGIN, label.clone()), |()| "renamed"),
                    kind(memory.rename(LOGIN, label), |()| "renamed"),
                ]
            }
        }
    }

    #[test]
    fn the_durable_keyring_does_what_the_one_in_memory_does() {
        let seed = env::var("MODEL_SEED").map_or(20_261_231, |seed| seed.parse().unwrap());
        // A failure prints the seed, and `MODEL_SEED` runs another one.
        let mut random = Random(seed);
        let directory = new_store();
        let mut durable = keyring(&directory);
        open(&mut durable, &directory);
        let mut memory = MemoryKeyring::with_clock(time);

        for call in 0..2000 {
            let queries = [0, 1, 2, 3].map(|most| random.attributes(most));
            let act = random.below(20);
            if act > 1 {
                // Some changes share a second.
                TIME.fetch_add(u64::from(random.below(3) == 0), Ordering::Relaxed);
                let [ours, theirs] = change(&mut random, &mut durable, &mut memory);
                assert_eq!(ours, theirs, "MODEL_SEED={seed}, call {call}");
            } else {
                if act == 0 {
                    assert_eq!(durable.lock(LOGIN), Ok(true));
                } else {
                    drop(durable);
                    durable = keyring(&directory);
                }

                let locked = durable.collection(LOGIN).unwrap();
                assert!(locked.locked);
                assert_eq!(
                    locked.items.len(),
                    memory.collection(LOGIN).unwrap().items.len()
                );
                for query in &queries {
                    assert_eq!(
                        search(&durable, query),
                        search(&memory, query),
                        "MODEL_SEED={seed}, call {call}, locked: {query:?}"
                    );
                }

                open(&mut durable, &directory);
            }

            assert_eq!(
                contents(&durable),
                contents(&memory),
                "MODEL_SEED={seed}, call {call}"
            );
            for query in &queries {
                assert_eq!(
                    search(&durable, query),
                    search(&memory, query),
                    "MODEL_SEED={seed}, call {call}: {query:?}"
                );
            }
        }
    }

    /// A bus of its own, which ends with the value.
    struct Bus {
        directory: PathBuf,
        daemon: Child,
    }

    impl Bus {
        fn start() -> Self {
            let directory = env::temp_dir().join(format!("cifra-service-{}", process::id()));
            fs::create_dir(&directory).unwrap();
            let config = directory.join("bus.conf");
            let socket = directory.join("bus");
            fs::write(
                &config,
                format!(
                    "<busconfig><type>session</type><listen>unix:path={}</listen>\
                     <policy context=\"default\"><allow send_destination=\"*\"/>\
                     <allow receive_sender=\"*\"/>\
                     <allow own=\"*\"/></policy></busconfig>",
                    socket.display()
                ),
            )
            .unwrap();
            // A killed test drops nothing, so the kernel ends the bus with it.
            let daemon = Command::new("setpriv")
                .args(["--pdeathsig", "KILL", "dbus-daemon", "--nofork"])
                .arg(format!("--config-file={}", config.display()))
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let bus = Self { directory, daemon };
            for _ in 0..500 {
                if socket.exists() {
                    return bus;
                }

                thread::sleep(Duration::from_millis(10));
            }

            panic!("the bus did not start");
        }

        async fn connect(&self) -> Connection {
            let address = format!("unix:path={}", self.directory.join("bus").display());

            let connection = Builder::address(address.as_str())
                .method_timeout(Duration::from_secs(10))
                .build();

            // The limit of the calls does not hold for the first one, which `build` makes.
            tokio::time::timeout(Duration::from_secs(10), connection)
                .await
                .expect("the bus gave no answer")
                .unwrap()
        }
    }

    impl Drop for Bus {
        fn drop(&mut self) {
            let _ = self.daemon.kill();
            let _ = self.daemon.wait();
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    async fn create(login: &Proxy<'_>, session: &OwnedObjectPath, label: &str) -> zbus::Result<()> {
        let properties: HashMap<&str, Variant<'_>> =
            HashMap::from([("org.freedesktop.Secret.Item.Label", Variant::from(label))]);
        let secret = WireSecret {
            session: session.clone(),
            parameters: Vec::new(),
            value: b"synthetic".to_vec(),
            content_type: String::new(),
        };
        let _: (OwnedObjectPath, OwnedObjectPath) = login
            .call("CreateItem", &(properties, secret, false))
            .await?;

        Ok(())
    }

    async fn count(login: &Proxy<'_>) -> usize {
        login
            .get_property::<Vec<OwnedObjectPath>>("Items")
            .await
            .unwrap()
            .len()
    }

    #[tokio::test]
    async fn the_answer_waits_for_the_sync() {
        let bus = Bus::start();
        let service = bus.connect().await;
        let (_tasks, control) = cifra_service::serve(&service).await.unwrap();
        let directory = new_store();
        let mut durable = keyring(&directory);
        open(&mut durable, &directory);
        control.set_keyring(durable).await;

        let client = bus.connect().await;
        let name = service.unique_name().unwrap().to_owned();
        let proxy = async |path: String, interface: &'static str| {
            let builder: proxy::Builder<'_, Proxy<'_>> = proxy::Builder::new(&client);

            builder
                .destination(name.clone())
                .path(path)
                .interface(interface)
                .cache_properties(CacheProperties::No)
                .build()
                .await
                .unwrap()
        };
        let root = "/org/freedesktop/secrets";
        let (_, session): (OwnedVariant, OwnedObjectPath) =
            proxy(root.to_owned(), "org.freedesktop.Secret.Service")
                .await
                .call("OpenSession", &("plain", Variant::from("")))
                .await
                .unwrap();
        let login = proxy(
            format!("{root}/collection/login"),
            "org.freedesktop.Secret.Collection",
        )
        .await;
        let mut created = login.receive_signal("ItemCreated").await.unwrap();

        // The rename of the older file fails first, and only the second one refuses the change.
        directory.arm(Some(Fault::Each("rename", Errno::NOSPC)));
        let error = create(&login, &session, "lost").await.unwrap_err();
        assert!(error.to_string().contains("no space"), "{error}");
        assert_eq!(count(&login).await, 0);

        directory.arm(Some(Fault::Next("sync directory", Errno::IO)));
        let error = create(&login, &session, "kept").await.unwrap_err();
        assert!(error.to_string().contains("not durable"), "{error}");
        assert_eq!(count(&login).await, 1);

        // The bus keeps the order, so the first signal tells whether the lost item sent one.
        let signal = tokio::time::timeout(Duration::from_secs(10), created.next())
            .await
            .unwrap()
            .unwrap();
        let path: OwnedObjectPath = signal.body().deserialize().unwrap();
        let item = proxy(path.to_string(), "org.freedesktop.Secret.Item").await;
        assert_eq!(item.get_property::<String>("Label").await.unwrap(), "kept");
    }
}
