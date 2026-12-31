//! Each write of the store, stopped before each call and failed at each call.
//!
//! `docs/durability.md` holds the rules. The file system is the model in `support/fault_fs.rs`.

#[cfg(test)]
#[path = "support/fault_fs.rs"]
mod fault_fs;

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{BTreeSet, HashMap};

    use cifra_crypto::{Cost, Guarded, SecretBytes};
    use cifra_store::{
        Collection, CollectionFile, Error, FileState, KeyFile, Meta, Reason, Secret, Store,
        Unlocked,
    };
    use rustix::io::Errno;

    use crate::fault_fs::{Fault, FaultFs, Files};

    const TIME: u64 = 1_767_225_600;
    const LOGIN: &str = "login.collection";

    fn password(text: &str) -> Guarded {
        Guarded::fill(text.len(), |bytes| {
            bytes.copy_from_slice(text.as_bytes());

            Ok::<_, cifra_crypto::Fault>(text.len())
        })
        .unwrap()
    }

    fn meta(label: &str) -> Meta {
        Meta::new(label, [("name", label)]).unwrap()
    }

    fn secret(value: &str) -> Secret {
        Secret::new("text/plain", SecretBytes::new(value.into())).unwrap()
    }

    /// The label of a collection, and the label and the secret of each item.
    type Content = (String, Vec<(u64, String, Vec<u8>)>);

    fn content(collection: &Collection) -> Content {
        let items = collection
            .items()
            .map(|item| {
                (
                    item.id,
                    collection.meta(item.id).unwrap().label().to_owned(),
                    collection
                        .secret(item.id)
                        .unwrap()
                        .value()
                        .expose()
                        .to_vec(),
                )
            })
            .collect();

        (collection.label().to_owned(), items)
    }

    /// A directory with a store of two items, and its open key file.
    fn new_store() -> (Files, Unlocked) {
        let directory = FaultFs::default();
        let store = Store::on(directory.clone());
        store.fill(&password("one"), Cost::FLOOR, TIME).unwrap();
        let unlocked = store.unlock(&password("one")).unwrap();
        let mut login = store.collection("login", &unlocked).unwrap();
        for name in ["first", "second"] {
            login.insert(&meta(name), &secret(name), TIME).unwrap();
        }

        store.write_collection(&mut login).unwrap();

        (directory.files(), unlocked)
    }

    /// The content of `login`, without a password hash.
    fn read_login(files: &Files, unlocked: &Unlocked) -> Content {
        let store = Store::on(FaultFs::with(files));

        content(&store.collection("login", unlocked).unwrap())
    }

    /// Whether a password opens the store. Each pair of a file and a password costs one hash.
    #[derive(Default)]
    struct Passwords(RefCell<HashMap<(Vec<u8>, String), bool>>);

    impl Passwords {
        fn opens(&self, files: &Files, text: &str) -> bool {
            let chosen = ["keys", "keys.copy"]
                .iter()
                .find_map(|name| KeyFile::parse(files.get(*name)?).ok())
                .unwrap_or_else(|| panic!("no usable key file in {:?}", files.keys()));

            *self
                .0
                .borrow_mut()
                .entry((chosen.bytes().to_vec(), text.to_owned()))
                .or_insert_with(
                    || match Store::on(FaultFs::with(files)).unlock(&password(text)) {
                        Ok(_) => true,
                        Err(Error::Refused {
                            reason: Reason::Password,
                            ..
                        }) => false,
                        Err(error) => panic!("{error}"),
                    },
                )
        }
    }

    /// Run an operation one time, and give `check` each state that a crash can leave. The flag
    /// tells whether the operation had returned.
    fn crash(
        files: &Files,
        operation: impl FnOnce(&Store) -> Result<(), Error>,
        mut check: impl FnMut(&Files, bool),
    ) {
        let directory = FaultFs::with(files);
        directory.arm(None);
        operation(&Store::on(directory.clone())).unwrap();
        let mut seen = BTreeSet::new();
        for disk in directory.before_each_call() {
            for state in disk.after_power_loss() {
                if seen.insert(state.clone()) {
                    check(&state, false);
                }
            }
        }

        for state in directory.disk().after_power_loss() {
            check(&state, true);
        }
    }

    /// Run an operation with each fault. `check` gets the directory after it, its result, and
    /// whether each later call failed too.
    fn fail(
        files: &Files,
        operation: impl Fn(&Store) -> Result<(), Error>,
        check: impl Fn(&FaultFs, Result<(), Error>),
    ) {
        let directory = FaultFs::with(files);
        directory.arm(None);
        operation(&Store::on(directory.clone())).unwrap();
        let calls = directory.before_each_call().len();
        assert!(calls > 5, "{calls} calls");
        for call in 0..calls {
            let errors = [Errno::NOSPC, Errno::IO, Errno::ROFS];
            let faults = errors
                .iter()
                .flat_map(|error| [Fault::Once(call, *error), Fault::From(call, *error)])
                .chain([None, Some(Errno::NOSPC)].map(|error| Fault::Short(call, error)));
            for fault in faults {
                let directory = FaultFs::with(files);
                directory.arm(Some(fault));
                let result = operation(&Store::on(directory.clone()));
                let failed = directory.failed();
                match &result {
                    // A count alone is no fault. Each other success hides one.
                    Ok(()) => assert!(
                        failed.iter().all(|call| *call == LOST_READ),
                        "{fault:?} at {failed:?} is hidden"
                    ),
                    Err(error) => assert_names(error, &failed),
                }

                directory.arm(None);
                check(&directory, result);
                let rest = directory.files();
                assert!(
                    rest.keys().all(|name| !name.starts_with('.')),
                    "{fault:?}: {:?}",
                    rest.keys()
                );
            }
        }
    }

    /// The one fault that an operation can survive, because a key file has a copy.
    const LOST_READ: (&str, Errno) = ("read", Errno::IO);

    /// The error names the first call that failed, and not a later one.
    fn assert_names(error: &Error, failed: &[(&str, Errno)]) {
        let text = error.to_string();
        if failed[0] == LOST_READ && text.contains("unreadable") {
            return;
        }

        let (call, errno) = *failed.iter().find(|call| **call != LOST_READ).unwrap();
        let step = match call {
            "read" => "open a file of the store",
            "list" => "list the data directory",
            "unlink" => "remove the rest of an old write",
            "create" => "make the new file",
            "write" => "write the new file",
            "sync" => "sync the new file",
            "rename" => "rename the new file",
            "sync directory" => "not durable",
            call => panic!("{call}"),
        };
        assert!(text.contains(step), "{failed:?}: {text}");
        let reason = std::io::Error::from(errno).to_string();
        assert!(text.contains(&reason), "{failed:?}: {text}");
    }

    /// The rules for each state after a crash: what a reader chose before still exists, and the
    /// copy of the key file is not newer than the key file.
    fn assert_whole(files: &Files) {
        CollectionFile::parse(&files[LOGIN]).unwrap();
        let generation = |name: &str| {
            files
                .get(name)
                .and_then(|bytes| KeyFile::parse(bytes).ok())
                .map(|file| file.generation())
        };
        if let (Some(keys), Some(copy)) = (generation("keys"), generation("keys.copy")) {
            assert!(copy <= keys, "keys.copy {copy} is above keys {keys}");
        }
    }

    fn assert_equal_key_files(files: &Files) {
        assert_eq!(files["keys"], files["keys.copy"]);
    }

    /// The change of the collection for these tests.
    fn insert(store: &Store, unlocked: &Unlocked) -> Result<(), Error> {
        let mut login = store.collection("login", unlocked)?;
        login
            .insert(&meta("third"), &secret("third"), TIME)
            .unwrap();

        store.write_collection(&mut login)
    }

    fn change_password(store: &Store, unlocked: &Unlocked) -> Result<(), Error> {
        store
            .replace_password(unlocked, &password("two"), Cost::FLOOR)
            .map(drop)
    }

    /// Go on after a crash or a fault of [`change_password`].
    fn finish_password_change(store: &Store, passwords: &Passwords, files: &Files) {
        if passwords.opens(files, "two") {
            let unlocked = store.unlock(&password("two")).unwrap();
            store.repair(&unlocked).unwrap();
        } else {
            let unlocked = store.unlock(&password("one")).unwrap();
            change_password(store, &unlocked).unwrap();
        }
    }

    #[test]
    fn crash_at_each_point_of_a_collection_write() {
        let (files, unlocked) = new_store();
        let before = read_login(&files, &unlocked);
        let mut after = before.clone();
        after.1.push((3, "third".to_owned(), b"third".to_vec()));
        let check = |state: &Files, returned: bool| {
            assert_whole(state);
            // The open key file reads the state, so no state needs a hash.
            assert_eq!(state["keys"], files["keys"]);
            assert_equal_key_files(state);
            let found = read_login(state, &unlocked);
            assert!(found == after || (found == before && !returned));

            found
        };
        let go_on = |store: &Store, found: &Content| {
            if *found == before {
                return insert(store, &unlocked);
            }

            // The change is there already, and the store still takes a write.
            store.write_collection(&mut store.collection("login", &unlocked)?)
        };
        crash(
            &files,
            |store| insert(store, &unlocked),
            |state, returned| {
                let found = check(state, returned);
                // The run after a crash meets what the crash left.
                crash(
                    state,
                    |store| go_on(store, &found),
                    |state, returned| {
                        let found = check(state, returned || found == after);
                        let directory = FaultFs::with(state);
                        go_on(&Store::on(directory.clone()), &found).unwrap();
                        let rest = directory.files();
                        assert!(read_login(&rest, &unlocked) == after);
                        assert!(rest.keys().all(|name| !name.starts_with('.')));
                    },
                );
            },
        );
    }

    #[test]
    fn crash_at_each_point_of_a_password_change() {
        let (files, unlocked) = new_store();
        let expected = read_login(&files, &unlocked);
        let passwords = Passwords::default();
        crash(
            &files,
            |store| change_password(store, &unlocked),
            |state, returned| {
                assert_whole(state);
                KeyFile::parse(&state["keys"]).unwrap();
                let new = passwords.opens(state, "two");
                assert_ne!(new, passwords.opens(state, "one"));
                assert!(new || !returned);
                assert!(read_login(state, &unlocked) == expected);

                let directory = FaultFs::with(state);
                finish_password_change(&Store::on(directory.clone()), &passwords, state);
                let rest = directory.files();
                assert_equal_key_files(&rest);
                assert!(passwords.opens(&rest, "two"));
            },
        );
    }

    #[test]
    fn crash_at_each_point_of_a_repair() {
        let (mut files, unlocked) = new_store();
        let old = files["keys"].clone();
        // `keys.copy` has the state before a password change.
        let directory = FaultFs::with(&files);
        let store = Store::on(directory.clone());
        change_password(&store, &unlocked).unwrap();
        files = directory.files();
        files.insert("keys.copy".to_owned(), old);
        let new = Store::on(FaultFs::with(&files))
            .unlock(&password("two"))
            .unwrap();
        assert_eq!(new.other(), FileState::Differs);
        let repair = |store: &Store| store.repair(&new).map(drop);

        crash(&files, repair, |state, returned| {
            assert_whole(state);
            assert_eq!(state["keys"], files["keys"]);
            KeyFile::parse(&state["keys.copy"]).unwrap();
            if returned {
                assert_equal_key_files(state);
            }

            let directory = FaultFs::with(state);
            repair(&Store::on(directory.clone())).unwrap();
            assert_equal_key_files(&directory.files());
        });

        fail(&files, repair, |directory, _| {
            assert_eq!(directory.files()["keys"], files["keys"]);
            repair(&Store::on(directory.clone())).unwrap();
            assert_equal_key_files(&directory.files());
        });
    }

    fn create(store: &Store) -> Result<(), Error> {
        store.fill(&password("one"), Cost::FLOOR, TIME)
    }

    /// The store opens, or no key file is there and an empty directory takes a store.
    fn assert_created_or_nothing(files: &Files, passwords: &Passwords) -> bool {
        if !files.contains_key("keys") {
            assert!(!files.contains_key("keys.copy"));

            return false;
        }

        assert_whole(files);
        assert!(passwords.opens(files, "one"));

        true
    }

    #[test]
    fn crash_at_each_point_of_a_new_store() {
        let passwords = Passwords::default();
        crash(&Files::new(), create, |state, returned| {
            assert!(assert_created_or_nothing(state, &passwords) || !returned);
        });
    }

    #[test]
    fn fault_at_each_point_of_a_collection_write() {
        let (files, unlocked) = new_store();
        let mut after = read_login(&files, &unlocked);
        after.1.push((3, "third".to_owned(), b"third".to_vec()));
        fail(
            &files,
            |store| insert(store, &unlocked),
            |directory, result| {
                let now = directory.files();
                if let Err(Error::NotDurable(_)) | Ok(()) = &result {
                    assert!(read_login(&now, &unlocked) == after);
                } else {
                    for (name, bytes) in &files {
                        assert_eq!(now[name], *bytes, "{name}");
                    }

                    insert(&Store::on(directory.clone()), &unlocked).unwrap();
                    assert!(read_login(&directory.files(), &unlocked) == after);
                }

                if result.is_ok() {
                    assert_durable(directory, |state| read_login(state, &unlocked) == after);
                }
            },
        );
    }

    /// An operation that returned success keeps its state after a power loss.
    fn assert_durable(directory: &FaultFs, is_after: impl Fn(&Files) -> bool) {
        for state in directory.disk().after_power_loss() {
            assert!(is_after(&state));
        }
    }

    #[test]
    fn fault_at_each_point_of_a_password_change() {
        let (files, unlocked) = new_store();
        let passwords = Passwords::default();
        fail(
            &files,
            |store| change_password(store, &unlocked),
            |directory, result| {
                let now = directory.files();
                if passwords.opens(&now, "one") {
                    for (name, bytes) in &files {
                        assert_eq!(now[name], *bytes, "{name}");
                    }
                }

                match result {
                    Ok(()) => assert_durable(directory, |state| {
                        assert_equal_key_files(state);

                        passwords.opens(state, "two")
                    }),
                    Err(Error::CopyStale(_)) => assert!(passwords.opens(&now, "two")),
                    Err(_) => assert!(passwords.opens(&now, "one")),
                }

                finish_password_change(&Store::on(directory.clone()), &passwords, &now);
                assert_equal_key_files(&directory.files());
                assert!(passwords.opens(&directory.files(), "two"));
            },
        );
    }

    #[test]
    fn fault_at_each_point_of_a_new_store() {
        let passwords = Passwords::default();
        fail(&Files::new(), create, |directory, result| {
            if assert_created_or_nothing(&directory.files(), &passwords) {
                let store = Store::on(directory.clone());
                let unlocked = store.unlock(&password("one")).unwrap();
                store.repair(&unlocked).unwrap();
                assert_equal_key_files(&directory.files());
            } else {
                assert!(result.is_err());
                for name in directory.files().into_keys() {
                    directory.remove(&name);
                }
            }
        });
    }
}
