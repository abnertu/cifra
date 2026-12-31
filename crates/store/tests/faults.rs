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
        Change, Collection, CollectionFile, Error, FileState, Held, KeyFile, Meta, Reason, Secret,
        Store, Unlocked,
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

    /// The writer of a directory in the model.
    fn hold(directory: &FaultFs) -> Held {
        Store::on(directory.clone()).hold().unwrap()
    }

    /// A directory with a store of two items, and its open key file.
    fn new_store() -> (Files, Unlocked) {
        let directory = FaultFs::default();
        let store = hold(&directory);
        store.fill(&password("one"), Cost::FLOOR, TIME).unwrap();
        let unlocked = store.unlock(&password("one")).unwrap();
        let mut login = store.collection("login", &unlocked).unwrap();
        for name in ["first", "second"] {
            let change = Change::Insert(&meta(name), &secret(name));
            store.apply(&mut login, change, TIME).unwrap();
        }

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
        operation: impl FnOnce(&Held) -> Result<(), Error>,
        mut check: impl FnMut(&Files, bool),
    ) {
        let directory = FaultFs::with(files);
        directory.arm(None);
        operation(&hold(&directory)).unwrap();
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

    /// Run an operation with each fault. `prepare` runs before the fault, and `check` after it.
    fn fail<T>(
        files: &Files,
        prepare: impl Fn(&Held) -> T,
        operation: impl Fn(&Held, &mut T) -> Result<(), Error>,
        check: impl Fn(&FaultFs, T, Result<(), Error>),
    ) {
        let run = |fault| {
            let directory = FaultFs::with(files);
            let store = hold(&directory);
            let mut value = prepare(&store);
            directory.arm(fault);
            let result = operation(&store, &mut value);

            (directory, value, result)
        };
        let (directory, _, result) = run(None);
        result.unwrap();
        let calls = directory.before_each_call().len();
        assert!(calls > 5, "{calls} calls");
        for call in 0..calls {
            let errors = [Errno::NOSPC, Errno::IO, Errno::ROFS];
            let faults = errors
                .iter()
                .flat_map(|error| [Fault::Once(call, *error), Fault::From(call, *error)])
                .chain([None, Some(Errno::NOSPC)].map(|error| Fault::Short(call, error)));
            for fault in faults {
                let (directory, value, result) = run(Some(fault));
                let failed = directory.failed();
                match &result {
                    // A count alone is no fault. Each other success hides one.
                    Ok(()) => assert!(
                        failed.iter().all(|call| is_survived(*call)),
                        "{fault:?} at {failed:?} is hidden"
                    ),
                    Err(error) => assert_names(error, &failed),
                }

                // A cleanup that failed too leaves its file for the next write.
                if failed.iter().all(|(call, _)| *call != "unlink") {
                    assert_no_rest(&directory, fault);
                }

                directory.arm(None);
                check(&directory, value, result);
                assert_no_rest(&directory, fault);
            }
        }
    }

    /// No new file of a write is left.
    fn assert_no_rest(directory: &FaultFs, fault: Fault) {
        let names = directory.files().into_keys();
        let rest: Vec<_> = names.filter(|name| name.starts_with('.')).collect();
        assert!(rest.is_empty(), "{fault:?}: {rest:?}");
    }

    /// Whether an operation can go on after this fault. A key file has a copy, the memory heals
    /// a collection, and without a stamp the next broken file counts as changed.
    fn is_survived(call: (&str, Errno)) -> bool {
        call == ("read", Errno::IO) || call.0 == "stamp"
    }

    /// The error names the first call that failed, and not a later one.
    fn assert_names(error: &Error, failed: &[(&str, Errno)]) {
        let text = error.to_string();
        if is_survived(failed[0]) && text.contains("unreadable") {
            return;
        }

        let (call, errno) = *failed
            .iter()
            .find(|call| !is_survived(**call))
            .unwrap_or(&failed[0]);
        let step = match call {
            "same place" => "compare the data directory",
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

    /// The five changes, each with the content that it leaves.
    fn each_change(before: &Content) -> Vec<(ChangeOf, Content)> {
        let third = || (3, "third".to_owned(), b"third".to_vec());
        let mut contents = vec![before.clone(); 5];
        contents[0].1.push(third());
        contents[1].1[0].1 = "third".to_owned();
        contents[2].1[0].2 = b"third".to_vec();
        contents[3].1.remove(0);
        contents[4].0 = "third".to_owned();
        let changes: [ChangeOf; 5] = [
            |meta, secret| Change::Insert(meta, secret),
            |meta, _| Change::Replace(1, Some(meta), None),
            |_, secret| Change::Replace(1, None, Some(secret)),
            |_, _| Change::Remove(1),
            |_, _| Change::Label("third"),
        ];

        changes.into_iter().zip(contents).collect()
    }

    type ChangeOf = for<'a> fn(&'a Meta, &'a Secret) -> Change<'a>;

    /// Make one change, and take a change that is not durable as an error.
    fn apply(store: &Held, login: &mut Collection, change: ChangeOf) -> Result<(), Error> {
        let (meta, secret) = (meta("third"), secret("third"));
        let applied = store.apply(login, change(&meta, &secret), TIME)?;

        applied.durable.map_err(Error::NotDurable)
    }

    fn change_password(store: &Held, unlocked: &Unlocked) -> Result<(), Error> {
        store
            .replace_password(unlocked, &password("two"), Cost::FLOOR)
            .map(drop)
    }

    /// Go on after a crash or a fault of [`change_password`].
    fn finish_password_change(store: &Held, passwords: &Passwords, files: &Files) {
        if passwords.opens(files, "two") {
            let unlocked = store.unlock(&password("two")).unwrap();
            store.repair(&unlocked).unwrap();
        } else {
            let unlocked = store.unlock(&password("one")).unwrap();
            change_password(store, &unlocked).unwrap();
        }
    }

    #[test]
    fn crash_at_each_point_of_a_change() {
        let (files, unlocked) = new_store();
        let before = read_login(&files, &unlocked);
        for (change, after) in each_change(&before) {
            let check = |state: &Files, returned: bool| {
                assert_whole(state);
                // The open key file reads the state, so no state needs a hash.
                assert_eq!(state["keys"], files["keys"]);
                assert_equal_key_files(state);
                let found = read_login(state, &unlocked);
                assert!(found == after || (found == before && !returned));

                found
            };
            let go_on = |store: &Held, found: &Content| {
                let mut login = store.collection("login", &unlocked)?;
                if *found == before {
                    return apply(store, &mut login, change);
                }

                // The change is there already, and the store still takes a write.
                store.write_collection(&mut login)
            };
            crash(
                &files,
                |store| go_on(store, &before),
                |state, returned| {
                    let found = check(state, returned);
                    // The run after a crash meets what the crash left.
                    crash(
                        state,
                        |store| go_on(store, &found),
                        |state, returned| {
                            let found = check(state, returned || found == after);
                            let directory = FaultFs::with(state);
                            go_on(&hold(&directory), &found).unwrap();
                            let rest = directory.files();
                            assert!(read_login(&rest, &unlocked) == after);
                            assert!(rest.keys().all(|name| !name.starts_with('.')));
                        },
                    );
                },
            );
        }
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
                finish_password_change(&hold(&directory), &passwords, state);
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
        let store = hold(&directory);
        change_password(&store, &unlocked).unwrap();
        files = directory.files();
        files.insert("keys.copy".to_owned(), old);
        let new = Store::on(FaultFs::with(&files))
            .unlock(&password("two"))
            .unwrap();
        assert_eq!(new.other(), FileState::Differs);
        let repair = |store: &Held| store.repair(&new).map(drop);

        crash(&files, repair, |state, returned| {
            assert_whole(state);
            assert_eq!(state["keys"], files["keys"]);
            KeyFile::parse(&state["keys.copy"]).unwrap();
            if returned {
                assert_equal_key_files(state);
            }

            let directory = FaultFs::with(state);
            repair(&hold(&directory)).unwrap();
            assert_equal_key_files(&directory.files());
        });

        fail(
            &files,
            |_| (),
            |store, ()| repair(store),
            |directory, (), _| {
                assert_eq!(directory.files()["keys"], files["keys"]);
                repair(&hold(directory)).unwrap();
                assert_equal_key_files(&directory.files());
            },
        );
    }

    fn create(store: &Held) -> Result<(), Error> {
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
    fn fault_at_each_point_of_a_change() {
        let (files, unlocked) = new_store();
        let before = read_login(&files, &unlocked);
        for (change, after) in each_change(&before) {
            fail(
                &files,
                |store| store.collection("login", &unlocked).unwrap(),
                |store, login| apply(store, login, change),
                |directory, mut login, result| {
                    let now = directory.files();
                    if let Err(Error::NotDurable(_)) | Ok(()) = &result {
                        assert!(content(&login) == after);
                    } else {
                        assert!(content(&login) == before);
                        for (name, bytes) in &files {
                            assert_eq!(now[name], *bytes, "{name}");
                        }

                        apply(&hold(directory), &mut login, change).unwrap();
                    }

                    assert!(content(&login) == after);
                    assert!(read_login(&directory.files(), &unlocked) == after);
                    if result.is_ok() {
                        assert_durable(directory, |state| read_login(state, &unlocked) == after);
                    }
                },
            );
        }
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
            |_| (),
            |store, ()| change_password(store, &unlocked),
            |directory, (), result| {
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

                finish_password_change(&hold(directory), &passwords, &now);
                assert_equal_key_files(&directory.files());
                assert!(passwords.opens(&directory.files(), "two"));
            },
        );
    }

    #[test]
    fn fault_at_each_point_of_a_new_store() {
        let passwords = Passwords::default();
        fail(
            &Files::new(),
            |_| (),
            |store, ()| create(store),
            |directory, (), result| {
                if assert_created_or_nothing(&directory.files(), &passwords) {
                    let store = hold(directory);
                    let unlocked = store.unlock(&password("one")).unwrap();
                    store.repair(&unlocked).unwrap();
                    assert_equal_key_files(&directory.files());
                } else {
                    assert!(result.is_err());
                    for name in directory.files().into_keys() {
                        directory.remove(&name);
                    }
                }
            },
        );
    }

    /// What a change meets on the disk.
    type Event = fn(&FaultFs, &Files);

    fn flip(bytes: &mut [u8]) {
        bytes[100] ^= 1;
    }

    /// A writer that made one change after it read the files, and then met an event.
    struct Met {
        unlocked: Unlocked,
        before: Content,
        change: ChangeOf,
        after: Content,
        files: Files,
        other: Files,
    }

    impl Met {
        fn new() -> Self {
            let (files, unlocked) = new_store();
            let before = read_login(&files, &unlocked);
            let (change, after) = each_change(&before).remove(0);

            // The same generation as the next write, with other items.
            let directory = FaultFs::with(&files);
            let store = hold(&directory);
            let mut login = store.collection("login", &unlocked).unwrap();
            store.apply(&mut login, Change::Remove(1), TIME).unwrap();
            let mut other = directory.files();
            store
                .replace_password(&unlocked, &password("two"), Cost::FLOOR)
                .unwrap();
            other.insert("new keys".to_owned(), directory.files()["keys"].clone());
            other.insert("older".to_owned(), files[LOGIN].clone());
            other.insert("foreign".to_owned(), new_store().0[LOGIN].clone());

            Self {
                unlocked,
                before,
                change,
                after,
                files,
                other,
            }
        }

        fn run(&self, event: Event) -> (FaultFs, Held, Collection) {
            let directory = FaultFs::with(&self.files);
            let store = hold(&directory);
            let mut login = store.collection("login", &self.unlocked).unwrap();
            let first = Change::Label("Login");
            store.apply(&mut login, first, TIME).unwrap();
            directory.arm(None);
            event(&directory, &self.other);

            (directory, store, login)
        }
    }

    #[test]
    fn a_changed_file_stays() {
        let met = Met::new();
        let changed: [(&str, Event); 12] = [
            ("another file of this generation", |fs, other| {
                fs.put(LOGIN, &other[LOGIN]);
            }),
            ("an older generation", |fs, other| {
                fs.put(LOGIN, &other["older"]);
            }),
            ("another store", |fs, other| {
                fs.put(LOGIN, &other["foreign"]);
            }),
            ("a later version", |fs, _| {
                fs.edit(LOGIN, |bytes| bytes[8] = 2);
            }),
            ("a copy that still runs", |fs, _| {
                fs.edit(LOGIN, |bytes| bytes.truncate(400));
            }),
            ("an empty file", |fs, _| fs.edit(LOGIN, Vec::clear)),
            ("a byte that a program changed", |fs, _| {
                fs.edit(LOGIN, |bytes| flip(bytes));
            }),
            ("a link", |fs, _| fs.link(LOGIN)),
            ("a file above the cap", |fs, _| {
                fs.edit(LOGIN, |bytes| bytes.resize((64 << 20) + 1, 0));
            }),
            ("another directory", |fs, _| fs.move_away()),
            ("no key file", |fs, _| {
                fs.remove("keys");
                fs.remove("keys.copy");
            }),
            ("another password", |fs, other| {
                fs.put("keys", &other["new keys"]);
                fs.put("keys.copy", &other["new keys"]);
            }),
        ];
        for (name, event) in changed {
            let (directory, store, mut login) = met.run(|_, _| {});
            let good = directory.files();
            event(&directory, &met.other);
            // The files come back after the first refusal. Only a new read ends the state.
            for is_back in [false, true] {
                if is_back {
                    directory.come_back(&good);
                }

                let there = directory.files();
                // Before a lock, files that are back need no write.
                if !is_back {
                    let saved = store.save(&mut login);
                    assert!(
                        matches!(saved, Err(Error::Changed | Error::NoKeyFile)),
                        "{name}: {saved:?}"
                    );
                    assert!(directory.files() == there, "{name}");
                }

                let result = apply(&store, &mut login, met.change);
                assert!(matches!(result, Err(Error::Changed)), "{name}: {result:?}");
                assert!(content(&login) == met.before, "{name}");
                assert!(directory.files() == there, "{name}");
            }
        }
    }

    #[test]
    fn a_decayed_file_heals() {
        let met = Met::new();
        let healed: [(&str, Event, bool); 9] = [
            (
                "a decayed byte",
                |fs, _| fs.decay(LOGIN, |bytes| flip(bytes)),
                true,
            ),
            (
                "a decayed magic",
                |fs, _| fs.decay(LOGIN, |bytes| bytes[0] ^= 1),
                true,
            ),
            (
                "a decayed version",
                |fs, _| fs.decay(LOGIN, |bytes| bytes[8] = 2),
                true,
            ),
            ("a read that ends early", |fs, _| fs.cut_read(LOGIN), true),
            ("a missing file", |fs, _| fs.remove(LOGIN), true),
            ("a bad block", |fs, _| fs.bad_block(LOGIN, true), true),
            ("nothing", |_, _| {}, false),
            ("a touched file", |fs, _| fs.edit(LOGIN, |_| {}), false),
            (
                "a broken key file",
                |fs, _| fs.edit("keys", |bytes| flip(bytes)),
                false,
            ),
        ];
        for (name, event, is_healed) in healed {
            let (directory, store, mut login) = met.run(event);
            let (meta, secret) = (meta("third"), secret("third"));
            let applied = store
                .apply(&mut login, (met.change)(&meta, &secret), TIME)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(applied.healed, is_healed, "{name}");
            assert!(
                read_login(&directory.files(), &met.unlocked) == met.after,
                "{name}"
            );

            // The same before a lock, where no change comes with the write.
            let (directory, store, mut login) = met.run(event);
            let there = directory.files();
            let saved = store
                .save(&mut login)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(
                saved.map(|synced| synced.is_ok()),
                is_healed.then_some(true)
            );
            assert!(is_healed || directory.files() == there, "{name}");
            assert!(
                read_login(&directory.files(), &met.unlocked) == met.before,
                "{name}"
            );
        }
    }

    #[test]
    fn a_bad_block_in_a_touched_file_stops_one_change() {
        let met = Met::new();
        let (directory, store, mut login) = met.run(|fs, _| {
            fs.edit(LOGIN, |_| {});
            fs.bad_block(LOGIN, true);
        });
        let there = directory.files();
        let step = |result: Result<(), Error>| match result {
            Err(Error::Io { step, error }) => {
                assert_eq!(error.raw_os_error(), Some(Errno::IO.raw_os_error()));

                step
            }
            result => panic!("{result:?}"),
        };
        // Nothing tells whose file it is, so nothing writes over it.
        assert!(step(store.save(&mut login).map(drop)).contains("read"));
        assert!(step(apply(&store, &mut login, met.change)).contains("read"));
        assert!(directory.files() == there);

        directory.bad_block(LOGIN, false);
        apply(&store, &mut login, met.change).unwrap();
        assert!(read_login(&directory.files(), &met.unlocked) == met.after);
    }

    #[test]
    fn a_file_that_does_not_open_stops_one_change() {
        let met = Met::new();

        for error in [Errno::ACCESS, Errno::MFILE, Errno::NOMEM] {
            let (directory, store, mut login) = met.run(|_, _| {});
            directory.arm(Some(Fault::Once(3, error)));
            let result = apply(&store, &mut login, met.change);
            assert!(
                matches!(&result, Err(Error::Io { step, .. }) if step.contains("open")),
                "{result:?}"
            );
            apply(&store, &mut login, met.change).unwrap();
            assert!(content(&login) == met.after);
        }
    }

    #[test]
    fn a_full_collection_refuses_one_more_item() {
        let (files, unlocked) = new_store();
        let store = hold(&FaultFs::with(&files));
        let mut login = store.collection("login", &unlocked).unwrap();
        let (meta, secret) = (meta("synthetic"), secret(""));
        while login.items().len() < 65_536 {
            login.insert(&meta, &secret, TIME).unwrap();
        }

        let result = store.apply(&mut login, Change::Insert(&meta, &secret), TIME);
        assert!(matches!(result, Err(Error::Limit(_))), "{result:?}");
        assert_eq!(login.items().len(), 65_536);
    }
}
