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
        Applied, Change, Collection, CollectionFile, Error, FileState, Held, KeyChange, KeyFile,
        Meta, NewStore, Reason, Secret, Store, Unlocked,
    };
    use rustix::io::Errno;

    use crate::fault_fs::{Fault, FaultFs, Files};

    const TIME: u64 = 1_767_225_600;
    const LOGIN: &str = "login.collection";
    const DAY: u64 = 86_400;
    const PREV: &str = "login.collection.prev";
    const KEY_FILES: [&str; 2] = ["keys", "keys.copy"];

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
            let chosen = KEY_FILES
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
                let failed_history = directory.failed_history();
                match &result {
                    // A count alone is no fault. Each other success hides one.
                    Ok(()) => assert!(
                        failed
                            .iter()
                            .chain(&failed_history)
                            .all(|call| is_survived(*call)),
                        "{fault:?} at {failed:?} and {failed_history:?} is hidden"
                    ),
                    // The fault of a change counts more than one of its history.
                    Err(error) => {
                        let is_history = !failed_history.is_empty()
                            && failed.iter().all(|call| is_survived(*call));
                        assert_names(error, if is_history { &failed_history } else { &failed });
                    }
                }

                // A cleanup that failed too leaves its file for the next write.
                let mut all = failed.iter().chain(&failed_history);
                if all.all(|(call, _)| *call != "unlink") {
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
        let is_other_file =
            text.contains("unreadable") || text.contains("something else has this name");
        if is_survived(failed[0]) && is_other_file {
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
            "sync directory" | "sync parent" => "not durable",
            "link" => "give the old file another name",
            "take place" => "give the new store its name",
            call => panic!("{call}"),
        };
        // The same call for an older file has another reason in its text.
        let is_other = match call {
            "unlink" => text.contains("remove an old snapshot"),
            "sync directory" => text.contains("sync the directory of"),
            _ => false,
        };
        assert!(text.contains(step) || is_other, "{failed:?}: {text}");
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

    fn generation(files: &Files, name: &str) -> u64 {
        CollectionFile::parse(&files[name]).unwrap().generation()
    }

    fn snapshot(generation: u64) -> String {
        format!("{LOGIN}.snapshot.{generation}")
    }

    /// The generations of the snapshots. Each one is whole.
    fn snapshots(files: &Files) -> BTreeSet<u64> {
        files
            .keys()
            .filter(|name| name.contains(".snapshot."))
            .map(|name| {
                let found = generation(files, name);
                assert_eq!(*name, snapshot(found));

                found
            })
            .collect()
    }

    /// The places of two numbers in the header of a collection file.
    const GENERATION: usize = 34;
    const NEXT_ID: usize = 74;

    /// The file with another number in its header, and a right checksum.
    fn with_number(bytes: &[u8], place: usize, number: u64) -> Vec<u8> {
        let mut bytes = bytes.to_vec();
        let end = bytes.len() - 32;
        bytes[place..place + 8].copy_from_slice(&number.to_le_bytes());
        let sum = cifra_crypto::checksum(&bytes[..end]);
        bytes[end..].copy_from_slice(&sum);

        bytes
    }

    /// Each older file is whole, and not newer than the current one.
    fn assert_history(files: &Files) {
        let newest = generation(files, LOGIN);
        // A full disk can take `.prev`, when a snapshot has its bytes.
        assert!(!files.contains_key(PREV) || generation(files, PREV) <= newest);
        assert!(snapshots(files).iter().all(|found| *found <= newest));
    }

    /// Set the label to what it is, on this day.
    fn touch(store: &Held, login: &mut Collection, time: u64) -> Applied {
        let applied = store.apply(login, Change::Label("Login"), time).unwrap();
        assert!(applied.durable.is_ok());

        applied
    }

    /// The store of [`new_store`] after one change on each of the next days.
    fn after_days(days: u64) -> (Files, Unlocked) {
        let (files, unlocked) = new_store();
        let directory = FaultFs::with(&files);
        let store = hold(&directory);
        let mut login = store.collection("login", &unlocked).unwrap();
        for day in 1..=days {
            let history = touch(&store, &mut login, TIME + day * DAY).history;
            assert!(matches!(history, Some(Ok(()))));
        }

        (directory.files(), unlocked)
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
        apply_all(store, login, &mut Outcome::default(), change, TIME)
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
        crash_each_change(&files, &unlocked, TIME);
    }

    #[test]
    fn crash_at_each_point_of_a_change_with_history() {
        let (files, unlocked) = after_days(8);
        assert_eq!(snapshots(&files).len(), 7);
        crash_each_change(&files, &unlocked, TIME + 9 * DAY);
    }

    /// Crash each change, and crash the change after the crash too.
    fn crash_each_change(files: &Files, unlocked: &Unlocked, time: u64) {
        let before = read_login(files, unlocked);
        let old = snapshots(files);
        let is_new_day = !old.is_empty();
        for (change, after) in each_change(&before) {
            let check = |state: &Files, returned: bool| {
                assert_whole(state);
                assert_history(state);
                assert!(snapshots(state).len() >= old.len());
                // The open key file reads the state, so no state needs a hash.
                assert_eq!(state["keys"], files["keys"]);
                assert_equal_key_files(state);
                let found = read_login(state, unlocked);
                assert!(found == after || (found == before && !returned));

                found
            };
            let go_on = |store: &Held, found: &Content| {
                let mut login = store.collection("login", unlocked)?;
                if *found == before {
                    return apply_all(store, &mut login, &mut Outcome::default(), change, time);
                }

                // The change is there already, and the store still takes a write.
                store.write_collection(&mut login)
            };
            crash(
                files,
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
                            assert!(read_login(&rest, unlocked) == after);
                            assert!(rest.keys().all(|name| !name.starts_with('.')));
                            // A power loss can keep the change and neither older file of it.
                            let is_there = state.iter().any(|(name, bytes)| {
                                !name.starts_with('.') && *bytes == files[LOGIN]
                            });
                            if is_new_day && is_there {
                                assert!(rest[&snapshot(generation(files, LOGIN))] == files[LOGIN]);
                            }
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
            let is_there = assert_created_or_nothing(state, &passwords);
            assert!(is_there || !returned);
            if is_there {
                return;
            }

            // The next creation starts from what the first one left.
            let directory = FaultFs::with(state);
            let store = hold(&directory);
            let new = NewStore::make(&password("one"), Cost::FLOOR, TIME).unwrap();
            let (unlocked, written) = store.fill_new(new).unwrap();
            written.unwrap();
            assert_no_rest(&directory, Fault::Short(0, None));
            assert!(passwords.opens(&directory.files(), "one"));
            assert!(store.collection("login", &unlocked).is_ok());
        });
    }

    #[test]
    fn a_creation_removes_no_file_of_a_store() {
        let (files, unlocked) = new_store();
        let directory = FaultFs::with(&Files::new());
        create(&hold(&directory)).unwrap();
        let mut second = directory.files();
        let store = hold(&directory);
        let opened = store.unlock(&password("one")).unwrap();
        let mut login = store.collection("login", &opened).unwrap();
        // Without an item too, a second generation was in use.
        apply(&store, &mut login, |_, _| Change::Label("another")).unwrap();
        let used = directory.files()[LOGIN].clone();
        let first = second.remove(LOGIN).unwrap();
        let mut broken = first.clone();
        flip(&mut broken);

        // A first generation with an item comes from no creation.
        let keys = KeyFile::parse(&files["keys"]).unwrap();
        let mut filled =
            Collection::create("login", "Login", keys.store_id(), unlocked.master(), TIME).unwrap();
        filled
            .insert(&meta("first"), &secret("first"), TIME)
            .unwrap();
        let filled = filled.encode().unwrap();

        let alone = |name: &str, bytes: &[u8]| Files::from([(name.to_owned(), bytes.to_vec())]);
        let mut with_history = alone(LOGIN, &first);
        with_history.insert(PREV.to_owned(), files[LOGIN].clone());
        for state in [
            alone(LOGIN, &files[LOGIN]),
            alone(LOGIN, &used),
            alone(LOGIN, &filled),
            alone(LOGIN, &broken),
            alone(PREV, &first),
            alone(&snapshot(1), &first),
            alone("login.collection.refused.1", &first),
            alone("other.collection", &first),
            alone("notes", b"a file of a person"),
            with_history,
            second,
        ] {
            let directory = FaultFs::with(&state);
            let store = hold(&directory);
            let refused = store.allow_creation().unwrap_err();
            assert!(matches!(&refused, Error::NotEmpty { file } if state.contains_key(file)));
            assert!(matches!(create(&store), Err(Error::NotEmpty { .. })));
            assert!(directory.files() == state);
        }
    }

    /// A store with two items of another store, one of them above the other in time.
    fn with_old_items() -> NewStore {
        let mut new = NewStore::make(&password("one"), Cost::FLOOR, TIME).unwrap();
        for (name, modified) in [("first", 9), ("second", 5)] {
            new.add(&meta(name), &secret(name), 3, modified).unwrap();
        }

        new
    }

    /// The store that [`with_old_items`] gives is there, with both times of each item.
    fn assert_old_items(files: &Files, passwords: &Passwords) {
        assert!(passwords.opens(files, "one"));
        assert_equal_key_files(files);
        let store = Store::on(FaultFs::with(files));
        let unlocked = store.unlock(&password("one")).unwrap();
        let login = store.collection("login", &unlocked).unwrap();
        let times: Vec<_> = login
            .items()
            .map(|item| (item.id, item.created, item.modified))
            .collect();
        assert_eq!(times, [(1, 3, 9), (2, 3, 5)]);
        let names = content(&login).1.into_iter().map(|(_, label, _)| label);
        assert_eq!(names.collect::<Vec<_>>(), ["first", "second"]);
    }

    #[test]
    fn crash_at_each_point_of_an_import() {
        let passwords = Passwords::default();
        let directory = FaultFs::default();
        directory.arm(None);
        hold(&directory).publish(with_old_items(), "cifra").unwrap();
        let mut seen = BTreeSet::new();
        for disk in directory.before_each_call() {
            let places = disk.places_after_power_loss();
            for state in disk.after_power_loss() {
                // A directory that has the place is a store for the daemon.
                if places.contains(&true) {
                    assert_old_items(&state, &passwords);
                }

                // The next import starts from what this one left.
                if places.contains(&false) && seen.insert(state.clone()) {
                    let directory = FaultFs::with(&state);
                    hold(&directory).publish(with_old_items(), "cifra").unwrap();
                    assert_old_items(&directory.files(), &passwords);
                    assert_no_rest(&directory, Fault::Short(0, None));
                }
            }
        }

        assert!(seen.len() > 10, "{} states", seen.len());
        let disk = directory.disk();
        assert_eq!(disk.places_after_power_loss(), BTreeSet::from([true]));
        for state in disk.after_power_loss() {
            assert_old_items(&state, &passwords);
        }
    }

    #[test]
    fn an_import_removes_no_file_of_a_person() {
        // `keys` has the name of a rest, and the other file shows that no import made the directory.
        let files = Files::from([
            ("keys".to_owned(), new_store().0["keys"].clone()),
            ("notes".to_owned(), b"a file of a person".to_vec()),
        ]);
        let directory = FaultFs::with(&files);
        let refused = hold(&directory).publish(with_old_items(), "cifra");
        assert!(matches!(refused, Err(Error::NotEmpty { file }) if file == "notes"));
        assert!(directory.files() == files);
    }

    /// A key file with the password `one` and more, and what a change makes of it.
    struct SlotWrite {
        files: Files,
        change: KeyChange,
        /// The password that the change adds.
        added: Option<&'static str>,
    }

    /// Each change of the slots. The password `one` opened the key file each time.
    fn each_slot_write() -> Vec<SlotWrite> {
        let (files, unlocked) = new_store();
        let write = |files: &Files, change: &KeyChange| {
            let directory = FaultFs::with(files);
            let store = hold(&directory);
            let mut login = store.collection("login", change.unlocked()).unwrap();
            let (unlocked, result) = store.change_keys(&mut login, change.clone());
            result.unwrap();

            (directory.files(), unlocked)
        };
        let add = |unlocked: &Unlocked, text: &str| {
            unlocked.clone().add_password(&password(text)).unwrap()
        };

        let first = add(&unlocked, "two");
        let (two, opened) = write(&files, &first);
        let mut full = (two.clone(), opened.clone());
        for number in 2..8 {
            full = write(&full.0, &add(&full.1, &format!("password {number}")));
        }

        let mut stale = two.clone();
        stale.insert("keys.copy".to_owned(), files["keys.copy"].clone());
        let mut broken = two.clone();
        flip(broken.get_mut("keys").unwrap());
        let mut missing = two.clone();
        missing.remove("keys");
        let reopen = |files: &Files| {
            Store::on(FaultFs::with(files))
                .unlock(&password("one"))
                .unwrap()
        };

        let mut writes = vec![
            SlotWrite {
                files,
                change: first,
                added: Some("two"),
            },
            SlotWrite {
                change: add(&full.1, "nine"),
                files: full.0,
                added: Some("nine"),
            },
        ];
        writes.extend([two, stale, broken, missing].map(|files| SlotWrite {
            change: reopen(&files).keep_only().unwrap(),
            files,
            added: None,
        }));

        writes
    }

    #[test]
    fn crash_at_each_point_of_a_slot_write() {
        let passwords = Passwords::default();
        for SlotWrite {
            files,
            change,
            added,
        } in each_slot_write()
        {
            crash(
                &files,
                |store| {
                    let mut login = store.collection("login", change.unlocked())?;

                    store.change_keys(&mut login, change.clone()).1
                },
                |state, returned| {
                    assert!(state[LOGIN] == files[LOGIN]);
                    assert!(passwords.opens(state, "one"));
                    if returned {
                        assert_equal_key_files(state);
                        assert!(added.is_none_or(|added| passwords.opens(state, added)));
                        assert_eq!(passwords.opens(state, "two"), added == Some("two"));
                    }

                    // The next login ends what the crash left.
                    let directory = FaultFs::with(state);
                    let store = hold(&directory);
                    let opened = store.unlock(&password("one")).unwrap();
                    let mut login = store.collection("login", &opened).unwrap();
                    let (_, result) = store.change_keys(&mut login, opened.keep_only().unwrap());
                    result.unwrap();
                    let rest = directory.files();
                    assert_equal_key_files(&rest);
                    assert_eq!(KeyFile::parse(&rest["keys"]).unwrap().slots(), 1);
                    assert!(passwords.opens(&rest, "one"));
                },
            );
        }
    }

    #[test]
    fn fault_at_each_point_of_a_slot_write() {
        let passwords = Passwords::default();
        for SlotWrite {
            files,
            change,
            added,
        } in each_slot_write()
        {
            fail(
                &files,
                |store| {
                    let login = store.collection("login", change.unlocked()).unwrap();

                    (login, change.unlocked().clone())
                },
                |store, (login, unlocked)| {
                    let (now, result) = store.change_keys(login, change.clone());
                    *unlocked = now;

                    result
                },
                |directory, (mut login, unlocked), result| {
                    let now = directory.files();
                    assert!(passwords.opens(&now, "one"));
                    if result.is_ok() {
                        assert_durable(directory, |state| {
                            assert_equal_key_files(state);

                            added.is_none_or(|added| passwords.opens(state, added))
                        });
                    }

                    // The keyring takes a change, and a write-back brings the same key file.
                    let store = hold(directory);
                    apply(&store, &mut login, |_, _| Change::Remove(1)).unwrap();
                    let keys = chosen(&directory.files()).cloned();
                    for name in KEY_FILES {
                        directory.remove(name);
                    }

                    apply(&store, &mut login, |_, _| Change::Remove(2)).unwrap();
                    assert!(chosen(&directory.files()) == keys.as_ref());
                    let (_, result) = store.change_keys(&mut login, unlocked.keep_only().unwrap());
                    result.unwrap();
                    let rest = directory.files();
                    assert_equal_key_files(&rest);
                    assert_eq!(KeyFile::parse(&rest["keys"]).unwrap().slots(), 1);
                    assert!(passwords.opens(&rest, "one"));
                },
            );
        }
    }

    #[test]
    fn a_password_that_opens_already_is_durable() {
        let (files, unlocked) = new_store();
        let passwords = Passwords::default();
        let directory = FaultFs::with(&files);
        let store = hold(&directory);
        let mut login = store.collection("login", &unlocked).unwrap();
        let two = password("two");
        directory.arm(Some(Fault::Each("sync directory", Errno::IO)));
        let change = unlocked.add_password(&two).unwrap();
        let (unlocked, result) = store.change_keys(&mut login, change);
        assert!(result.is_err());
        assert_eq!(unlocked.slots(), 2);

        // The same password again changes no slot, and its answer still needs the disk.
        directory.arm(None);
        let change = unlocked.add_password(&two).unwrap();
        let (unlocked, result) = store.change_keys(&mut login, change);
        result.unwrap();
        assert_eq!(unlocked.slots(), 2);
        assert_durable(&directory, |state| {
            assert_equal_key_files(state);

            passwords.opens(state, "two")
        });
        let whole = directory.files();
        directory.arm(Some(Fault::Each("sync directory", Errno::IO)));
        let change = unlocked.add_password(&two).unwrap();
        assert!(store.change_keys(&mut login, change).1.is_err());
        assert!(directory.files() == whole);
    }

    #[test]
    fn no_addition_writes_over_a_refused_key_file() {
        let (files, _) = new_store();
        let mut broken = files.clone();
        flip(broken.get_mut("keys").unwrap());
        let directory = FaultFs::with(&broken);
        let store = hold(&directory);
        let opened = store.unlock(&password("one")).unwrap();
        let mut login = store.collection("login", &opened).unwrap();
        for text in ["one", "two"] {
            let change = opened.clone().add_password(&password(text)).unwrap();
            let (now, result) = store.change_keys(&mut login, change);
            assert!(matches!(result, Err(Error::Refused { file, .. }) if file == "keys"));
            assert_eq!(now.slots(), 1);
            assert!(directory.files() == broken);
        }

        // The memory has the bytes of a file that decayed since the unlock.
        let directory = FaultFs::with(&files);
        let store = hold(&directory);
        let opened = store.unlock(&password("one")).unwrap();
        let mut login = store.collection("login", &opened).unwrap();
        directory.decay("keys", |bytes| flip(bytes));
        let change = opened.add_password(&password("two")).unwrap();
        store.change_keys(&mut login, change).1.unwrap();
        assert_equal_key_files(&directory.files());
        assert!(Passwords::default().opens(&directory.files(), "two"));
    }

    #[test]
    fn a_better_key_file_stays() {
        let (files, unlocked) = new_store();
        let change = unlocked.clone().add_password(&password("two")).unwrap();
        let directory = FaultFs::with(&files);
        let store = hold(&directory);
        let mut login = store.collection("login", &unlocked).unwrap();
        store.change_keys(&mut login, change.clone()).1.unwrap();
        let newest = directory.files();
        let newer = newest["keys"].clone();
        let (other, _) = new_store();
        let mut later = files["keys"].clone();
        later[8] = 2;

        // The first generation of another store is older than this second one.
        let mut foreign = newest.clone();
        foreign.insert("keys.copy".to_owned(), other["keys"].clone());
        let directory = FaultFs::with(&foreign);
        let store = hold(&directory);
        let opened = store.unlock(&password("one")).unwrap();
        let mut login = store.collection("login", &opened).unwrap();
        let (_, result) = store.change_keys(&mut login, opened.keep_only().unwrap());
        assert!(matches!(result, Err(Error::Occupied { .. })), "{result:?}");
        assert!(directory.files() == foreign);

        for (name, bytes) in [
            ("keys.copy", &newer),
            ("keys.copy", &other["keys"]),
            ("keys.copy", &later),
            ("keys", &newer),
            ("keys", &later),
        ] {
            let mut files = files.clone();
            files.insert(name.to_owned(), bytes.clone());
            for change in [&change, &unlocked.clone().keep_only().unwrap()] {
                let directory = FaultFs::with(&files);
                let store = hold(&directory);
                let mut login = store.collection("login", &unlocked).unwrap();
                let (now, result) = store.change_keys(&mut login, change.clone());
                assert!(result.is_err());
                assert_eq!(now.slots(), 1);
                assert!(directory.files() == files, "{name}");
            }
        }
    }

    /// The result of a change whose fault can be in the history alone.
    #[derive(Default)]
    struct Outcome {
        is_done: bool,
        /// Whether the history is complete. `None` when the change had nothing to keep.
        is_kept: Option<bool>,
    }

    /// Make one change, and take a fault of the history as an error too.
    fn apply_all(
        store: &Held,
        login: &mut Collection,
        outcome: &mut Outcome,
        change: ChangeOf,
        time: u64,
    ) -> Result<(), Error> {
        let (meta, secret) = (meta("third"), secret("third"));
        let applied = store.apply(login, change(&meta, &secret), time)?;
        outcome.is_done = true;
        outcome.is_kept = applied.history.as_ref().map(Result::is_ok);

        applied.durable.map_err(Error::NotDurable)?;

        applied.history.unwrap_or(Ok(()))
    }

    #[test]
    fn fault_at_each_point_of_a_change() {
        let (files, unlocked) = new_store();
        fail_each_change(&files, &unlocked, TIME);
    }

    #[test]
    fn fault_at_each_point_of_a_change_with_history() {
        let (files, unlocked) = after_days(8);
        fail_each_change(&files, &unlocked, TIME + 9 * DAY);
    }

    fn fail_each_change(files: &Files, unlocked: &Unlocked, time: u64) {
        let before = read_login(files, unlocked);
        let is_new_day = !snapshots(files).is_empty();
        let kept = snapshot(generation(files, LOGIN));
        for (change, after) in each_change(&before) {
            fail(
                files,
                |store| {
                    (
                        store.collection("login", unlocked).unwrap(),
                        Outcome::default(),
                    )
                },
                |store, (login, outcome)| apply_all(store, login, outcome, change, time),
                |directory, (mut login, outcome), result| {
                    let now = directory.files();
                    assert_history(&now);
                    if outcome.is_done {
                        assert!(content(&login) == after);
                        // A fault of the history stops no change, and shows in its result.
                        if outcome.is_kept == Some(true) {
                            assert!(now[PREV] == files[LOGIN]);
                            // A snapshot that one read did not give is not counted, and stays.
                            assert!(snapshots(&now).len() <= snapshots(files).len() + 1);
                        }
                    } else {
                        assert!(content(&login) == before);
                        for name in KEY_FILES.into_iter().chain([LOGIN]) {
                            assert_eq!(now[name], files[name], "{name}");
                        }

                        apply(&hold(directory), &mut login, change).unwrap();
                    }

                    assert!(content(&login) == after);
                    assert!(read_login(&directory.files(), unlocked) == after);
                    if result.is_ok() {
                        assert_durable(directory, |state| read_login(state, unlocked) == after);
                    }

                    // The next change makes a snapshot that failed.
                    if is_new_day && outcome.is_kept.is_some() {
                        let next = touch(&hold(directory), &mut login, time);
                        assert!(matches!(next.history, Some(Ok(()))));
                        assert!(directory.files()[&kept] == files[LOGIN]);
                    }
                },
            );
        }
    }

    #[test]
    fn prev_has_the_bytes_before_a_change() {
        let (files, unlocked) = new_store();
        let later = TIME + DAY;
        let directory = FaultFs::with(&files);
        let store = hold(&directory);
        let mut login = store.collection("login", &unlocked).unwrap();
        let mut outcome = Outcome::default();
        apply_all(
            &store,
            &mut login,
            &mut outcome,
            |_, _| Change::Remove(1),
            TIME,
        )
        .unwrap();
        assert_eq!(outcome.is_kept, Some(true));
        assert!(directory.files()[PREV] == files[LOGIN]);
        // A heal has no checked bytes of the file before it.
        let losses: [fn(&FaultFs); 2] = [
            |fs| fs.decay(LOGIN, |bytes| flip(bytes)),
            |fs| fs.remove(LOGIN),
        ];
        for lose in losses {
            lose(&directory);
            let mut expected = directory.files();
            store
                .apply(&mut login, Change::Label("healed"), later)
                .unwrap()
                .durable
                .unwrap();
            let found = directory.files();
            expected.insert(LOGIN.to_owned(), found[LOGIN].clone());
            assert!(found == expected);
        }
    }

    #[test]
    fn snapshots_of_28_days() {
        let (files, unlocked) = new_store();
        let directory = FaultFs::with(&files);
        let store = hold(&directory);
        let mut login = store.collection("login", &unlocked).unwrap();
        // No checksum of this one holds, so it is no snapshot that counts.
        directory.put(&snapshot(1), b"broken");
        let mut last = Vec::new();
        for day in 1..=28 {
            last.push(directory.files()[LOGIN].clone());
            // Each of the changes of a day but the last one leaves no snapshot.
            for hour in 0..3 {
                touch(&store, &mut login, TIME + day * DAY + hour * 3600);
            }
        }

        let mut found = directory.files();
        assert!(found.remove(&snapshot(1)).unwrap() == b"broken");
        found.retain(|name, _| name.contains(".snapshot."));
        let found: Vec<_> = snapshots(&found)
            .into_iter()
            .map(|number| found[&snapshot(number)].clone())
            .collect();
        assert!(found == last[21..]);
    }

    #[test]
    fn a_clock_ahead_stops_no_snapshot() {
        let (files, unlocked) = new_store();
        let directory = FaultFs::with(&files);
        let store = hold(&directory);
        let mut login = store.collection("login", &unlocked).unwrap();
        for day in [4000, 1, 2, 3] {
            let last = directory.files()[LOGIN].clone();
            touch(&store, &mut login, TIME + day * DAY);
            let name = snapshot(login.generation() - 1);
            assert!(directory.files()[&name] == last, "day {day}");
        }
    }

    #[test]
    fn a_failed_snapshot_comes_later() {
        let (files, unlocked) = new_store();
        // The second try is by the same daemon, or by one that opened the store after a crash.
        for is_new_daemon in [false, true] {
            let directory = FaultFs::with(&files);
            let store = hold(&directory);
            let mut login = store.collection("login", &unlocked).unwrap();
            touch(&store, &mut login, TIME);
            let last = directory.files()[LOGIN].clone();
            let name = snapshot(login.generation());
            // The second fault must not replace `.prev`, which alone has this generation then.
            for _ in 0..2 {
                directory.arm(Some(Fault::Next("create", Errno::IO)));
                let failed = touch(&store, &mut login, TIME + DAY).history;
                assert!(matches!(failed, Some(Err(Error::Io { .. }))));
                assert!(!directory.files().contains_key(&name));
                assert!(directory.files()[PREV] == last);
            }

            if is_new_daemon {
                login = store.collection("login", &unlocked).unwrap();
            }

            // The older file is the only one with this generation, so a crash must not take it.
            directory.arm(None);
            assert!(matches!(
                touch(&store, &mut login, TIME + DAY).history,
                Some(Ok(()))
            ));
            assert!(directory.files()[&name] == last);
            for disk in directory.before_each_call() {
                for state in disk.after_power_loss() {
                    let is_there = |name: &str| state.get(name) == Some(&last);
                    assert!(is_there(PREV) || is_there(&name));
                }
            }
        }
    }

    #[test]
    fn an_old_file_gets_a_new_generation() {
        let (mut files, unlocked) = after_days(8);
        let old = files[&snapshot(*snapshots(&files).first().unwrap())].clone();
        let highest = generation(&files, LOGIN) - 1;
        let is_next = |found: u64| found > highest && found < highest + 10;
        // A person put an old file back. A later start sees it as the current one.
        files.insert(LOGIN.to_owned(), old);
        // The checksum of these headers holds, and the MAC does not.
        for number in [u64::MAX - 1, u64::MAX - 2, 1 << 40] {
            let wrong = with_number(&files[PREV], GENERATION, number);
            files.insert(snapshot(number), wrong);
        }

        let directory = FaultFs::with(&files);
        let store = hold(&directory);
        let mut login = store.collection("login", &unlocked).unwrap();
        for day in 20..23 {
            let last = directory.files()[LOGIN].clone();
            touch(&store, &mut login, TIME + day * DAY);
            assert!(is_next(login.generation()));
            assert_eq!(generation(&directory.files(), LOGIN), login.generation());
            let number = generation(&Files::from([(LOGIN.to_owned(), last.clone())]), LOGIN);
            assert!(directory.files()[&snapshot(number)] == last);
        }
    }

    #[test]
    fn an_old_file_gives_no_id_again() {
        let (old, unlocked) = new_store();
        let directory = FaultFs::with(&old);
        let store = hold(&directory);
        let mut login = store.collection("login", &unlocked).unwrap();
        let (item, value) = (meta("new"), secret("new"));
        let insert = Change::Insert(&item, &value);
        let mut last = 0;
        for _ in 0..3 {
            last = store.apply(&mut login, insert, TIME).unwrap().id;
        }

        // The last ID is in the current file alone, so a further change brings it to `.prev`.
        touch(&store, &mut login, TIME);
        directory.put(LOGIN, &old[LOGIN]);
        // The MAC of this one does not hold.
        let wrong = with_number(&old[LOGIN], NEXT_ID, 1 << 40);
        directory.put(&snapshot(1 << 40), &wrong);
        let files = directory.files();
        for is_insert_first in [true, false] {
            let directory = FaultFs::with(&files);
            let store = hold(&directory);
            let mut login = store.collection("login", &unlocked).unwrap();
            if !is_insert_first {
                touch(&store, &mut login, TIME);
                login = store.collection("login", &unlocked).unwrap();
            }

            assert_eq!(
                store.apply(&mut login, insert, TIME).unwrap().id,
                last + 1,
                "{is_insert_first}"
            );
        }
    }

    #[test]
    fn a_full_disk_takes_the_snapshot_and_not_the_change() {
        let (files, unlocked) = after_days(2);
        let mut failed = files.clone();
        failed.remove(&snapshot(generation(&files, PREV))).unwrap();
        let size = files[LOGIN].len();
        let large = secret(&"x".repeat(size * 3));
        // The first change after a failed snapshot writes two of them.
        for (files, is_whole) in [(files, true), (failed, false)] {
            for change in [
                Change::Label("Login"),
                Change::Replace(1, None, Some(&large)),
            ] {
                let run = |room: usize| {
                    let directory = FaultFs::with(&files);
                    let store = hold(&directory);
                    let mut login = store.collection("login", &unlocked).unwrap();
                    directory.leave_room(room);
                    let applied = store.apply(&mut login, change, TIME + 3 * DAY);

                    (directory.files(), applied)
                };
                let (state, applied) = run(size * 20);
                assert!(matches!(applied.unwrap().history, Some(Ok(()))));
                let need = state[LOGIN].len();
                for quarters in 0..=32 {
                    let room = size * quarters / 4;
                    let (state, applied) = run(room);
                    assert_eq!(applied.is_ok(), room >= need, "{room}, {need}: {applied:?}");
                    assert_history(&state);
                    assert!(state.keys().all(|name| !name.starts_with('.')));
                    // The snapshot that comes from `.prev` is the only file with its generation.
                    assert!(state.values().any(|bytes| *bytes == files[PREV]));
                    // Two such generations can need more room than there is.
                    if is_whole {
                        assert!(state.values().any(|bytes| *bytes == files[LOGIN]), "{room}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_full_disk_without_prev_takes_the_change() {
        let (mut files, unlocked) = after_days(2);
        files.remove(PREV);
        let size = files[LOGIN].len();
        for quarters in 4..=12 {
            let directory = FaultFs::with(&files);
            let store = hold(&directory);
            let mut login = store.collection("login", &unlocked).unwrap();
            directory.leave_room(size * quarters / 4);
            touch(&store, &mut login, TIME + 3 * DAY);
        }
    }

    /// The current file after each change, one on each day.
    fn each_day(days: u64) -> (Vec<Vec<u8>>, Files, Unlocked) {
        let (files, unlocked) = new_store();
        let directory = FaultFs::with(&files);
        let store = hold(&directory);
        let mut login = store.collection("login", &unlocked).unwrap();
        let mut states = vec![files[LOGIN].clone()];
        for day in 1..=days {
            touch(&store, &mut login, TIME + day * DAY);
            states.push(directory.files()[LOGIN].clone());
        }

        (states, directory.files(), unlocked)
    }

    #[test]
    fn prev_above_an_old_file_stays() {
        let (states, files, unlocked) = each_day(9);
        let files = with(&files, LOGIN, &states[0]);
        assert!(files[PREV] == states[8]);
        // Also a `.prev` below each of the 7 snapshots gets through the prune.
        for prev in [&states[8], &states[1]] {
            let mut files = with(&files, PREV, prev);
            let name = snapshot(generation(&files, PREV));
            files.remove(&name);
            for time in [TIME, TIME + 20 * DAY] {
                crash(
                    &files,
                    |store| {
                        let mut login = store.collection("login", &unlocked)?;
                        let applied = store.apply(&mut login, Change::Label("Login"), time)?;

                        applied.history.unwrap()
                    },
                    |state, _| {
                        let mut left = state.iter().filter(|(name, _)| !name.starts_with('.'));
                        assert!(left.any(|(_, bytes)| bytes == prev));
                    },
                );
            }

            // Another file has the name of the snapshot. A person must look at it.
            let directory = FaultFs::with(&with(&files, &name, b"broken"));
            let store = hold(&directory);
            let mut login = store.collection("login", &unlocked).unwrap();
            let history = touch(&store, &mut login, TIME).history;
            assert!(matches!(history, Some(Err(Error::Occupied { file })) if file == name));
            let state = directory.files();
            assert!(state[PREV] == *prev && state[&name] == b"broken");
        }
    }

    /// Stores whose `login` a `recover` brings back: a whole file, a broken one and none.
    fn each_loss() -> (Vec<Files>, Unlocked) {
        let (whole, unlocked) = after_days(8);
        let mut broken = whole.clone();
        flip(broken.get_mut(LOGIN).unwrap());
        let mut missing = whole.clone();
        missing.remove(LOGIN);

        (vec![whole, broken, missing], unlocked)
    }

    fn recover(store: &Held, unlocked: &Unlocked) -> Result<(), Error> {
        store.recover(PREV, unlocked, TIME + 9 * DAY)?.result
    }

    /// The bytes that a `recover` can need, or that nothing else holds, are there.
    fn assert_nothing_lost(files: &Files, state: &Files) {
        assert_eq!(state[PREV], files[PREV]);
        let mut left = state.iter().filter(|(name, _)| !name.starts_with('.'));
        let old = files.get(LOGIN);
        assert!(old.is_none_or(|old| left.any(|(_, bytes)| bytes == old)));
        assert!(snapshots(files).is_subset(&snapshots(state)));
        assert!(
            state
                .keys()
                .filter(|name| name.contains(".refused."))
                .count()
                <= 1
        );
        assert_whole_key_files(state);
    }

    fn assert_whole_key_files(state: &Files) {
        for name in KEY_FILES {
            assert!(KeyFile::parse(&state[name]).is_ok());
        }
    }

    #[test]
    fn crash_at_each_point_of_a_recover() {
        let (stores, unlocked) = each_loss();
        for files in stores {
            let expected = read_login(&with(&files, LOGIN, &files[PREV]), &unlocked);
            // Nothing tells the number of a file that is not there.
            let lost = u64::from(files.contains_key(LOGIN));
            let highest = snapshots(&files).into_iter().max().unwrap() + lost;
            let is_done =
                |state: &Files| state.get(LOGIN) != files.get(LOGIN) && state.contains_key(LOGIN);
            crash(
                &files,
                |store| recover(store, &unlocked),
                |state, returned| {
                    assert_nothing_lost(&files, state);
                    assert!(is_done(state) || !returned);
                    crash(
                        state,
                        |store| recover(store, &unlocked),
                        |state, returned| {
                            assert_nothing_lost(&files, state);
                            if is_done(state) {
                                assert!(read_login(state, &unlocked) == expected);
                                assert!(generation(state, LOGIN) > highest);
                                assert_history(state);
                            } else {
                                assert!(!returned);
                            }
                        },
                    );
                },
            );
        }
    }

    #[test]
    fn fault_at_each_point_of_a_recover() {
        let (stores, unlocked) = each_loss();
        for files in stores {
            let expected = read_login(&with(&files, LOGIN, &files[PREV]), &unlocked);
            fail(
                &files,
                |_| (),
                |store, ()| recover(store, &unlocked),
                |directory, (), _| {
                    let state = directory.files();
                    assert_nothing_lost(&files, &state);
                    // Without the new file, a whole old one is in its place.
                    if CollectionFile::parse(files.get(LOGIN).map_or(&[], Vec::as_slice)).is_ok() {
                        let found = generation(&state, LOGIN);
                        assert!(state[LOGIN] == files[LOGIN] || found > generation(&files, LOGIN));
                    }

                    recover(&hold(directory), &unlocked).unwrap();
                    assert!(read_login(&directory.files(), &unlocked) == expected);
                },
            );
        }
    }

    #[test]
    fn a_recover_over_an_old_file_can_go_back() {
        let (files, unlocked) = new_store();
        let directory = FaultFs::with(&files);
        let store = hold(&directory);
        let mut login = store.collection("login", &unlocked).unwrap();
        for day in 1..=9 {
            touch(&store, &mut login, TIME + day * DAY);
        }

        // Each of the 7 snapshots has a higher number than the file that a person put back.
        directory.put(LOGIN, &files[LOGIN]);
        let name = snapshot(generation(&files, LOGIN));
        assert!(!directory.files().contains_key(&name));
        recover(&store, &unlocked).unwrap();
        assert!(directory.files()[&name] == files[LOGIN]);
        assert_eq!(snapshots(&directory.files()).len(), 8);
        // The next change that writes a snapshot removes those beyond 7.
        let mut login = store.collection("login", &unlocked).unwrap();
        touch(&store, &mut login, TIME + 10 * DAY);
        assert_eq!(snapshots(&directory.files()).len(), 7);
    }

    #[test]
    fn a_recover_goes_above_each_number() {
        let (whole, unlocked) = after_days(8);
        let time = TIME + 9 * DAY;
        let highest = generation(&whole, LOGIN);
        let refused = format!("{LOGIN}.refused.1");
        let mut missing = whole.clone();
        missing.remove(LOGIN);
        // Recover the oldest file. Returns the generation, the next item ID and the warnings.
        let run = |files: &Files| {
            let directory = FaultFs::with(files);
            let store = hold(&directory);
            let oldest = snapshot(*snapshots(&whole).first().unwrap());
            let done = store.recover(&oldest, &unlocked, time).unwrap();
            let mut login = store.collection("login", &unlocked).unwrap();
            assert_eq!(login.modified(), time);
            let insert = Change::Insert(&meta("new"), &secret("new"));
            let id = store.apply(&mut login, insert, time).unwrap().id;

            (
                generation(&directory.files(), LOGIN) - 1,
                id,
                Vec::from_iter(done.uncounted),
            )
        };

        let (found, id, uncounted) = run(&whole);
        assert_eq!((found, uncounted), (highest + 1, vec![]));
        // The history alone tells the number, and no file tells that of the missing one.
        let expected = (highest, id, vec![LOGIN.to_owned()]);
        assert_eq!(run(&missing), expected);

        // A header without its key counts while it leaves room, in each place of a broken file.
        let limit = u64::MAX - 1 - (1 << 32);
        for (place, number, is_counted) in [
            (GENERATION, 1 << 40, true),
            (NEXT_ID, 1 << 40, true),
            (GENERATION, limit, true),
            (NEXT_ID, limit, true),
            (GENERATION, limit + 1, false),
            (NEXT_ID, limit + 1, false),
        ] {
            let mut broken = with_number(&whole[LOGIN], place, number);
            *broken.last_mut().unwrap() ^= 1;
            for name in [LOGIN, refused.as_str()] {
                let (found, next, uncounted) = run(&with(&missing, name, &broken));
                let found = if place == GENERATION { found } else { next + 1 };
                assert_eq!(found > number, is_counted, "{name} {place} {number}");
                assert_eq!(uncounted.contains(&name.to_owned()), !is_counted);
            }
        }

        // A file of the history has a MAC, so its header alone is no evidence.
        for name in [PREV.to_owned(), snapshot(1 << 40)] {
            let wrong = with_number(&whole[PREV], GENERATION, 1 << 40);
            assert_eq!(run(&with(&whole, &name, &wrong)).0, highest + 1);
        }
    }

    #[test]
    fn a_recover_writes_over_no_other_snapshot() {
        let (files, unlocked) = after_days(8);
        let name = snapshot(generation(&files, LOGIN));
        for other in [&files[PREV][..], b"broken"] {
            let files = with(&files, &name, other);
            let directory = FaultFs::with(&files);
            let error = recover(&hold(&directory), &unlocked).unwrap_err();
            assert!(matches!(&error, Error::Occupied { file } if *file == name));
            assert!(error.to_string().contains(&name));
            assert!(directory.files() == files);
        }
    }

    #[test]
    fn a_recover_needs_the_unlocked_store() {
        let (files, unlocked) = after_days(1);
        let other = new_store().0;
        for is_moved in [false, true] {
            let directory = FaultFs::with(&files);
            let store = hold(&directory);
            if is_moved {
                directory.move_away();
            } else {
                for name in KEY_FILES {
                    directory.put(name, &other[name]);
                }
            }

            let before = directory.files();
            assert!(matches!(recover(&store, &unlocked), Err(Error::Changed)));
            assert!(directory.files() == before);
        }
    }

    #[test]
    fn a_recover_again_adds_no_second_broken_file() {
        let (files, unlocked) = after_days(1);
        let mut broken = files[LOGIN].clone();
        flip(&mut broken);
        let directory = FaultFs::with(&with(&files, LOGIN, &broken));
        let count = || {
            let files = directory.files();
            files
                .keys()
                .filter(|name| name.contains(".refused."))
                .count()
        };
        // The disk is full after the link, and then the system cannot read the file.
        for is_unreadable in [false, true] {
            directory.arm(Some(Fault::Each("create", Errno::NOSPC)));
            if is_unreadable {
                directory.bad_block(LOGIN, true);
            }

            assert!(recover(&hold(&directory), &unlocked).is_err());
            assert_eq!(count(), 1);
        }

        directory.arm(None);
        recover(&hold(&directory), &unlocked).unwrap();
        assert_eq!(count(), 1);
        // The same bytes in another file.
        directory.put(LOGIN, &broken);
        recover(&hold(&directory), &unlocked).unwrap();
        assert_eq!(count(), 1);
    }

    /// The files with other bytes under one name.
    fn with(files: &Files, name: &str, bytes: &[u8]) -> Files {
        let mut files = files.clone();
        files.insert(name.to_owned(), bytes.to_vec());

        files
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
        let changed: [(&str, Event); 13] = [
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
            ("two broken key files", |fs, _| {
                for name in KEY_FILES {
                    fs.edit(name, |bytes| flip(bytes));
                }
            }),
            ("a broken key file beside another one", |fs, other| {
                fs.edit("keys", |bytes| flip(bytes));
                fs.put("keys.copy", &other["new keys"]);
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
                        matches!(&saved, Err(Error::Changed))
                            || matches!(&saved, Err(Error::Refused { file, .. }) if file == "keys"),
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

    /// A state of a key file, and whether the disk lost the one that opened.
    type KeyEvent = (&'static str, bool, fn(&FaultFs, &str, &Files));

    const KEY_EVENTS: [KeyEvent; 10] = [
        ("whole", false, |_, _, _| {}),
        ("missing", true, |fs, name, _| fs.remove(name)),
        ("decayed", true, |fs, name, _| {
            fs.decay(name, |bytes| flip(bytes));
        }),
        ("a decayed version", true, |fs, name, _| {
            fs.decay(name, |bytes| bytes[8] = 2);
        }),
        ("a bad block", true, |fs, name, _| fs.bad_block(name, true)),
        ("newer", false, |fs, name, other| {
            fs.put(name, &other["newer"]);
        }),
        ("older", false, |fs, name, other| {
            fs.put(name, &other["older"]);
        }),
        ("foreign", false, |fs, name, other| {
            fs.put(name, &other["foreign"]);
        }),
        ("broken by a program", false, |fs, name, _| {
            fs.edit(name, |bytes| flip(bytes));
        }),
        ("a later version", false, |fs, name, _| {
            fs.edit(name, |bytes| bytes[8] = 2);
        }),
    ];

    /// The bytes of the key file that a reader uses.
    fn chosen(files: &Files) -> Option<&Vec<u8>> {
        let parse = |name| {
            let bytes = files.get(name)?;

            Some(KeyFile::parse(bytes).map(|_| bytes))
        };

        match parse("keys") {
            Some(Ok(bytes)) => Some(bytes),
            Some(Err(Reason::Version)) => None,
            _ => parse("keys.copy")?.ok(),
        }
    }

    #[test]
    fn each_pair_of_key_files() {
        // The memory has the second generation of the key file.
        let (mut files, first) = new_store();
        let mut other = Files::from([
            ("older".to_owned(), files["keys"].clone()),
            ("foreign".to_owned(), new_store().0["keys"].clone()),
        ]);
        let directory = FaultFs::with(&files);
        let store = hold(&directory);
        change_password(&store, &first).unwrap();
        files = directory.files();
        let unlocked = store.unlock(&password("two")).unwrap();
        change_password(&store, &unlocked).unwrap();
        other.insert("newer".to_owned(), directory.files()["keys"].clone());

        // Each directory of the same files has the same stamps, so one hash serves all.
        let unlocked = hold(&FaultFs::with(&files))
            .unlock(&password("two"))
            .unwrap();
        for (keys, copy) in KEY_EVENTS
            .iter()
            .flat_map(|keys| KEY_EVENTS.iter().map(move |copy| (keys, copy)))
        {
            let case = format!("keys {}, keys.copy {}", keys.0, copy.0);
            for is_change in [true, false] {
                let directory = FaultFs::with(&files);
                let store = hold(&directory);
                let mut login = store.collection("login", &unlocked).unwrap();
                let events = [("keys", keys), ("keys.copy", copy)];
                let write = |login: &mut Collection| {
                    if is_change {
                        apply(&store, login, |_, _| Change::Label("Login"))
                    } else {
                        store.save(login).map(drop)
                    }
                };
                // The second time meets the files of the first write.
                for _ in 0..2 {
                    for (name, event) in events {
                        event.2(&directory, name, &other);
                    }

                    let mut expected = directory.files();
                    for (name, event) in events {
                        if event.1 {
                            expected.insert(name.to_owned(), files["keys"].clone());
                        }
                    }

                    let opens = chosen(&expected) == Some(&files["keys"]);
                    let result = write(&mut login);
                    assert_eq!(result.is_ok(), opens, "{case}: {result:?}");
                    let found = directory.files();
                    for name in KEY_FILES {
                        assert!(found.get(name) == expected.get(name), "{case}: {name}");
                    }

                    // A refused collection takes no other change.
                    if !opens {
                        break;
                    }
                }
            }
        }
    }

    #[test]
    fn a_stale_copy_replaces_no_broken_keys() {
        let (files, unlocked) = new_store();
        let old = files["keys.copy"].clone();
        let directory = FaultFs::with(&files);
        let store = hold(&directory);
        change_password(&store, &unlocked).unwrap();
        directory.put("keys.copy", &old);
        directory.decay("keys", |bytes| flip(bytes));
        let broken = directory.files()["keys"].clone();

        // The old password opens the copy, and nobody knows that `keys` was newer.
        let unlocked = store.unlock(&password("one")).unwrap();
        let mut login = store.collection("login", &unlocked).unwrap();
        directory.remove("keys.copy");
        apply(&store, &mut login, |_, _| Change::Remove(1)).unwrap();
        assert!(directory.files()["keys"] == broken);
        assert!(directory.files()["keys.copy"] == old);
    }

    #[test]
    fn a_new_password_replaces_no_broken_keys() {
        let (files, unlocked) = new_store();
        let directory = FaultFs::with(&files);
        let store = hold(&directory);
        change_password(&store, &unlocked).unwrap();
        directory.put("keys.copy", &files["keys.copy"]);
        directory.decay("keys", |bytes| flip(bytes));
        let before = directory.files();

        // The old password opens the copy, and only the broken `keys` has the slot of the new one.
        let change = store.change_password(&password("one"), &password("three"), Cost::FLOOR);
        assert!(matches!(change, Err(Error::KeysRefused(_))), "{change:?}");
        assert!(directory.files() == before);

        // The repair gives up the broken `keys`, and then a change goes on.
        let unlocked = store.unlock(&password("one")).unwrap();
        store.repair(&unlocked).unwrap();
        change_password(&store, &store.unlock(&password("one")).unwrap()).unwrap();
        assert!(store.unlock(&password("two")).is_ok());
    }

    /// A store whose two key files are lost, with the open collection.
    fn without_keys(files: &Files, unlocked: &Unlocked) -> (FaultFs, Held, Collection) {
        let directory = FaultFs::with(files);
        let store = hold(&directory);
        let login = store.collection("login", unlocked).unwrap();
        for name in KEY_FILES {
            directory.remove(name);
        }

        (directory, store, login)
    }

    #[test]
    fn crash_at_each_point_of_a_key_write_back() {
        let (files, unlocked) = new_store();
        let (directory, store, mut login) = without_keys(&files, &unlocked);
        directory.arm(None);
        assert!(store.save(&mut login).unwrap().unwrap().is_ok());
        assert!(directory.files() == files);
        for disk in directory.before_each_call() {
            for state in disk.after_power_loss() {
                assert!(state[LOGIN] == files[LOGIN]);
                for name in KEY_FILES {
                    assert!(state.get(name).is_none_or(|bytes| *bytes == files[name]));
                }
            }
        }

        assert_durable(&directory, |state| *state == files);
    }

    #[test]
    fn fault_at_each_point_of_a_key_write_back() {
        let (files, unlocked) = new_store();
        let run = |fault| {
            let (directory, store, mut login) = without_keys(&files, &unlocked);
            directory.arm(fault);
            let result = store
                .save(&mut login)
                .and_then(|saved| saved.unwrap().map_err(Error::NotDurable));

            (directory, store, login, result)
        };
        let calls = run(None).0.before_each_call().len();
        assert!(calls > 12, "{calls} calls");
        for call in 0..calls {
            for fault in [
                Fault::Once(call, Errno::NOSPC),
                Fault::From(call, Errno::NOSPC),
                Fault::Short(call, None),
                Fault::Each("sync directory", Errno::NOSPC),
            ] {
                let (directory, store, mut login, result) = run(Some(fault));
                let found = directory.files();
                assert!(found[LOGIN] == files[LOGIN]);
                match result {
                    // One key file is enough, and a power loss keeps it.
                    Ok(()) => {
                        assert_durable(&directory, |state| chosen(state) == Some(&files["keys"]));
                    }
                    Err(error) => {
                        let error = error.to_string();
                        assert!(error.contains("No space left"), "{fault:?}: {error}");
                    }
                }

                directory.arm(None);
                store.save(&mut login).unwrap();
                assert!(directory.files() == files, "{fault:?}");
            }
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
