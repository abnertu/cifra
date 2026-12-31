//! A keyring whose collection `login` lives in the encrypted store.

use std::io::{self, Write};
use std::{fmt, mem};

use cifra_control::{Code, Report};
use cifra_crypto::Fault;
use cifra_store::{
    Change, Collection, Error, Held, ItemInfo as Info, LockedView, Meta, Reason, Secret, Unlocked,
    numbers,
};
use rustix::io::Errno;

use crate::keyring::{
    Applied, Attributes, CollectionInfo, DEFAULT, Edit, ItemId, ItemInfo, Keyring, LOGIN, NewItem,
    OpenFault, Refusal, StorageFault, StoreReport, Stored, pairs,
};
use crate::memory::{MemoryKeyring, now};

/// The end of the name of each collection file.
const SUFFIX: &str = ".collection";
/// The file of the collection.
const FILE: &str = "login.collection";

/// The collections `login`, on the disk, and `session`, in memory.
///
/// `docs/durability.md` holds the rules. Each change is on the disk before its method returns.
pub struct DurableKeyring {
    store: Held,
    login: Login,
    session: MemoryKeyring,
    /// The result of the last change. `None` before the first one.
    last_write: Option<Result<(), StorageFault>>,
    /// Why the last change that had an older file to keep did not keep it.
    history: Option<StorageFault>,
    /// Whether a change brought back a file that the disk lost.
    healed: bool,
    /// Why a lock dropped a state that the disk does not have. It stays until the daemon ends.
    unsaved: Option<StorageFault>,
}

/// The state of the collection `login`.
enum Login {
    /// The directory holds no store.
    NoStore,
    /// The daemon holds no key and no sealed part.
    Locked(LockedView),
    /// The daemon holds the keys and each sealed part.
    Open(Box<Collection>),
    /// A file has a fault. The text is for the report.
    Stopped(Cause),
}

/// Why a collection is stopped.
enum Cause {
    /// The collection file is missing.
    Missing,
    /// No key file is usable. The report names its state.
    NoKeyFile,
    /// The collection file is refused.
    Refused(Reason),
    /// A call of the system failed.
    Fault(String),
}

impl Cause {
    fn new(error: &Error) -> Self {
        match error {
            Error::Missing { .. } => Self::Missing,
            Error::Refused { file, reason } if file == FILE => Self::Refused(*reason),
            Error::Refused { .. } | Error::NoKeyFile | Error::KeysUnreadable => Self::NoKeyFile,
            error => Self::Fault(error.to_string()),
        }
    }

    /// Whether only the key finds this fault. A look without the key then shows a whole file.
    fn needs_key(&self) -> bool {
        matches!(
            self,
            Self::Refused(Reason::Mac | Reason::Sealed | Reason::Index)
        )
    }
}

impl fmt::Display for Cause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => formatter.write_str("missing"),
            Self::NoKeyFile => formatter.write_str("no key file"),
            Self::Refused(reason) => reason.fmt(formatter),
            Self::Fault(text) => formatter.write_str(text),
        }
    }
}

const STOPPED: Refusal = Refusal::Storage(StorageFault::Stopped);

impl Login {
    /// Look at the directory, and trust no earlier state.
    fn read(store: &Held) -> Self {
        let found = store.file_names().and_then(|names| {
            if names.is_empty() {
                Ok(None)
            } else {
                store.view(LOGIN).map(Some)
            }
        });

        match found {
            Ok(None) => Self::NoStore,
            Ok(Some(view)) => Self::Locked(view),
            Err(error) => Self::Stopped(Cause::new(&error)),
        }
    }

    fn items(&self) -> Result<Vec<Info>, Refusal> {
        match self {
            Self::NoStore => Ok(Vec::new()),
            Self::Locked(view) => Ok(view.items().collect()),
            Self::Open(collection) => Ok(collection.items().collect()),
            Self::Stopped(_) => Err(STOPPED),
        }
    }

    /// The open fields of the item that has `name`.
    fn find(&self, name: &str) -> Result<Info, Refusal> {
        let id = number(name);
        let item = match self {
            Self::NoStore => None,
            Self::Locked(view) => id.and_then(|id| view.item(id)),
            Self::Open(collection) => id.and_then(|id| collection.item(id)),
            // A client must not hear `NoSuchObject` from a stopped collection.
            Self::Stopped(_) => return Err(STOPPED),
        };

        item.ok_or(Refusal::NoSuchObject)
    }

    /// The collection for a secret or a change.
    fn opened(&mut self) -> Result<&mut Collection, Refusal> {
        match self {
            Self::NoStore | Self::Locked(_) => Err(Refusal::IsLocked),
            Self::Open(collection) => Ok(collection),
            Self::Stopped(_) => Err(STOPPED),
        }
    }
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        let storage = match error {
            Error::Limit(rule) => return Self::Limit(rule),
            Error::Invalid(rule) => return Self::Invalid(rule),
            Error::Fault(_) => return Self::Fault("the cryptography or the memory failed"),
            Error::Changed => StorageFault::Changed,
            Error::NoKeyFile => StorageFault::NoKeyFile,
            Error::Refused { file, .. } if file == "keys" => StorageFault::NoKeyFile,
            Error::NotDurable(_) => StorageFault::NotDurable,
            Error::Occupied { .. } => StorageFault::Other {
                step: "write over another file",
                code: None,
            },
            Error::Io { step, error } => match error.raw_os_error().map(Errno::from_raw_os_error) {
                Some(Errno::NOSPC | Errno::DQUOT) => StorageFault::NoSpace,
                Some(Errno::ROFS) => StorageFault::ReadOnly,
                Some(Errno::IO) => StorageFault::InputOutput,
                code => StorageFault::Other {
                    step,
                    code: code.map(Errno::raw_os_error),
                },
            },
            _ => StorageFault::Other {
                step: "write the collection",
                code: None,
            },
        };

        Self::Storage(storage)
    }
}

/// The fault for the report, where no client waits for an answer.
fn storage_fault(error: Error) -> StorageFault {
    match Refusal::from(error) {
        Refusal::Storage(fault) => fault,
        _ => StorageFault::Other {
            step: "write the collection",
            code: None,
        },
    }
}

impl DurableKeyring {
    /// The keyring of the store that this program holds. Its collection is locked, or stopped
    /// when a file has a fault. This writes nothing.
    #[must_use]
    pub fn new(store: Held) -> Self {
        Self {
            login: Login::read(&store),
            store,
            session: MemoryKeyring::session(),
            last_write: None,
            history: None,
            healed: false,
            unsaved: None,
        }
    }

    /// Make one change of `login`. It is on the disk when this returns, or the error says why
    /// not.
    fn change(&mut self, change: Change<'_>) -> Result<Applied<u64>, Refusal> {
        let mut result = self
            .store
            .apply(self.login.opened()?, change, now())
            .map_err(Refusal::from);
        match &mut result {
            Ok(applied) => {
                self.healed |= applied.healed;
                if let Some(kept) = applied.history.take() {
                    self.history = kept.err().map(storage_fault);
                }

                self.last_write = Some(match applied.durable {
                    Ok(()) => Ok(()),
                    Err(_) => Err(StorageFault::NotDurable),
                });
            }
            Err(Refusal::Storage(fault)) => self.last_write = Some(Err(*fault)),
            // The value was at fault, and nothing reached the disk.
            Err(_) => {}
        }

        result.map(|applied| Applied {
            value: applied.id,
            durable: applied.durable.is_ok(),
        })
    }

    /// Bring back a lost file before the memory goes. A fault stops no lock, so it goes to the
    /// log and to the report.
    fn save(&mut self) {
        let Login::Open(open) = &mut self.login else {
            return;
        };
        let fault = match self.store.save(open) {
            Ok(None) => return,
            Ok(Some(durable)) => {
                self.healed = true;
                let result = durable.map_err(|_| StorageFault::NotDurable);
                self.last_write = Some(result);

                result.err()
            }
            Err(error) => Some(storage_fault(error)),
        };
        if let Some(fault) = fault {
            self.unsaved = Some(fault);
            // `eprintln` would panic without a reader, and the lock would not come.
            let _ = writeln!(
                io::stderr(),
                "cifrad: {FILE} does not have the state of the memory at a lock ({fault}): \
                 changes can be lost"
            );
        }
    }

    /// Read the collection with an open key file.
    fn read_open(&self, unlocked: &Unlocked) -> Result<Collection, Error> {
        // The hash ran on the files of the path. They can be others than those of this store.
        self.store.require_unlocked(unlocked)?;

        self.store.collection(LOGIN, unlocked)
    }

    /// Look at the files again after an unlock that failed.
    fn look_again(&mut self, error: &Error) {
        let is_known = matches!(&self.login, Login::Stopped(cause) if cause.needs_key());
        let found = match Cause::new(error) {
            cause if cause.needs_key() => Login::Stopped(cause),
            _ => Login::read(&self.store),
        };
        // Only an unlock clears a fault that only an unlock finds.
        if !(is_known && matches!(found, Login::Locked(_))) {
            self.login = found;
        }
    }
}

impl Keyring for DurableKeyring {
    fn ready(&self) -> Result<(), Refusal> {
        self.login.items().map(drop)
    }

    fn collections(&self) -> Vec<String> {
        let mut names = self.session.collections();
        if self.ready().is_ok() {
            names.insert(0, LOGIN.to_owned());
        }

        names
    }

    fn alias(&self, alias: &str) -> Result<Option<String>, Refusal> {
        if alias == DEFAULT {
            self.ready()?;

            return Ok(Some(LOGIN.to_owned()));
        }

        self.session.alias(alias)
    }

    fn collection(&self, name: &str) -> Result<CollectionInfo, Refusal> {
        if name != LOGIN {
            return self.session.collection(name);
        }

        let (label, created, modified) = match &self.login {
            Login::NoStore => ("Login", 0, 0),
            Login::Locked(view) => (view.label(), view.created(), view.modified()),
            Login::Open(open) => (open.label(), open.created(), open.modified()),
            Login::Stopped(_) => return Err(STOPPED),
        };

        Ok(CollectionInfo {
            label: label.to_owned(),
            locked: !matches!(self.login, Login::Open(_)),
            created,
            modified,
            items: self.login.items()?.iter().map(|item| id(item.id)).collect(),
        })
    }

    fn search(&self, collection: &str, attributes: &Attributes) -> Result<Vec<ItemId>, Refusal> {
        if collection != LOGIN {
            return self.session.search(collection, attributes);
        }

        let found = match &self.login {
            Login::NoStore => Vec::new(),
            Login::Locked(view) => view.search(pairs(attributes)),
            Login::Open(open) => open.search(pairs(attributes)),
            Login::Stopped(_) => return Err(STOPPED),
        };

        Ok(found.into_iter().map(id).collect())
    }

    fn item(&self, id: &ItemId) -> Result<ItemInfo, Refusal> {
        if id.collection != LOGIN {
            return self.session.item(id);
        }

        let item = self.login.find(&id.name)?;
        let (meta, locked) = match &self.login {
            Login::Open(open) => (open.meta(item.id)?, false),
            // The libraries read the label of each item that a search finds (ADR 0013).
            _ => (Meta::new("", [])?, true),
        };

        Ok(ItemInfo {
            meta,
            locked,
            created: item.created,
            modified: item.modified,
        })
    }

    fn secret(&self, id: &ItemId) -> Result<Secret, Refusal> {
        if id.collection != LOGIN {
            return self.session.secret(id);
        }

        let item = self.login.find(&id.name)?;
        match &self.login {
            Login::Open(open) => Ok(open.secret(item.id)?),
            _ => Err(Refusal::IsLocked),
        }
    }

    fn lock(&mut self, collection: &str) -> Result<bool, Refusal> {
        if collection != LOGIN {
            return self.session.lock(collection);
        }

        self.ready()?;
        self.save();
        self.login = match mem::replace(&mut self.login, Login::NoStore) {
            Login::Open(open) => Login::Locked(open.lock()),
            other => other,
        };

        Ok(true)
    }

    fn rename(&mut self, collection: &str, label: String) -> Result<Applied<()>, Refusal> {
        if collection != LOGIN {
            return self.session.rename(collection, label);
        }

        Ok(self.change(Change::Label(&label))?.map(drop))
    }

    fn store(
        &mut self,
        collection: &str,
        item: NewItem,
        replace: bool,
    ) -> Result<Applied<Stored>, Refusal> {
        if collection != LOGIN {
            return self.session.store(collection, item, replace);
        }

        let NewItem { meta, secret } = item;
        let open = self.login.opened()?;
        let same = if replace {
            open.find_same(&meta)?
        } else {
            None
        };

        Ok(match same {
            Some(old) => self
                .change(Change::Replace(old, Some(&meta), Some(&secret)))?
                .map(|number| Stored::Replaced(id(number))),
            None => self
                .change(Change::Insert(&meta, &secret))?
                .map(|number| Stored::Created(id(number))),
        })
    }

    fn edit(&mut self, id: &ItemId, edit: Edit) -> Result<Applied<()>, Refusal> {
        if id.collection != LOGIN {
            return self.session.edit(id, edit);
        }

        let item = self.login.find(&id.name)?;
        let old = self.login.opened()?.meta(item.id)?;
        let (meta, secret) = edit.apply(&old)?;
        let change = Change::Replace(item.id, meta.as_ref(), secret.as_ref());

        Ok(self.change(change)?.map(drop))
    }

    fn delete(&mut self, id: &ItemId) -> Result<Applied<()>, Refusal> {
        if id.collection != LOGIN {
            return self.session.delete(id);
        }

        let item = self.login.find(&id.name)?;

        Ok(self.change(Change::Remove(item.id))?.map(drop))
    }

    fn open(&mut self, hashed: Result<Unlocked, Error>) -> Result<(), OpenFault> {
        let is_open = matches!(self.login, Login::Open(_));
        let opened = hashed.and_then(|unlocked| {
            // The collection in memory can be better than a decayed file, so it stays.
            if is_open {
                Ok(None)
            } else {
                self.read_open(&unlocked).map(Some)
            }
        });

        match opened {
            Ok(None) => Ok(()),
            Ok(Some(collection)) => {
                self.login = Login::Open(Box::new(collection));

                Ok(())
            }
            Err(error) => {
                if !is_open {
                    self.look_again(&error);
                }

                let has_store = !matches!(self.login, Login::NoStore);

                Err(OpenFault {
                    code: code(&error, has_store),
                    text: error.to_string(),
                })
            }
        }
    }

    fn report(&self) -> Option<StoreReport> {
        let mut lines = Report::default();
        let has_store = !matches!(self.login, Login::NoStore);
        if has_store {
            self.report_files(&mut lines);
        }

        match &self.last_write {
            None => lines.add("last write", "none", false),
            Some(Ok(())) => lines.add("last write", "ok", false),
            Some(Err(StorageFault::NotDurable)) => lines.add("last write", "not durable", true),
            Some(Err(fault)) => lines.add("last write", format!("failed ({fault})"), true),
        }

        match &self.history {
            None => lines.add("history", "ok", false),
            Some(fault) => lines.add("history", format!("failed ({fault})"), true),
        }

        lines.add(
            "healed",
            if self.healed { "yes" } else { "no" },
            self.healed,
        );
        match &self.unsaved {
            None => lines.add("unsaved", "no", false),
            Some(fault) => lines.add("unsaved", format!("yes ({fault})"), true),
        }

        Some(StoreReport { has_store, lines })
    }
}

impl DurableKeyring {
    fn report_files(&self, lines: &mut Report) {
        match self.store.check_key_files() {
            Ok(files) => {
                for file in files {
                    lines.add(&file.file, file.describe("whole"), !file.state.is_good());
                }
            }
            Err(error) => lines.add("keys", error, true),
        }

        let count = |word: &str, generation, items| {
            format!("{word} {}", numbers(generation, items, "item"))
        };
        match &self.login {
            Login::NoStore => {}
            Login::Locked(view) => {
                let state = count("locked", view.generation(), view.items().len());
                lines.add(FILE, state, false);
            }
            Login::Open(open) => {
                let state = count("open", open.generation(), open.items().len());
                lines.add(FILE, state, false);
            }
            Login::Stopped(cause) => {
                let hint = match cause {
                    // A restore needs the key, and does not help against a file of a later version.
                    Cause::NoKeyFile | Cause::Fault(_) | Cause::Refused(Reason::Version) => "",
                    Cause::Missing | Cause::Refused(_) => ". Run `cifra recover`",
                };
                lines.add(FILE, format!("stopped ({cause}){hint}"), true);
            }
        }

        match self.store.check() {
            Ok(files) => {
                for file in files.iter().filter(|file| file.file != FILE) {
                    if file.file.ends_with(SUFFIX) {
                        lines.add(&file.file, "not served", false);
                    } else if file.file.starts_with(FILE) {
                        lines.add(&file.file, file.describe("whole"), !file.state.is_good());
                    }
                }
            }
            Err(error) => lines.add("other files", error, true),
        }
    }
}

/// The code for a client of the control socket.
fn code(error: &Error, has_store: bool) -> Code {
    match error {
        Error::Refused {
            reason: Reason::Password,
            ..
        } => Code::WrongPassword,
        _ if !has_store => Code::NoStore,
        Error::Refused { .. }
        | Error::Missing { .. }
        | Error::NoKeyFile
        | Error::KeysUnreadable => Code::Refused,
        Error::Fault(Fault::Resources) => Code::Resources,
        _ => Code::Fault,
    }
}

/// The ID in the name of an item. One item has one name, so `01` names none.
fn number(name: &str) -> Option<u64> {
    if name.starts_with(['0', '+']) {
        return None;
    }

    name.parse().ok()
}

fn id(number: u64) -> ItemId {
    ItemId {
        collection: LOGIN.to_owned(),
        name: number.to_string(),
    }
}
