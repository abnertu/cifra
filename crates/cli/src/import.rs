//! Bring the items of a keyring file of gnome-keyring into a new store, and compare the two.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use cifra_control::accounts::{self, ACCOUNTS};
use cifra_control::guard::holds_keyrings;
use cifra_crypto::{Cost, Guarded, SecretBytes};
use cifra_legacy::{Error as Refusal, Item, Kind, LARGEST, Sealed};
use cifra_store::{Error, Meta, NewStore, Place, Secret, Store, numbers};
use rustix::fs::{Mode, OFlags, open};
use rustix::io::Errno;
use rustix::process::getuid;

use crate::password::Passwords;
use crate::{Failure, GUARDED, announce, control, data_directory, now, print};

/// The content type that gnome-keyring answers for each item. Its file has none.
const CONTENT_TYPE: &str = "text/plain";
/// The collection that takes the items.
const LOGIN: &str = "login";
const KINDS: [Kind; 6] = [
    Kind::Generic,
    Kind::Network,
    Kind::Note,
    Kind::Chained,
    Kind::EncryptionKey,
    Kind::PkStorage,
];

/// Make a store with the items of the file, and compare the two.
pub fn import(path: &Path, cost: Cost) -> Result<(), Failure> {
    let source = Source::find(path)?;
    let directory = data_directory()?;
    let place = Place::take(&directory).map_err(|error| match error {
        Error::InUse => Failure::Other(format!(
            "in use: a daemon runs on the empty directory {}. Stop it, and import again",
            directory.display()
        )),
        error => error.into(),
    })?;
    let bytes = source.read()?;
    let password = source.ask(&bytes)?;
    let old = source.open(&bytes, &password)?;
    place.fill(fill(&old, &password, cost)?)?;

    print(&old.describe())?;
    announce(&format!(
        "created {}, with the password of the old keyring",
        directory.display()
    ));

    // Both come from the disk again, and not from the memory of this import.
    let old = source.open(&source.read()?, &password)?;

    compare(&old, &Store::open(&directory)?, &password)
}

/// Do all of an import but the writes, and print the counts.
pub fn dry_run(path: &Path) -> Result<(), Failure> {
    let source = Source::find(path)?;
    let bytes = source.read()?;
    let password = source.ask(&bytes)?;
    let old = source.open(&bytes, &password)?;
    // The items can also pass a limit together. This store is never written, so its cost is the lowest.
    drop(fill(&old, &password, Cost::FLOOR)?);

    print(&old.describe())
}

/// Compare the file with the store, and with what a daemon serves.
pub fn verify(path: &Path) -> Result<(), Failure> {
    let source = Source::find(path)?;
    let directory = data_directory()?;
    let store = Store::open(&directory)?;
    let served = control::served(&directory)?;
    let bytes = source.read()?;
    let password = source.ask(&bytes)?;
    let old = source.open(&bytes, &password)?;
    if let Some(served) = served {
        let view = store.view(LOGIN)?;
        let state = numbers(view.generation(), view.items().len(), "item");
        if served != state {
            return Err(Failure::Other(format!(
                "the daemon has {served}, and the disk has {state}. When no program stores a \
                 secret now, restart the daemon and try again"
            )));
        }
    }

    compare(&old, &store, &password)
}

/// The keyring file, in a directory without a link.
struct Source {
    directory: PathBuf,
    name: PathBuf,
}

impl Source {
    /// Look where the file is, and refuse the real keyrings. This opens no file.
    fn find(path: &Path) -> Result<Self, Failure> {
        let fault = |error| Failure::Other(format!("cannot find {}: {error}", path.display()));
        let name = path
            .file_name()
            .ok_or_else(|| Failure::Other(format!("{} names no file", path.display())))?;
        let directory = match path.parent() {
            Some(directory) if !directory.as_os_str().is_empty() => directory,
            _ => Path::new("."),
        };
        let directory = fs::canonicalize(directory).map_err(fault)?;
        if !cfg!(feature = "fixture") {
            let accounts = fs::read(ACCOUNTS).unwrap_or_default();
            let home = accounts::home(&accounts, getuid().as_raw());
            // Without a home to compare with, each file can be a real one.
            if home.is_none_or(|home| holds_keyrings(&directory, home)) {
                return Err(Failure::Refused(
                    GUARDED,
                    "refused: this build reads no file of the keyring directory of a user"
                        .to_owned(),
                ));
            }
        }

        Ok(Self {
            directory,
            name: name.into(),
        })
    }

    /// Read the whole file. gnome-keyring replaces it in one step, so this is one state of it.
    fn read(&self) -> Result<Vec<u8>, Failure> {
        let fault = |error| Failure::Other(format!("cannot read {}: {error}", self.name.display()));
        // A pipe would block the open without the last flag.
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let file = match open(self.directory.join(&self.name), flags, Mode::empty()) {
            Ok(file) => File::from(file),
            Err(Errno::LOOP) => {
                return Err(Failure::Other(format!(
                    "{} is a link. Name the file itself",
                    self.name.display()
                )));
            }
            Err(error) => return Err(fault(error.into())),
        };
        if !file.metadata().map_err(fault)?.is_file() {
            return Err(fault(ErrorKind::InvalidInput.into()));
        }

        // One byte more than the limit, so that the parser sees a file that is too large.
        let most = u64::try_from(LARGEST).unwrap_or(u64::MAX).saturating_add(1);
        let mut bytes = Vec::new();
        file.take(most).read_to_end(&mut bytes).map_err(fault)?;

        Ok(bytes)
    }

    /// Check what needs no password, and then ask for it.
    fn ask(&self, bytes: &[u8]) -> Result<Guarded, Failure> {
        Sealed::parse(bytes).map_err(|refusal| self.refuse(&refusal))?;

        Passwords::open()?.read(&format!("Password of {}", self.name.display()))
    }

    /// The items as Cifra stores them.
    fn open(&self, bytes: &[u8], password: &Guarded) -> Result<Old, Failure> {
        let sealed = Sealed::parse(bytes).map_err(|refusal| self.refuse(&refusal))?;
        let items = sealed
            .open(password)
            .map_err(|refusal| self.refuse(&refusal))?;
        let count = |is_counted: fn(&Item) -> usize| {
            items.iter().map(is_counted).fold(0, usize::saturating_add)
        };
        let types = KINDS
            .iter()
            .map(|kind| (kind, items.iter().filter(|item| item.head.kind == *kind)))
            .map(|(kind, items)| (kind.name(), items.count()))
            .filter(|(_, count)| *count > 0)
            .map(|(kind, count)| format!("{kind} {count}"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut old = Old {
            types,
            numbers: count(|item| item.numbers),
            access: count(|item| usize::from(item.access > 0)),
            timeouts: usize::from(sealed.has_lock_timeout()),
            others: self.count_others()?,
            items: Vec::new(),
        };
        let all = items.len();
        // The numbers that the import gives to the items.
        for (place, item) in (1..).zip(items) {
            old.items.extend(convert(place, item));
        }

        let above = all.saturating_sub(old.items.len());
        if above > 0 {
            return Err(Failure::Refused(
                6,
                format!(
                    "{}: items above a limit: {above}. Cifra takes a label of 1024 bytes, a secret \
                     of 1 MiB, and 64 attributes with names of 256 and values of 4096 bytes",
                    self.name.display()
                ),
            ));
        }

        Ok(old)
    }

    /// The number of other keyring files. Their items stay there.
    fn count_others(&self) -> Result<usize, Failure> {
        let names = fs::read_dir(&self.directory)
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .map_err(|error| {
                Failure::Other(format!("cannot list {}: {error}", self.directory.display()))
            })?;

        Ok(names
            .iter()
            .map(|entry| PathBuf::from(entry.file_name()))
            .filter(|name| *name != self.name)
            .filter(|name| name.extension().is_some_and(|end| end == "keyring"))
            .count())
    }

    fn refuse(&self, refusal: &Refusal) -> Failure {
        let status = match refusal {
            Refusal::Password => 5,
            Refusal::Fault(_) => 1,
            _ => 6,
        };

        Failure::Refused(status, format!("{}: {refusal}", self.name.display()))
    }
}

/// An item of one side of the comparison.
struct Entry {
    /// The ID in its own file.
    id: u64,
    /// The ID that an import gives to an item of the old file, and the own one in the store.
    place: u64,
    created: u64,
    modified: u64,
    meta: Meta,
    secret: Secret,
}

/// What the old file has.
struct Old {
    items: Vec<Entry>,
    types: String,
    numbers: usize,
    access: usize,
    timeouts: usize,
    others: usize,
}

impl Old {
    /// The counts, without a label, an attribute or a secret.
    fn describe(&self) -> String {
        let types = if self.types.is_empty() {
            "none"
        } else {
            &self.types
        };

        // A file with another count than 0 at the two last but one lines gives no items.
        format!(
            "items: {}\n\
             types: {types}\n\
             attributes that are numbers: {}\n\
             access lists left out: {}\n\
             lock timeouts left out: {}\n\
             unknown records: 0\n\
             items above a limit: 0\n\
             other keyring files here: {}\n",
            self.items.len(),
            self.numbers,
            self.access,
            self.timeouts,
            self.others,
        )
    }
}

/// Take the item as Cifra stores it. `None` when it passes a limit.
fn convert(place: u64, item: Item) -> Option<Entry> {
    let attributes = item
        .attributes
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()));

    Some(Entry {
        id: item.head.id.into(),
        place,
        created: item.created,
        modified: item.modified,
        meta: Meta::new(&item.label, attributes).ok()?,
        secret: Secret::new(CONTENT_TYPE, item.secret).ok()?,
    })
}

/// A new store with the items, in memory.
fn fill(old: &Old, password: &Guarded, cost: Cost) -> Result<NewStore, Failure> {
    let mut store = NewStore::make(password, cost, now()?)?;
    for item in &old.items {
        store
            .add(&item.meta, &item.secret, item.created, item.modified)
            .map_err(|error| match error {
                Error::Limit(rule) => Failure::Refused(6, rule.to_owned()),
                error => error.into(),
            })?;
    }

    Ok(store)
}

/// What two items must have in common in one step of the comparison.
#[derive(Default, PartialEq, Eq, PartialOrd, Ord)]
struct Common<'a> {
    place: Option<u64>,
    created: Option<u64>,
    attributes: Option<Vec<(&'a str, &'a str)>>,
    /// The label, the secret and the time of the last change.
    rest: Option<(&'a str, &'a [u8], u64)>,
}

impl Entry {
    fn whole(&self) -> Common<'_> {
        Common {
            created: Some(self.created),
            rest: Some((
                self.meta.label(),
                SecretBytes::expose(self.secret.value()),
                self.modified,
            )),
            ..self.same_attributes()
        }
    }

    fn same_attributes(&self) -> Common<'_> {
        Common {
            attributes: Some(self.meta.attributes().collect()),
            ..Common::default()
        }
    }

    fn same_place(&self) -> Common<'_> {
        Common {
            place: Some(self.place),
            created: Some(self.created),
            ..Common::default()
        }
    }
}

/// The steps that find the other side of an item. The first two find an equal one.
///
/// A store keeps the IDs that the import gave, so the place finds an item with new attributes. An
/// old file that changed has other places, and then the attributes find it.
const STEPS: [fn(&Entry) -> Common<'_>; 4] = [
    |item| Common {
        place: Some(item.place),
        ..item.whole()
    },
    Entry::whole,
    Entry::same_place,
    Entry::same_attributes,
];
/// The number of the steps that find an equal item.
const EQUAL: usize = 2;

/// Print how the items of the old file and those of the store differ.
fn compare(old: &Old, store: &Store, password: &Guarded) -> Result<(), Failure> {
    let unlocked = store.unlock(password)?;
    let login = store.collection(LOGIN, &unlocked)?;
    let damaged =
        |failure: cifra_store::Failure| Failure::Refused(6, format!("login.collection: {failure}"));
    let mut new = Vec::new();
    for item in login.items() {
        new.push(Entry {
            id: item.id,
            place: item.id,
            created: item.created,
            modified: item.modified,
            meta: login.meta(item.id).map_err(damaged)?,
            secret: login.secret(item.id).map_err(damaged)?,
        });
    }

    let mut left: Vec<&Entry> = old.items.iter().collect();
    let mut free: Vec<&Entry> = new.iter().collect();
    let mut same: usize = 0;
    let mut different = BTreeMap::new();
    for (step, common) in STEPS.iter().enumerate() {
        let mut others: BTreeMap<Common<'_>, VecDeque<&Entry>> = BTreeMap::new();
        for item in free {
            others.entry(common(item)).or_default().push_back(item);
        }

        left.retain(|item| {
            let other = others.get_mut(&common(item)).and_then(VecDeque::pop_front);
            match other {
                None => return true,
                Some(_) if step < EQUAL => same = same.saturating_add(1),
                Some(other) => {
                    different.insert(item.id, other.id);
                }
            }

            false
        });
        free = others.into_values().flatten().collect();
    }

    let mut lines = format!(
        "same: {same}\ndifferent: {}\nmissing: {}\nonly in Cifra: {}\n",
        different.len(),
        left.len(),
        free.len()
    );
    // A write into a string does not fail.
    for (one, other) in &different {
        let _ = writeln!(
            lines,
            "different: item {one} of the old file, item {other} of Cifra"
        );
    }

    for item in &left {
        let _ = writeln!(lines, "missing: item {} of the old file", item.id);
    }

    print(&lines)?;

    if different.is_empty() && left.is_empty() {
        Ok(())
    } else {
        Err(Failure::Reported)
    }
}
