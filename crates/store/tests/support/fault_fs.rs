//! A file system in memory that knows what a power loss keeps.
//!
//! It gives only what POSIX promises. A name keeps its old or its new entry on its own until a
//! sync of the directory. The bytes of a file are safe only after its sync.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

use cifra_store::vfs::{Found, NewFile, Stamp, Vfs};
use rustix::io::Errno;

/// The names of a directory with the bytes of their files.
pub type Files = BTreeMap<String, Vec<u8>>;

/// The names of a directory, each with the ID of its file. Two names can share one file.
type Table = BTreeMap<String, usize>;

#[derive(Clone)]
struct File {
    bytes: Arc<Vec<u8>>,
    /// Whether a sync succeeded after the last write.
    synced: bool,
    /// Whether a sync failed. The system can then have dropped the bytes, and no later sync
    /// brings them back, whatever it answers.
    dropped: bool,
    changed: i64,
}

/// The state of the disk between two calls.
#[derive(Clone, Default)]
pub struct Disk {
    /// The files by their IDs.
    files: Vec<File>,
    /// The entries that a program sees.
    live: Table,
    /// The entries at the last sync of the directory.
    durable: Table,
    /// Whether the directory has the place of the store, as a program sees it.
    placed: bool,
    /// The same at the last sync of the parent directory.
    durably_placed: bool,
    clock: i64,
}

#[allow(dead_code)] // As for `Fault`.
impl Disk {
    fn touch(&mut self, file: usize) {
        self.clock += 1;
        self.files[file].changed = self.clock;
    }

    fn add(&mut self, bytes: Vec<u8>) -> usize {
        self.files.push(File {
            bytes: Arc::new(bytes),
            synced: false,
            dropped: false,
            changed: 0,
        });
        self.touch(self.files.len() - 1);

        self.files.len() - 1
    }

    /// Each state that a power loss can leave now.
    pub fn after_power_loss(&self) -> BTreeSet<Files> {
        let names: BTreeSet<_> = self.live.keys().chain(self.durable.keys()).collect();
        let mut states = BTreeSet::from([Files::new()]);
        for name in names {
            let mut entries = BTreeSet::new();
            for entry in [self.durable.get(name), self.live.get(name)] {
                match entry {
                    Some(file) => entries.extend(self.files[*file].torn().into_iter().map(Some)),
                    None => {
                        entries.insert(None);
                    }
                }
            }

            states = states
                .iter()
                .flat_map(|state| {
                    entries.iter().map(|entry| {
                        let mut state = state.clone();
                        if let Some(bytes) = entry {
                            state.insert(name.clone(), bytes.clone());
                        }

                        state
                    })
                })
                .collect();
        }

        states
    }

    /// Whether the directory can have the place of the store after a power loss: each answer.
    pub fn places_after_power_loss(&self) -> BTreeSet<bool> {
        BTreeSet::from([self.placed, self.durably_placed])
    }

    /// The files as a program sees them.
    pub fn files(&self) -> Files {
        self.live
            .iter()
            .map(|(name, file)| (name.clone(), self.files[*file].bytes.to_vec()))
            .collect()
    }
}

#[allow(dead_code)] // As for `Fault`.
impl File {
    fn stamp(&self, id: usize) -> Stamp {
        Stamp {
            inode: id as u64,
            size: self.bytes.len() as u64,
            changed: (self.changed, 0),
        }
    }

    /// The bytes that a power loss can leave.
    fn torn(&self) -> BTreeSet<Vec<u8>> {
        let whole = self.bytes.to_vec();
        if self.synced {
            return BTreeSet::from([whole]);
        }

        let half = whole[..whole.len() / 2].to_vec();
        let mut changed = whole.clone();
        if let Some(byte) = changed.last_mut() {
            *byte ^= 1;
        }

        BTreeSet::from([Vec::new(), half, changed, whole])
    }
}

/// How the calls fail. The number is the place of the first failed call, from 0.
#[derive(Clone, Copy, Debug)]
#[allow(dead_code)] // Two test programs share this file, and each one uses a part of it.
pub enum Fault {
    /// One call fails.
    Once(usize, Errno),
    /// The next call with this name fails.
    Next(&'static str, Errno),
    /// Each call with this name fails.
    Each(&'static str, Errno),
    /// Each call from this one on fails, as on a full or dead disk.
    From(usize, Errno),
    /// A write takes half of its bytes, and the next write gives this error or takes the rest.
    Short(usize, Option<Errno>),
}

#[derive(Default)]
struct State {
    disk: Disk,
    /// The disk before each call, from the first `arm` on. A long run without one keeps none.
    before: Option<Vec<Disk>>,
    fault: Option<Fault>,
    /// Each call that failed, in order, without those for the history.
    failed: Vec<(&'static str, Errno)>,
    /// Each failed call for the history of a collection.
    failed_history: Vec<(&'static str, Errno)>,
    /// Whether the last file that got a name or lost one belongs to the history.
    in_history: bool,
    /// The names that are a symbolic link.
    links: BTreeSet<String>,
    /// The names whose read ends early.
    cut: BTreeSet<String>,
    /// The names whose read gives `EIO`.
    bad: BTreeSet<String>,
    moved: bool,
    /// The bytes that all files can have together.
    room: Option<usize>,
}

impl State {
    /// Count a call. Fails when it is its turn.
    fn call(&mut self, name: &'static str) -> Result<(), Errno> {
        let Some(before) = &mut self.before else {
            return Ok(());
        };
        let place = before.len();
        before.push(self.disk.clone());
        let error = match self.fault {
            Some(Fault::Next(wanted, error)) if wanted == name => {
                self.fault = None;

                error
            }
            Some(Fault::Each(wanted, error)) if wanted == name => error,
            Some(Fault::Once(at, error)) if at == place => error,
            Some(Fault::From(at, error)) if at <= place => error,
            Some(Fault::Short(at, Some(error))) if at + 1 == place && name == "write" => error,
            _ => return Ok(()),
        };
        if self.in_history {
            self.failed_history.push((name, error));
        } else {
            self.failed.push((name, error));
        }

        Err(error)
    }

    /// Count a call for a file.
    fn call_for(&mut self, name: &'static str, file: &str) -> Result<(), Errno> {
        self.in_history = [".history.", ".collection.prev", ".collection.snapshot."]
            .iter()
            .any(|part| file.contains(part));

        self.call(name)
    }
}

/// The directory for the store. Each clone is the same directory.
#[derive(Clone, Default)]
pub struct FaultFs(Arc<Mutex<State>>);

#[allow(dead_code)] // As for `Fault`.
impl FaultFs {
    /// A directory whose files are all durable.
    pub fn with(files: &Files) -> Self {
        let directory = Self::default();
        for (name, bytes) in files {
            directory.put(name, bytes);
        }

        directory
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    /// Forget the calls so far, and fail as `fault` says from now on.
    pub fn arm(&self, fault: Option<Fault>) {
        let mut state = self.state();
        state.before = Some(Vec::new());
        state.failed.clear();
        state.failed_history.clear();
        state.fault = fault;
    }

    /// The disk before each call since the last [`FaultFs::arm`].
    pub fn before_each_call(&self) -> Vec<Disk> {
        self.state().before.clone().unwrap_or_default()
    }

    /// Each call that failed, and its error, without the calls for the history.
    pub fn failed(&self) -> Vec<(&'static str, Errno)> {
        self.state().failed.clone()
    }

    /// Each failed call for the history of a collection.
    pub fn failed_history(&self) -> Vec<(&'static str, Errno)> {
        self.state().failed_history.clone()
    }

    pub fn disk(&self) -> Disk {
        self.state().disk.clone()
    }

    pub fn files(&self) -> Files {
        self.disk().files()
    }

    /// Another program puts a file there with a rename.
    pub fn put(&self, name: &str, bytes: &[u8]) {
        let mut state = self.state();
        let disk = &mut state.disk;
        let file = disk.add(bytes.to_vec());
        disk.files[file].synced = true;
        disk.live.insert(name.to_owned(), file);
        disk.durable = disk.live.clone();
        state.links.remove(name);
        state.cut.remove(name);
    }

    /// Another program writes into the file.
    pub fn edit(&self, name: &str, change: impl FnOnce(&mut Vec<u8>)) {
        self.decay(name, change);
        let mut state = self.state();
        let file = state.disk.live[name];
        state.disk.touch(file);
    }

    /// The disk changes the bytes, and no program does.
    pub fn decay(&self, name: &str, change: impl FnOnce(&mut Vec<u8>)) {
        let mut state = self.state();
        let file = state.disk.live[name];
        change(Arc::make_mut(&mut state.disk.files[file].bytes));
    }

    /// The disk gives only the first half of the file.
    pub fn cut_read(&self, name: &str) {
        self.state().cut.insert(name.to_owned());
    }

    /// A block of the file is bad, until `is_bad` is false again.
    pub fn bad_block(&self, name: &str, is_bad: bool) {
        let bad = &mut self.state().bad;
        if is_bad {
            bad.insert(name.to_owned());
        } else {
            bad.remove(name);
        }
    }

    /// Another program removes a file.
    pub fn remove(&self, name: &str) {
        let disk = &mut self.state().disk;
        disk.live.remove(name);
        disk.durable = disk.live.clone();
    }

    /// Another program puts a symbolic link there.
    pub fn link(&self, name: &str) {
        self.state().links.insert(name.to_owned());
    }

    /// Another program puts each of these files back, and the directory to its path.
    pub fn come_back(&self, files: &Files) {
        for (name, bytes) in files {
            self.put(name, bytes);
        }

        self.state().moved = false;
    }

    /// Leave room for this many more bytes. A write that needs more gets `ENOSPC`.
    pub fn leave_room(&self, bytes: usize) {
        let used: usize = self.files().values().map(Vec::len).sum();
        self.state().room = Some(used + bytes);
    }

    /// Another program gives the path to another directory.
    pub fn move_away(&self) {
        self.state().moved = true;
    }
}

impl Vfs for FaultFs {
    fn read(&self, name: &str, cap: usize) -> Result<Option<Found>, Errno> {
        let mut state = self.state();
        let bad = state.bad.contains(name).then_some(Errno::IO);
        let error = state.call_for("read", name).err().or(bad);
        if state.links.contains(name) {
            return Ok(Some(Found::Other));
        }

        // A bad block is behind an open that works. Each other error comes from the open.
        if let Some(error) = error
            && error != Errno::IO
        {
            return Err(error);
        }

        let Some(file) = state.disk.live.get(name) else {
            return error.map_or(Ok(None), Err);
        };
        let content = &state.disk.files[*file];
        let end = if error.is_some() {
            0
        } else if state.cut.contains(name) {
            content.bytes.len() / 2
        } else {
            content.bytes.len()
        };

        Ok(Some(Found::File {
            stamp: content.stamp(*file),
            bytes: content.bytes[..end.min(cap)].to_vec(),
            error,
        }))
    }

    fn create(&self, name: &str) -> Result<Box<dyn NewFile>, Errno> {
        let mut state = self.state();
        state.call_for("create", name)?;
        if state.disk.live.contains_key(name) {
            return Err(Errno::EXIST);
        }

        let file = state.disk.add(Vec::new());
        state.disk.live.insert(name.to_owned(), file);

        Ok(Box::new(Handle {
            directory: self.clone(),
            file,
        }))
    }

    fn rename(&self, from: &str, to: &str) -> Result<(), Errno> {
        let mut state = self.state();
        state.call_for("rename", from)?;
        let file = state.disk.live.remove(from).ok_or(Errno::NOENT)?;
        state.disk.live.insert(to.to_owned(), file);
        state.disk.touch(file);
        // The new file has other blocks.
        state.cut.remove(to);
        state.bad.remove(to);

        Ok(())
    }

    fn link(&self, from: &str, to: &str) -> Result<(), Errno> {
        let mut state = self.state();
        state.call_for("link", from)?;
        let file = *state.disk.live.get(from).ok_or(Errno::NOENT)?;
        if state.disk.live.contains_key(to) {
            return Err(Errno::EXIST);
        }

        state.disk.live.insert(to.to_owned(), file);
        state.disk.touch(file);

        Ok(())
    }

    fn unlink(&self, name: &str) -> Result<(), Errno> {
        let mut state = self.state();
        state.call_for("unlink", name)?;

        state.disk.live.remove(name).map(drop).ok_or(Errno::NOENT)
    }

    fn sync_directory(&self) -> Result<(), Errno> {
        let mut state = self.state();
        state.call("sync directory")?;
        state.disk.durable = state.disk.live.clone();

        Ok(())
    }

    fn list(&self) -> Result<Vec<Vec<u8>>, Errno> {
        let mut state = self.state();
        // A new store lists its empty directory, and a change lists the history.
        state.in_history = !state.disk.live.is_empty();
        state.call("list")?;

        Ok(state
            .disk
            .live
            .keys()
            .map(|name| name.clone().into_bytes())
            .collect())
    }

    fn lock(&self) -> Result<(), Errno> {
        Ok(())
    }

    fn same_place(&self) -> Result<bool, Errno> {
        let mut state = self.state();
        // A change looks at its history before this call.
        state.in_history = false;
        state.call("same place")?;

        Ok(!state.moved)
    }

    fn take_place(&self, _name: &str) -> Result<(), Errno> {
        let mut state = self.state();
        state.call("take place")?;
        state.disk.placed = true;

        Ok(())
    }

    fn sync_parent(&self) -> Result<(), Errno> {
        let mut state = self.state();
        state.call("sync parent")?;
        state.disk.durably_placed = state.disk.placed;

        Ok(())
    }
}

struct Handle {
    directory: FaultFs,
    file: usize,
}

impl NewFile for Handle {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, Errno> {
        let mut state = self.directory.state();
        let place = state.before.as_ref().map_or(0, Vec::len);
        state.call("write")?;
        let used: usize = state.disk.files().values().map(Vec::len).sum();
        if state.room.is_some_and(|room| used + bytes.len() > room) {
            return Err(Errno::NOSPC);
        }

        let count = match state.fault {
            Some(Fault::Short(at, _)) if at == place => bytes.len() / 2,
            _ => bytes.len(),
        };
        let file = &mut state.disk.files[self.file];
        Arc::make_mut(&mut file.bytes).extend(&bytes[..count]);
        file.synced = false;
        state.disk.touch(self.file);

        Ok(count)
    }

    fn sync(&mut self) -> Result<(), Errno> {
        let mut state = self.directory.state();
        let result = state.call("sync");
        let file = &mut state.disk.files[self.file];
        file.dropped |= result.is_err();
        file.synced = !file.dropped;

        result
    }

    fn stamp(&self) -> Result<Stamp, Errno> {
        let mut state = self.directory.state();
        state.call("stamp")?;

        Ok(state.disk.files[self.file].stamp(self.file))
    }
}
