//! The data directory as a set of system calls.
//!
//! The store reaches its directory only through [`Vfs`]. A test puts a model behind it, which
//! knows what a power loss keeps. A direct call elsewhere is a write that no such test sees.

use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, CWD, Dir, FileType, FlockOperation, Mode, OFlags, Stat};
use rustix::io::{Errno, retry_on_intr};
use rustix::{fs, io, process};

use crate::error::Error;

/// Each file belongs to the user alone.
const PRIVATE: Mode = Mode::RUSR.union(Mode::WUSR);

/// What tells a file from the one that a program puts in its place.
///
/// A decayed block changes no field. A program that writes, cuts, renames or replaces the file
/// changes one of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    /// The number of the file in its file system.
    pub inode: u64,
    /// The size in bytes.
    pub size: u64,
    /// The time of the last change of the file, in seconds and nanoseconds.
    pub changed: (i64, i64),
}

/// What is behind a name of the directory.
pub enum Found {
    /// A symbolic link, or no regular file.
    Other,
    /// A regular file.
    File {
        /// The state of the file before the read.
        stamp: Stamp,
        /// What the read gave.
        bytes: Vec<u8>,
        /// The error that ended the read before its end.
        error: Option<Errno>,
    },
}

/// The calls of the store on its directory. No method does more than its comment says, so a
/// model can stop between two of them.
pub trait Vfs: Send {
    /// Open the file, read its stamp, and read at most `cap` bytes. `None` for a missing name.
    ///
    /// # Errors
    ///
    /// The error of a file that does not open.
    fn read(&self, name: &str, cap: usize) -> Result<Option<Found>, Errno>;

    /// Make a new file for the user alone.
    ///
    /// # Errors
    ///
    /// `Errno::EXIST` for a name that exists, and each error of the system.
    fn create(&self, name: &str) -> Result<Box<dyn NewFile>, Errno>;

    /// Give a file another name. It takes the place of a file that has that name.
    ///
    /// # Errors
    ///
    /// The error of the system.
    fn rename(&self, from: &str, to: &str) -> Result<(), Errno>;

    /// Give a file a second name. A file that has this name stays, with `EEXIST`.
    ///
    /// # Errors
    ///
    /// The error of the system.
    fn link(&self, from: &str, to: &str) -> Result<(), Errno>;

    /// Remove a name.
    ///
    /// # Errors
    ///
    /// The error of the system.
    fn unlink(&self, name: &str) -> Result<(), Errno>;

    /// Make each entry of the directory durable.
    ///
    /// # Errors
    ///
    /// The error of the system.
    fn sync_directory(&self) -> Result<(), Errno>;

    /// The names in the directory, but `.` and `..`.
    ///
    /// # Errors
    ///
    /// The error of the system.
    fn list(&self) -> Result<Vec<Vec<u8>>, Errno>;

    /// Lock the directory for one writer, without waiting. The lock ends with the value.
    ///
    /// # Errors
    ///
    /// `Errno::WOULDBLOCK` while another program holds it, and each error of the system.
    fn lock(&self) -> Result<(), Errno>;

    /// Whether the path still names this directory. A tool can put another one there.
    ///
    /// # Errors
    ///
    /// The error of the system.
    fn same_place(&self) -> Result<bool, Errno>;

    /// Give the directory the name `name` beside its own, in one step. This replaces nothing but an
    /// empty directory.
    ///
    /// # Errors
    ///
    /// `Errno::NOTEMPTY` or `Errno::EXIST` for a directory with a file, and each error of the system.
    fn take_place(&self, name: &str) -> Result<(), Errno>;

    /// Make the name of the directory durable.
    ///
    /// # Errors
    ///
    /// The error of the system.
    fn sync_parent(&self) -> Result<(), Errno>;
}

/// A file that [`Vfs::create`] made.
pub trait NewFile {
    /// Add bytes to the end. Returns how many of them the file took.
    ///
    /// # Errors
    ///
    /// The error of the system.
    fn write(&mut self, bytes: &[u8]) -> Result<usize, Errno>;

    /// Make the bytes durable.
    ///
    /// # Errors
    ///
    /// The error of the system. A later success then says nothing, because the system can have
    /// dropped the bytes.
    fn sync(&mut self) -> Result<(), Errno>;

    /// The stamp of the file now. A rename changes it.
    ///
    /// # Errors
    ///
    /// The error of the system.
    fn stamp(&self) -> Result<Stamp, Errno>;
}

/// The directory on the disk.
pub struct RealFs {
    directory: OwnedFd,
    path: PathBuf,
}

impl RealFs {
    /// Open the directory.
    ///
    /// # Errors
    ///
    /// `Error::Directory` for a link, another owner, or a mode with a bit for others.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let directory =
            fs::openat(CWD, path, flags, Mode::empty()).map_err(|error| match error {
                Errno::LOOP | Errno::NOTDIR => Error::Directory,
                error => Error::at("open the data directory")(error),
            })?;
        let status = fs::fstat(&directory).map_err(Error::at("read the data directory"))?;
        let others = Mode::RWXG | Mode::RWXO;
        if status.st_uid != process::getuid().as_raw()
            || Mode::from_raw_mode(status.st_mode).intersects(others)
        {
            return Err(Error::Directory);
        }

        Ok(Self {
            directory,
            path: path.to_owned(),
        })
    }
}

impl Vfs for RealFs {
    fn read(&self, name: &str, cap: usize) -> Result<Option<Found>, Errno> {
        // Without `NONBLOCK`, a FIFO stops the reader here until someone writes to it.
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = match fs::openat(&self.directory, name, flags, Mode::empty()) {
            Ok(file) => file,
            Err(Errno::NOENT) => return Ok(None),
            // A link and a socket.
            Err(Errno::LOOP | Errno::NXIO) => return Ok(Some(Found::Other)),
            Err(error) => return Err(error),
        };
        let status = fs::fstat(&file)?;
        if FileType::from_raw_mode(status.st_mode) != FileType::RegularFile {
            return Ok(Some(Found::Other));
        }

        let mut bytes = Vec::new();
        let read = File::from(file)
            .take(u64::try_from(cap).unwrap_or(u64::MAX))
            .read_to_end(&mut bytes);

        Ok(Some(Found::File {
            stamp: stamp(&status),
            bytes,
            // Only a buffer without memory gives an error without a code. As `EIO`, it would be a
            // fault of the disk, and a reader would go on with an old copy.
            error: read
                .err()
                .map(|error| Errno::from_io_error(&error).unwrap_or(Errno::NOMEM)),
        }))
    }

    fn create(&self, name: &str) -> Result<Box<dyn NewFile>, Errno> {
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;

        Ok(Box::new(RealFile(fs::openat(
            &self.directory,
            name,
            flags,
            PRIVATE,
        )?)))
    }

    fn rename(&self, from: &str, to: &str) -> Result<(), Errno> {
        fs::renameat(&self.directory, from, &self.directory, to)
    }

    fn link(&self, from: &str, to: &str) -> Result<(), Errno> {
        fs::linkat(&self.directory, from, &self.directory, to, AtFlags::empty())
    }

    fn unlink(&self, name: &str) -> Result<(), Errno> {
        fs::unlinkat(&self.directory, name, AtFlags::empty())
    }

    fn sync_directory(&self) -> Result<(), Errno> {
        fs::fsync(&self.directory)
    }

    fn list(&self) -> Result<Vec<Vec<u8>>, Errno> {
        let mut names = Vec::new();
        for entry in Dir::read_from(&self.directory)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if name != b"." && name != b".." {
                names.push(name.to_vec());
            }
        }

        Ok(names)
    }

    fn lock(&self) -> Result<(), Errno> {
        // A tool can replace a lock file and give a second writer the lock. The directory needs
        // no such file, and no right to write.
        fs::flock(&self.directory, FlockOperation::NonBlockingLockExclusive)
    }

    fn same_place(&self) -> Result<bool, Errno> {
        let there = match fs::lstat(&self.path) {
            Ok(there) => there,
            Err(Errno::NOENT) => return Ok(false),
            Err(error) => return Err(error),
        };
        let here = fs::fstat(&self.directory)?;

        Ok((there.st_dev, there.st_ino) == (here.st_dev, here.st_ino))
    }

    fn take_place(&self, name: &str) -> Result<(), Errno> {
        fs::renameat(CWD, &self.path, CWD, self.path.with_file_name(name))
    }

    fn sync_parent(&self) -> Result<(), Errno> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;

        // This also names the parent when the directory has another name by now.
        fs::fsync(fs::openat(&self.directory, "..", flags, Mode::empty())?)
    }
}

/// A new file on the disk.
struct RealFile(OwnedFd);

impl NewFile for RealFile {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, Errno> {
        retry_on_intr(|| io::write(&self.0, bytes))
    }

    fn sync(&mut self) -> Result<(), Errno> {
        fs::fsync(&self.0)
    }

    fn stamp(&self) -> Result<Stamp, Errno> {
        fs::fstat(&self.0).map(|status| stamp(&status))
    }
}

fn stamp(status: &Stat) -> Stamp {
    Stamp {
        inode: status.st_ino,
        size: u64::try_from(status.st_size).unwrap_or_default(),
        changed: (
            status.st_ctime,
            i64::try_from(status.st_ctime_nsec).unwrap_or_default(),
        ),
    }
}
