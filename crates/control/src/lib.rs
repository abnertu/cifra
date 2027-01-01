//! The frames of the control socket, and the report that one of them carries.
//!
//! `docs/control-socket.md` holds the rules. This crate never sees a password: it reads and
//! writes only the head of a request, and the program moves the payload.

#![forbid(unsafe_code)]

pub mod accounts;
pub mod guard;
pub mod process;

use std::env;
use std::fmt::{self, Display, Write};
use std::ops::RangeInclusive;
use std::path::PathBuf;

/// The size of the head of a request and of an answer.
pub const HEAD: usize = 10;
/// The longest password.
pub const LONGEST_PASSWORD: u32 = 1024;
/// The size of the length before the first password of [`Kind::RepairPassword`].
pub const LENGTH: usize = 4;
/// The payload of [`Kind::RepairPassword`]: a length and two passwords.
const TWO_PASSWORDS: RangeInclusive<u32> = 6..=4 + 2 * LONGEST_PASSWORD;
/// The largest payload of an answer.
pub const LARGEST_ANSWER: u32 = 65_536;

const MAGIC: [u8; 4] = *b"CFCT";
const VERSION: u8 = 1;
/// The name of the last line of a report.
const ATTENTION: &str = "attention";

/// A head that breaks a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

impl Display for Malformed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the frame breaks a rule of the control socket")
    }
}

impl std::error::Error for Malformed {}

/// What a client asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The report.
    Status = 1,
    /// Open the keyring with the password in the payload.
    Unlock = 2,
    /// Drop the keys.
    Lock = 3,
    /// Open the keyring with the password of the login in the payload. This can make the store,
    /// and it changes the key file so that this password opens it.
    UnlockLogin = 4,
    /// Let the new password of the login in the payload open the keyring too.
    AddPassword = 5,
    /// Open the keyring with an old password, and add that of the login. The payload has the
    /// length of the old one, the old one and the new one.
    RepairPassword = 6,
    /// Answer at once. This needs neither the keyring nor the disk.
    Hello = 7,
}

impl Kind {
    const ALL: [Self; 7] = [
        Self::Status,
        Self::Unlock,
        Self::Lock,
        Self::UnlockLogin,
        Self::AddPassword,
        Self::RepairPassword,
        Self::Hello,
    ];
}

/// The head of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    kind: Kind,
    length: u32,
}

impl Request {
    /// A request with a payload of `length` bytes.
    ///
    /// # Errors
    ///
    /// `Malformed` for a password without a byte or above the limit, and for a payload of
    /// another kind.
    pub fn new(kind: Kind, length: usize) -> Result<Self, Malformed> {
        let length = u32::try_from(length).map_err(|_| Malformed)?;
        let is_allowed = match kind {
            Kind::Unlock | Kind::UnlockLogin | Kind::AddPassword => {
                (1..=LONGEST_PASSWORD).contains(&length)
            }
            Kind::RepairPassword => TWO_PASSWORDS.contains(&length),
            Kind::Status | Kind::Lock | Kind::Hello => length == 0,
        };

        if is_allowed {
            Ok(Self { kind, length })
        } else {
            Err(Malformed)
        }
    }

    /// Read a head.
    ///
    /// # Errors
    ///
    /// `Malformed`.
    pub fn decode(head: &[u8]) -> Result<Self, Malformed> {
        let (kind, length) = split(head)?;
        let kind = Kind::ALL
            .into_iter()
            .find(|known| *known as u8 == kind)
            .ok_or(Malformed)?;

        Self::new(kind, length)
    }

    /// The bytes of the head.
    #[must_use]
    pub fn encode(self) -> [u8; HEAD] {
        join(self.kind as u8, self.length)
    }

    /// What the client asks for.
    #[must_use]
    pub fn kind(self) -> Kind {
        self.kind
    }

    /// The size of the payload that follows.
    #[must_use]
    pub fn length(self) -> usize {
        self.length as usize
    }
}

/// How a request ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// It is done.
    Done = 0,
    /// No slot opens with the password.
    WrongPassword = 1,
    /// A file of the store is refused or missing.
    Refused = 2,
    /// The data directory holds no store.
    NoStore = 3,
    /// Another password hash runs.
    Busy = 4,
    /// A lock arrived after the unlock began.
    Superseded = 5,
    /// The system gave no memory for the password hash.
    Resources = 6,
    /// The request breaks a rule.
    Malformed = 7,
    /// Another fault.
    Fault = 8,
    /// The password of the login opens no slot.
    StalePassword = 9,
    /// The keyring is locked, so it takes no new password.
    KeyringLocked = 10,
}

impl Code {
    const ALL: [Self; 11] = [
        Self::Done,
        Self::WrongPassword,
        Self::Refused,
        Self::NoStore,
        Self::Busy,
        Self::Superseded,
        Self::Resources,
        Self::Malformed,
        Self::Fault,
        Self::StalePassword,
        Self::KeyringLocked,
    ];
}

/// The head of an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    code: Code,
    length: u32,
}

impl Answer {
    /// An answer with a payload of `length` bytes.
    ///
    /// # Errors
    ///
    /// `Malformed` for a payload above the limit.
    pub fn new(code: Code, length: usize) -> Result<Self, Malformed> {
        let length = u32::try_from(length).map_err(|_| Malformed)?;

        if length <= LARGEST_ANSWER {
            Ok(Self { code, length })
        } else {
            Err(Malformed)
        }
    }

    /// Read a head.
    ///
    /// # Errors
    ///
    /// `Malformed`.
    pub fn decode(head: &[u8]) -> Result<Self, Malformed> {
        let (code, length) = split(head)?;
        let code = Code::ALL
            .into_iter()
            .find(|known| *known as u8 == code)
            .ok_or(Malformed)?;

        Self::new(code, length)
    }

    /// The bytes of the head.
    #[must_use]
    pub fn encode(self) -> [u8; HEAD] {
        join(self.code as u8, self.length)
    }

    /// How the request ended.
    #[must_use]
    pub fn code(self) -> Code {
        self.code
    }

    /// The size of the payload that follows.
    #[must_use]
    pub fn length(self) -> usize {
        self.length as usize
    }
}

/// The byte after the version, and the length of the payload.
fn split(head: &[u8]) -> Result<(u8, usize), Malformed> {
    let head: &[u8; HEAD] = head.try_into().map_err(|_| Malformed)?;
    let [m0, m1, m2, m3, version, kind, l0, l1, l2, l3] = *head;
    if [m0, m1, m2, m3] != MAGIC || version != VERSION {
        return Err(Malformed);
    }

    let length = u32::from_le_bytes([l0, l1, l2, l3]);

    Ok((kind, usize::try_from(length).map_err(|_| Malformed)?))
}

fn join(kind: u8, length: u32) -> [u8; HEAD] {
    let [m0, m1, m2, m3] = MAGIC;
    let [l0, l1, l2, l3] = length.to_le_bytes();

    [m0, m1, m2, m3, VERSION, kind, l0, l1, l2, l3]
}

/// The report of the daemon, one fact in each line.
///
/// It holds no label, no attribute and no secret, because each user of the terminal sees it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    lines: String,
    attention: usize,
}

impl Report {
    /// Add a line. `needs_person` tells whether a person must look at it.
    pub fn add(&mut self, name: &str, state: impl Display, needs_person: bool) {
        // A write into a string does not fail.
        let _ = writeln!(self.lines, "{name}: {state}");
        self.attention = self.attention.saturating_add(usize::from(needs_person));
    }

    /// Add the lines of another report.
    pub fn extend(&mut self, other: &Self) {
        self.lines.push_str(&other.lines);
        self.attention = self.attention.saturating_add(other.attention);
    }
}

impl Display for Report {
    /// The lines, and then the count of those that need a person.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(formatter, "{}{ATTENTION}: {}", self.lines, self.attention)
    }
}

/// Whether a report has a line that needs a person. A text without the count needs one too.
#[must_use]
pub fn needs_person(report: &str) -> bool {
    let count = report
        .lines()
        .last()
        .and_then(|line| line.strip_prefix(ATTENTION)?.strip_prefix(": "));

    count != Some("0")
}

/// The directory of the store, as the XDG Base Directory Specification says. `None` when neither
/// `XDG_DATA_HOME` nor `HOME` is set.
#[must_use]
pub fn data_directory() -> Option<PathBuf> {
    absolute("XDG_DATA_HOME")
        .or_else(|| absolute("HOME").map(|home| home.join(".local/share")))
        .map(|data| data.join("cifra"))
}

/// The directory of the control socket. `None` without `XDG_RUNTIME_DIR`.
#[must_use]
pub fn socket_directory() -> Option<PathBuf> {
    absolute("XDG_RUNTIME_DIR").map(|runtime| runtime.join("cifra"))
}

/// The name of the control socket in its directory.
pub const SOCKET: &str = "control";

/// The path in a variable. The specification says to ignore a relative one.
fn absolute(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}
