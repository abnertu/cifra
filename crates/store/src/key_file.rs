//! The key file: the master key, sealed one time for each password.

use cifra_crypto::{Cost, Fault, Guarded, Kek, MasterKey, random};

use crate::cursor::Cursor;
use crate::envelope::{self, VERSION};
use crate::{Failure, Reason, limits};

/// The first bytes of a key file.
pub const MAGIC: [u8; 8] = *b"\x89CFK\r\n\x1a\n";
const STORE_ID: usize = 16;
const SALT: usize = 16;

/// The master key, sealed with the key of one password.
#[derive(Clone, PartialEq, Eq)]
struct Slot {
    cost: Cost,
    salt: [u8; SALT],
    nonce: [u8; 24],
    sealed: [u8; 48],
}

impl Slot {
    fn read(fields: &mut Cursor<'_>) -> Result<Self, Reason> {
        let (passes, mib) = (fields.u32()?, fields.u32()?);

        Ok(Self {
            cost: Cost::new(passes, mib).map_err(|_| Reason::Cost)?,
            salt: fields.array()?,
            nonce: fields.array()?,
            sealed: fields.array()?,
        })
    }

    fn write(&self, bytes: &mut Vec<u8>) {
        bytes.extend(self.cost.passes().to_le_bytes());
        bytes.extend(self.cost.mib().to_le_bytes());
        bytes.extend(self.salt);
        bytes.extend(self.nonce);
        bytes.extend(self.sealed);
    }

    /// Seal `master` with a new salt and the key of `password`.
    fn seal(
        store_id: &[u8; STORE_ID],
        master: &MasterKey,
        password: &Guarded,
        cost: Cost,
    ) -> Result<Self, Failure> {
        if !accepts(password) {
            return Err(Failure::Invalid("a password has 1 to 1024 bytes"));
        }

        let mut salt = [0; SALT];
        random(&mut salt);
        let key = Kek::derive(password, &salt, cost)?;
        let ad = associated_data(store_id, cost, &salt);
        let (nonce, sealed) = key.seal_master(master, &ad)?;
        // A slot that does not open would show only at the next unlock.
        let opened = key.open_master(&nonce, &sealed, &ad)?;
        if !opened.is_some_and(|opened| opened.same_as(master)) {
            return Err(Fault::Library.into());
        }

        Ok(Self {
            cost,
            salt,
            nonce,
            sealed,
        })
    }

    /// The content of the slot, which nothing authenticates yet.
    fn open(
        &self,
        store_id: &[u8; STORE_ID],
        password: &Guarded,
    ) -> Result<Option<MasterKey>, Failure> {
        let key = Kek::derive(password, &self.salt, self.cost)?;
        let ad = associated_data(store_id, self.cost, &self.salt);

        Ok(key.open_master(&self.nonce, &self.sealed, &ad)?)
    }
}

/// The data that binds a slot to its store, its version and its cost.
///
/// It leaves out the position and the generation. A slot must stay valid when the file is
/// written again, because the writer has no password for it then.
fn associated_data(store_id: &[u8; STORE_ID], cost: Cost, salt: &[u8; SALT]) -> Vec<u8> {
    let mut data = Vec::from(MAGIC);
    data.extend(VERSION);
    data.extend(store_id);
    data.extend(cost.passes().to_le_bytes());
    data.extend(cost.mib().to_le_bytes());
    data.extend(salt);

    data
}

/// Whether the length of the password is one that the store accepts.
fn accepts(password: &Guarded) -> bool {
    (1..=limits::PASSWORD).contains(&password.len())
}

/// A key file that passed the checks without a key.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyFile {
    store_id: [u8; STORE_ID],
    generation: u64,
    slots: Vec<Slot>,
    bytes: Vec<u8>,
}

impl KeyFile {
    /// Make the key file of a new store, with a new master key and one password.
    ///
    /// # Errors
    ///
    /// `Failure::Invalid` for a password of another length, and `Failure::Fault`.
    pub fn create(password: &Guarded, cost: Cost) -> Result<(Self, MasterKey), Failure> {
        let master = MasterKey::generate()?;
        let mut store_id = [0; STORE_ID];
        random(&mut store_id);
        let slot = Slot::seal(&store_id, &master, password, cost)?;

        Ok((Self::build(store_id, 1, &[slot], &master)?, master))
    }

    /// Read a key file, with the checks without a key.
    ///
    /// # Errors
    ///
    /// The reason to refuse the bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, Reason> {
        let mut fields = envelope::split(bytes, MAGIC, limits::KEY_FILE)?.fields;
        let store_id = fields.array()?;
        let generation = fields.u64()?;
        let count = usize::from(fields.u8()?);
        if !(1..=limits::COUNTER).contains(&generation) || !(1..=limits::SLOTS).contains(&count) {
            return Err(Reason::Limit);
        }

        let slots = (0..count)
            .map(|_| Slot::read(&mut fields))
            .collect::<Result<_, _>>()?;
        fields.end()?;

        Ok(Self {
            store_id,
            generation,
            slots,
            bytes: bytes.to_vec(),
        })
    }

    /// Open the master key. Returns it with the index of the slot that opened.
    ///
    /// This computes one password hash for each slot until one opens. Run it outside a task
    /// that others wait for.
    ///
    /// # Errors
    ///
    /// `Reason::Password` when no slot opens. A slot that opens in a changed file is no
    /// exception: a different answer would let a forged slot test two passwords.
    pub fn unlock(&self, password: &Guarded) -> Result<(MasterKey, usize), Failure> {
        if accepts(password) {
            for (index, slot) in self.slots.iter().enumerate() {
                if let Some(master) = slot.open(&self.store_id, password)?
                    && self.belongs_to(&master)?
                {
                    return Ok((master, index));
                }
            }
        }

        Err(Reason::Password.into())
    }

    /// Put a slot for `password` in the place of the slot at `index`.
    ///
    /// # Errors
    ///
    /// `Failure::Invalid` for another password length, a missing slot or the last generation.
    /// `Reason::Password` when `master` is not the key of this file. `Failure::Fault`.
    pub fn with_slot_replaced(
        &self,
        master: &MasterKey,
        index: usize,
        password: &Guarded,
        cost: Cost,
    ) -> Result<Self, Failure> {
        let mut slots = self.slots.clone();
        let slot = slots.get_mut(index).ok_or(NO_SLOT)?;
        *slot = Slot::seal(&self.store_id, master, password, cost)?;

        self.next(&slots, master)
    }

    /// Add a slot for `password` with the cost of the slot at `keep`. Returns the new place of
    /// that slot too.
    ///
    /// In a full file, the oldest slot but `keep` goes. The new one comes to the end, so the
    /// place of a slot stays its age.
    ///
    /// # Errors
    ///
    /// Those of [`KeyFile::with_slot_replaced`].
    pub fn with_password(
        &self,
        master: &MasterKey,
        keep: usize,
        password: &Guarded,
    ) -> Result<(Self, usize), Failure> {
        let cost = self.slots.get(keep).ok_or(NO_SLOT)?.cost;
        let mut slots = self.slots.clone();
        let mut place = keep;
        if slots.len() >= limits::SLOTS {
            let oldest = usize::from(keep == 0);
            slots.remove(oldest);
            place = keep.saturating_sub(usize::from(oldest < keep));
        }

        slots.push(Slot::seal(&self.store_id, master, password, cost)?);

        Ok((self.next(&slots, master)?, place))
    }

    /// Remove each slot but the one at `index`.
    ///
    /// # Errors
    ///
    /// Those of [`KeyFile::with_slot_replaced`].
    pub fn with_only_slot(&self, master: &MasterKey, index: usize) -> Result<Self, Failure> {
        let slot = self.slots.get(index).ok_or(NO_SLOT)?;

        self.next(std::slice::from_ref(slot), master)
    }

    /// The bytes of the file.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The ID that each collection file of the store has too.
    #[must_use]
    pub fn store_id(&self) -> &[u8; STORE_ID] {
        &self.store_id
    }

    /// The count of the changes, from 1.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The number of passwords that open the file.
    #[must_use]
    pub fn slots(&self) -> usize {
        self.slots.len()
    }

    /// Whether the MAC of the file holds under `master`.
    fn belongs_to(&self, master: &MasterKey) -> Result<bool, Failure> {
        let file = envelope::split(&self.bytes, MAGIC, limits::KEY_FILE)?;

        Ok(master.key_file_mac()?.verify(file.body, file.mac))
    }

    /// The file of the next generation with these slots.
    fn next(&self, slots: &[Slot], master: &MasterKey) -> Result<Self, Failure> {
        // A master key of another store would make a file that opens no collection.
        if !self.belongs_to(master)? {
            return Err(Reason::Password.into());
        }

        let generation = self.generation.saturating_add(1);
        if generation > limits::COUNTER {
            return Err(Failure::Limit("the last generation is reached"));
        }

        Self::build(self.store_id, generation, slots, master)
    }

    /// Write the file and read it again with the reader.
    fn build(
        store_id: [u8; STORE_ID],
        generation: u64,
        slots: &[Slot],
        master: &MasterKey,
    ) -> Result<Self, Failure> {
        let count = u8::try_from(slots.len()).map_err(|_| Reason::Limit)?;
        let mut body = Vec::from(MAGIC);
        body.extend(VERSION);
        body.extend(store_id);
        body.extend(generation.to_le_bytes());
        body.push(count);
        for slot in slots {
            slot.write(&mut body);
        }

        let file = Self::parse(&envelope::finish(body, &master.key_file_mac()?))?;
        // Each slot that the change keeps must have its bytes from before.
        if file.slots != slots || !file.belongs_to(master)? {
            return Err(Reason::Mac.into());
        }

        Ok(file)
    }
}

const NO_SLOT: Failure = Failure::Invalid("the key file has no such slot");
