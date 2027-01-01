//! The keyring of a daemon that has no store yet, because another program is in its place.

use cifra_control::{Code, Report};
use cifra_store::Secret;

use crate::keyring::{
    Applied, Attributes, CollectionInfo, DEFAULT, Edit, Found, ItemId, ItemInfo, KeyState, Keyring,
    LOGIN, LOGIN_LABEL, NewItem, OpenFault, Refusal, StorageFault, StoreReport, Stored,
};

/// It refuses each secret, each search and each password at once, and it reads no file of the store.
/// A client that asks for an unlock waits.
pub struct WaitingKeyring(String);

impl WaitingKeyring {
    /// Another program owns the name of the service.
    #[must_use]
    pub fn name_taken(owner: &str) -> Self {
        Self(format!("name-taken ({owner})"))
    }

    /// Another program holds the store.
    #[must_use]
    pub fn in_use() -> Self {
        Self("in use (another program holds the store)".to_owned())
    }
}

const REFUSAL: Refusal = Refusal::Storage(StorageFault::Stopped);

impl Keyring for WaitingKeyring {
    fn ready(&self) -> Result<(), Refusal> {
        Err(REFUSAL)
    }

    fn collections(&self) -> Vec<String> {
        Vec::new()
    }

    fn alias(&self, alias: &str) -> Result<Option<String>, Refusal> {
        if alias == DEFAULT {
            Ok(Some(LOGIN.to_owned()))
        } else {
            Err(REFUSAL)
        }
    }

    fn front(&self, name: &str) -> Result<(String, bool), Refusal> {
        if name == LOGIN {
            Ok((LOGIN_LABEL.to_owned(), true))
        } else {
            Err(REFUSAL)
        }
    }

    fn collection(&self, _: &str) -> Result<CollectionInfo, Refusal> {
        Err(REFUSAL)
    }

    fn search(&self, _: &str, _: &Attributes) -> Result<Vec<Found>, Refusal> {
        Err(REFUSAL)
    }

    fn item(&self, _: &ItemId) -> Result<ItemInfo, Refusal> {
        Err(REFUSAL)
    }

    fn secret(&self, _: &ItemId) -> Result<Secret, Refusal> {
        Err(REFUSAL)
    }

    fn lock(&mut self, _: &str) -> Result<bool, Refusal> {
        Err(REFUSAL)
    }

    fn rename(&mut self, _: &str, _: String) -> Result<Applied<()>, Refusal> {
        Err(REFUSAL)
    }

    fn store(&mut self, _: &str, _: NewItem, _: bool) -> Result<Applied<Stored>, Refusal> {
        Err(REFUSAL)
    }

    fn edit(&mut self, _: &ItemId, _: Edit) -> Result<Applied<()>, Refusal> {
        Err(REFUSAL)
    }

    fn delete(&mut self, _: &ItemId) -> Result<Applied<()>, Refusal> {
        Err(REFUSAL)
    }

    fn require_store(&self) -> Result<(), OpenFault> {
        Err(OpenFault {
            code: Code::Refused,
            text: format!("the daemon waits: {}", self.0),
        })
    }

    fn key_state(&self) -> KeyState {
        KeyState::Stopped
    }

    fn report(&self) -> Option<StoreReport> {
        let mut lines = Report::default();
        lines.add("waiting", &self.0, true);

        Some(StoreReport {
            has_store: true,
            lines,
        })
    }
}
