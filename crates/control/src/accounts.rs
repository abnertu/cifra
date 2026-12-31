//! The accounts of this machine, for a login that the keyring follows.

/// The file with the accounts.
pub const ACCOUNTS: &str = "/etc/passwd";

/// Whose password PAM checked, from the view of the real user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Account {
    /// That of the real user.
    Own,
    /// That of another user, such as in `su`.
    Another,
    /// The file has neither the name nor the user ID, so nothing tells whether they belong
    /// together.
    Unknown,
}

/// Compare a name with the ID of the real user, in the bytes of [`ACCOUNTS`].
///
/// The first line with the name decides, as in the C library.
#[must_use]
pub fn account(accounts: &[u8], name: &[u8], user: u32) -> Account {
    match lines(accounts).find(|(found, _)| *found == name) {
        Some((_, id)) if id == Some(user) => Account::Own,
        Some(_) => Account::Another,
        None if has_account(accounts, user) => Account::Another,
        None => Account::Unknown,
    }
}

/// Whether the bytes of [`ACCOUNTS`] have a line for this user ID.
#[must_use]
pub fn has_account(accounts: &[u8], user: u32) -> bool {
    lines(accounts).any(|(_, id)| id == Some(user))
}

/// The name and the user ID of each line.
fn lines(accounts: &[u8]) -> impl Iterator<Item = (&[u8], Option<u32>)> {
    accounts.split(|byte| *byte == b'\n').map(|line| {
        let mut fields = line.split(|byte| *byte == b':');
        let name = fields.next().unwrap_or_default();
        let id = fields
            .nth(1)
            .and_then(|id| str::from_utf8(id).ok()?.parse().ok());

        (name, id)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINES: &[u8] = b"root:x:0:0::/root:/bin/sh\n\
        broken\n\
        one:x:1000:100::/home/one:/bin/sh\n\
        two:x:1001:100::/home/two:/bin/sh\n\
        alias:x:1000:100::/home/one:/bin/sh\n\
        two:x:1000:100::/home/two:/bin/sh\n";

    #[test]
    fn the_first_line_with_the_name_decides() {
        for (name, user, expected) in [
            ("one", 1000, Account::Own),
            ("alias", 1000, Account::Own),
            ("two", 1001, Account::Own),
            ("two", 1000, Account::Another),
            ("root", 1000, Account::Another),
            ("nobody", 1000, Account::Another),
            ("one", 7, Account::Another),
            ("broken", 7, Account::Another),
            ("nobody", 7, Account::Unknown),
        ] {
            assert_eq!(
                account(LINES, name.as_bytes(), user),
                expected,
                "{name} {user}"
            );
        }

        assert!(has_account(LINES, 1001));
        assert!(!has_account(LINES, 7));
    }
}
