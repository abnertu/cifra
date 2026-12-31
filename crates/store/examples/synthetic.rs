//! Add synthetic items to the collection `login` of `$XDG_DATA_HOME/operculum`.
//!
//! The password is the first line of standard input. `tests/interop/test_store.py` holds the
//! same list of items, and reads them with the second reader.

#![forbid(unsafe_code)]

use std::error::Error;
use std::path::PathBuf;
use std::{env, io};

use operculum_crypto::{Fault, Guarded, SecretBytes};
use operculum_store::{Collection, Meta, Secret, Store};

const TIME: u64 = 1_767_225_600;

/// Items get the times from [`TIME`] on, in their order.
struct Items {
    login: Collection,
    time: u64,
}

impl Items {
    fn add<'a>(
        &mut self,
        label: &str,
        attributes: impl IntoIterator<Item = (&'a str, &'a str)>,
        content_type: &str,
        value: Vec<u8>,
    ) -> Result<(), Box<dyn Error>> {
        self.time += 1;
        let meta = Meta::new(label, attributes)?;
        let secret = Secret::new(content_type, SecretBytes::new(value))?;
        self.login.insert(&meta, &secret, self.time)?;

        Ok(())
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let line = line.trim_end_matches('\n');
    let password = Guarded::fill(line.len(), |bytes| {
        bytes.copy_from_slice(line.as_bytes());

        Ok::<_, Fault>(line.len())
    })?;
    let data = env::var_os("XDG_DATA_HOME").ok_or("XDG_DATA_HOME is not set")?;
    let store = Store::open(&PathBuf::from(data).join("operculum"))?;
    let login = store.collection("login", &store.unlock(&password)?)?;
    let mut items = Items { login, time: TIME };

    for number in 1..=10 {
        let number = number.to_string();
        items.add(
            &format!("item {number}"),
            [("application", "operculum"), ("number", &number)],
            "text/plain",
            format!("secret-{number}").into(),
        )?;
    }

    items.add("", [], "", Vec::new())?;

    let names: Vec<String> = (0..64).map(|number| format!("a{number:02}")).collect();
    let value = "x".repeat(4096);
    items.add(
        "größe 大",
        names.iter().map(|name| (name.as_str(), value.as_str())),
        &"t".repeat(255),
        (0..=250).cycle().take(1 << 20).collect(),
    )?;

    items.add(
        &"l".repeat(1024),
        [("n".repeat(256).as_str(), "")],
        "application/octet-stream",
        (0..=255).collect(),
    )?;

    store.write_collection(&mut items.login)?;

    Ok(())
}
