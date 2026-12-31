//! List the generations of a collection, and bring one back.

use cifra_store::{Held, Unlocked, Version};

use crate::{Failure, announce, complain, print};

/// Print one line for each file. Fails when one of them needs attention.
pub fn list(store: &Held, unlocked: &Unlocked) -> Result<(), Failure> {
    let versions = store.versions(unlocked)?;
    let mut lines = String::new();
    for Version { report, modified } in &versions {
        lines.extend([&report.file, ": ", &report.describe("ok")]);
        if let Some(modified) = modified {
            lines.extend([", ", &utc(*modified)]);
        }

        lines.push('\n');
    }

    print(&lines)?;

    if versions
        .iter()
        .all(|version| version.report.state.is_good())
    {
        Ok(())
    } else {
        Err(Failure::Reported)
    }
}

/// Make the content of the file the newest generation of its collection.
pub fn restore(store: &Held, unlocked: &Unlocked, file: &str, time: u64) -> Result<(), Failure> {
    let done = store.recover(file, unlocked, time)?;
    for file in &done.uncounted {
        complain(&format!(
            "warning: {file}: its generation and its item IDs did not count, so they can come again"
        ));
    }

    // The file is in its place, so a fault from here on needs a warning and no second try.
    if let Err(error) = &done.pruned {
        complain(&format!("an old snapshot stays: {error}"));
    }

    let state = done.current.describe("ok");
    let mut lines = format!("recovered {file}\n{}: {state}", done.current.file);
    if let Some(before) = &done.before {
        lines.extend(["\nthe file before it: ", before]);
    }

    announce(&lines);

    Ok(done.durable?)
}

/// The time as `2026-01-01 00:00:00 UTC`.
fn utc(time: u64) -> String {
    let (days, second) = (time / 86_400, time % 86_400);
    // Each group of 400 years has the same days. A year from March on ends with its leap day.
    let days = days + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year + era * 400 + u64::from(month <= 2);

    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        second / 3600,
        second / 60 % 60,
        second % 60
    )
}
