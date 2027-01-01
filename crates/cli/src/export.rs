//! Bring the items of the store into a running gnome-keyring. ADR 0020 gives the rule.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cifra_store::Store;
use tokio::time::sleep;

use crate::items::{Entry, read_login};
use crate::password::Passwords;
use crate::target::{Other, Target};
use crate::{Failure, announce, data_directory, now, print};

const SCHEMA: &str = "xdg:schema";
/// The schema that gnome-keyring adds to an item without one, when it reads its file.
const GENERIC: &str = "org.freedesktop.Secret.Generic";
/// The start of the names that gnome-keyring adds for an attribute that is a number.
const COMPATIBLE: &str = "gkr:compat:";

/// Read the store, and write what the target lacks.
pub fn export() -> Result<(), Failure> {
    let directory = data_directory()?;
    let store = Store::open(&directory)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| Failure::Other(format!("cannot start: {error}")))?;

    runtime.block_on(async {
        // Nobody should type a password for a target that is not there.
        let target = Target::find().await?;
        let password = Passwords::open()?.read(&format!("Password of {}", directory.display()))?;
        let mut items = read_login(&store, &password)?;
        drop(password);
        // gnome-keyring gives the newest item of a search first, and this keeps that order.
        items.sort_unstable_by_key(|item| (item.modified, item.id));

        write_all(&target, &items).await
    })
}

async fn write_all(target: &Target, items: &[Entry]) -> Result<(), Failure> {
    let others = target.items().await?;
    let plan = Plan::new(items, &others);
    let writes = plan.steps.iter().filter(|step| step.act.writes()).count();
    if writes > 0 {
        announce(&format!(
            "items to write: {writes}. Each one takes about a second"
        ));
    }

    let mut clock = Clock::default();
    for step in plan.steps.iter().filter(|step| step.act.writes()) {
        clock.wait(step.item).await?;
        step.write(target).await?;
        clock.note(step.item)?;
    }

    // The target can refuse a change without an error, so its answers count.
    let others = target.items().await?;
    let after = Plan::new(items, &others);
    print(&plan.describe())?;

    if plan.is_done(&after) {
        Ok(())
    } else {
        Err(Failure::Other(
            "gnome-keyring does not have each item as it was written. Run the command again"
                .to_owned(),
        ))
    }
}

/// What an item of the store needs in the target.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Act {
    /// The target has the secret.
    Same,
    /// The target has the secret, with an older label.
    Label,
    /// The target has an older secret, or none.
    Update,
    /// The target has a newer secret, which stays.
    Newer,
    /// The target has no item for it.
    Add,
}

impl Act {
    fn writes(self) -> bool {
        matches!(self, Self::Label | Self::Update | Self::Add)
    }
}

struct Step<'a> {
    item: &'a Entry,
    act: Act,
    /// The item of the target. Only `Act::Add` has none.
    other: Option<&'a Other>,
}

impl Step<'_> {
    async fn write(&self, target: &Target) -> Result<(), Failure> {
        let (meta, secret) = (&self.item.meta, &self.item.secret);
        let Some(other) = self.other else {
            return target.create(meta, secret).await;
        };
        // The secret comes first. Each change makes the item new, and a stop after the label would
        // leave an old secret that looks newer than that of the store.
        if self.act == Act::Update {
            target.set_secret(other, secret).await?;
        }

        target.set_label(other, meta.label()).await
    }
}

/// One step for each item of the store, in the order of the items.
struct Plan<'a> {
    steps: Vec<Step<'a>>,
    /// The number of items that only the target has.
    only_there: usize,
}

impl<'a> Plan<'a> {
    fn new(items: &'a [Entry], others: &'a [Other]) -> Self {
        let mut groups: BTreeMap<_, Vec<&Entry>> = BTreeMap::new();
        for item in items {
            groups.entry(own_attributes(item)).or_default().push(item);
        }

        let mut free: Vec<&Other> = others.iter().collect();
        let mut steps = Vec::new();
        for (attributes, group) in groups {
            let has_schema = attributes.contains_key(SCHEMA);
            let (mut there, rest) = free
                .into_iter()
                .partition(|other| their_attributes(other, has_schema) == attributes);
            free = rest;
            pair(group, &mut there, &mut steps);
            free.append(&mut there);
        }

        steps.sort_unstable_by_key(|step| (step.item.modified, step.item.id));

        Self {
            steps,
            only_there: free.len(),
        }
    }

    /// The counts, and the IDs of the items whose secret differs. They hold no content.
    fn describe(&self) -> String {
        let count = |acts: &[Act]| {
            self.steps
                .iter()
                .filter(|step| acts.contains(&step.act))
                .count()
        };
        let mut lines = format!(
            "same: {}\nupdated: {}\nadded: {}\nnewer in the target: {}\nonly in the target: {}\n",
            count(&[Act::Same, Act::Label]),
            count(&[Act::Update]),
            count(&[Act::Add]),
            count(&[Act::Newer]),
            self.only_there,
        );
        for step in &self.steps {
            if let (Act::Newer, Some(other)) = (step.act, step.other) {
                // A write into a string does not fail.
                let _ = writeln!(
                    lines,
                    "newer in the target: item {} of Cifra, item {} of the target",
                    step.item.id,
                    other.id()
                );
            }
        }

        lines
    }

    /// Whether a plan after the writes finds nothing to do, and the labels that this one wrote.
    fn is_done(&self, after: &Self) -> bool {
        self.steps.iter().zip(&after.steps).all(|(step, after)| {
            let has_label = after
                .other
                .is_some_and(|other| *other.label == *step.item.meta.label());

            !after.act.writes() && (!step.act.writes() || (after.act == Act::Same && has_label))
        })
    }
}

/// Find the item of the target for each item of one set of attributes. `there` keeps the others.
fn pair<'a>(items: Vec<&'a Entry>, there: &mut Vec<&'a Other>, steps: &mut Vec<Step<'a>>) {
    let mut left = Vec::new();
    for item in items {
        let value = item.secret.value().expose();
        let equal = |other: &&Other| other.secret.expose() == value;
        let place = there
            .iter()
            .position(|other| equal(other) && *other.label == *item.meta.label())
            .or_else(|| there.iter().position(equal));
        if let Some(place) = place {
            let other = there.swap_remove(place);
            let is_older = *other.label != *item.meta.label() && other.modified < item.modified;
            steps.push(Step {
                item,
                act: if is_older { Act::Label } else { Act::Same },
                other: Some(other),
            });
        } else {
            left.push(item);
        }
    }

    // gnome-keyring writes a new item in two steps, and a stop between them leaves no secret.
    left.retain(|item| {
        let Some(place) = there
            .iter()
            .position(|other| other.secret.expose().is_empty())
        else {
            return true;
        };
        steps.push(Step {
            item,
            act: Act::Update,
            other: Some(there.swap_remove(place)),
        });

        false
    });

    if let ([item], [other]) = (&*left, &**there) {
        let is_older = other.modified < item.modified;
        steps.push(Step {
            item,
            act: if is_older { Act::Update } else { Act::Newer },
            other: Some(other),
        });
        there.clear();

        return;
    }

    steps.extend(left.into_iter().map(|item| Step {
        item,
        act: Act::Add,
        other: None,
    }));
}

/// The attributes of an item of the store, without the names that gnome-keyring keeps for itself.
fn own_attributes(item: &Entry) -> BTreeMap<&str, &str> {
    item.meta
        .attributes()
        .filter(|(name, _)| !name.starts_with(COMPATIBLE))
        .collect()
}

/// The attributes of an item of the target, without those that gnome-keyring added.
fn their_attributes(other: &Other, has_schema: bool) -> BTreeMap<&str, &str> {
    other
        .attributes
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .filter(|(name, _)| !name.starts_with(COMPATIBLE))
        .filter(|pair| has_schema || *pair != (SCHEMA, GENERIC))
        .collect()
}

/// The second of the last write for each attribute.
///
/// gnome-keyring sorts the items of a search by whole seconds. So two items that one search can
/// find need two seconds.
#[derive(Default)]
struct Clock(BTreeMap<(String, String), u64>);

impl Clock {
    /// The attributes that a search can name. An item without a schema gets one from the target.
    fn names(item: &Entry) -> BTreeSet<(String, String)> {
        let mut names: BTreeSet<_> = item
            .meta
            .attributes()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
        if names.iter().all(|(name, _)| name != SCHEMA) {
            names.insert((SCHEMA.to_owned(), GENERIC.to_owned()));
        }

        names
    }

    /// Wait for the second after the last item that shares an attribute.
    async fn wait(&self, item: &Entry) -> Result<(), Failure> {
        let last = Self::names(item)
            .iter()
            .filter_map(|name| self.0.get(name))
            .max()
            .copied();
        while last.is_some_and(|last| now().is_ok_and(|now| now <= last)) {
            let time = SystemTime::now().duration_since(UNIX_EPOCH);
            let passed = time.map_or(0, |time| time.subsec_millis());
            sleep(Duration::from_millis(u64::from(
                1001_u32.saturating_sub(passed),
            )))
            .await;
        }

        Ok(())
    }

    fn note(&mut self, item: &Entry) -> Result<(), Failure> {
        let now = now()?;
        self.0
            .extend(Self::names(item).into_iter().map(|name| (name, now)));

        Ok(())
    }
}
