//! The Secret Service API draft 0.2 on a D-Bus connection, over any [`Keyring`].

#![forbid(unsafe_code)]

mod clients;
mod control;
mod durable;
mod error;
mod guard;
mod interfaces;
pub mod keyring;
mod memory;
mod owner;
mod path;
mod waiting;

use std::sync::Arc;

use futures_util::StreamExt;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::task::JoinSet;
use zbus::Connection;
use zbus::fdo::{DBusProxy, NameOwnerChangedStream};
use zbus::names::BusName;

pub use control::{Control, Ended, Locks};
pub use durable::DurableKeyring;
pub use interfaces::WireSecret;
pub use keyring::Keyring;
pub use memory::{Clock, MemoryKeyring};
pub use waiting::WaitingKeyring;

use clients::Clients;
use guard::GuardedServer;
use interfaces::Context;
use keyring::ItemId;
use owner::{Change, Owner};

/// The tasks behind the interfaces.
pub struct Tasks(JoinSet<()>);

impl Tasks {
    /// Wait until a task ends. Only a panic or the end of the bus does that, and the service
    /// then answers no more. So the daemon must end too.
    pub async fn ended(&mut self) {
        self.0.join_next().await;
    }
}

/// Serve the interfaces on `connection`. Request the name after this, so that no call finds a
/// part of the service. Each call waits until [`Control::start`] gives the keyring.
///
/// # Errors
///
/// A fault of the bus.
pub async fn serve(connection: &Connection) -> zbus::Result<(Tasks, Control)> {
    let bus = DBusProxy::new(connection).await?;
    // The third argument is the new owner, so an empty one is the end of a client.
    let departures = bus.receive_name_owner_changed_with_args(&[(2, "")]).await?;
    let clients = Arc::new(Clients::default());
    let (owner, owner_task, gate, changes) = Owner::new(clients.clone());
    let control = Control::new(owner.clone(), gate);
    let context = Context {
        owner,
        clients: clients.clone(),
        bus,
    };

    interfaces::serve(&GuardedServer::new(connection), context).await?;

    let mut tasks = JoinSet::new();
    tasks.spawn(owner_task);
    let (readable, items) = mpsc::unbounded_channel();
    tasks.spawn(announce(connection.clone(), changes, readable));
    tasks.spawn(announce_items(connection.clone(), items));
    tasks.spawn(watch(departures, clients));

    Ok((Tasks(tasks), control))
}

/// Send a signal for each change, in the order of the changes.
async fn announce(
    connection: Connection,
    mut changes: UnboundedReceiver<Change>,
    readable: UnboundedSender<Vec<ItemId>>,
) {
    while let Some(change) = changes.recv().await {
        // Only the end of the bus stops a signal, and `watch` ends then too.
        let _ = interfaces::emit(&connection, change, &readable).await;
    }
}

/// Send the signals of the items after an unlock. They take a while, so each other change goes past
/// them. A client reads the item at each signal, so a late one does no harm.
async fn announce_items(connection: Connection, mut readable: UnboundedReceiver<Vec<ItemId>>) {
    while let Some(items) = readable.recv().await {
        let _ = interfaces::tell_items(&connection, &items).await;
    }
}

/// Forget each client that leaves the bus.
async fn watch(mut departures: NameOwnerChangedStream, clients: Arc<Clients>) {
    while let Some(departure) = departures.next().await {
        if let Ok(arguments) = departure.args()
            && let BusName::Unique(client) = arguments.name()
        {
            clients.forget(client);
        }
    }
}
