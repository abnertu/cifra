//! The Secret Service API draft 0.2 on a D-Bus connection, over any [`Keyring`].

mod clients;
mod error;
mod guard;
mod interfaces;
pub mod keyring;
mod memory;
mod owner;
mod path;

use std::sync::Arc;

use futures_util::StreamExt;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::task::JoinSet;
use zbus::Connection;
use zbus::fdo::{DBusProxy, NameOwnerChangedStream};
use zbus::names::BusName;
use zbus::object_server::SignalEmitter;

pub use interfaces::WireSecret;
pub use keyring::Keyring;
pub use memory::MemoryKeyring;

use clients::Clients;
use guard::Guarded;
use interfaces::{Collection, Context, Item, Prompt, Service, Session};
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

/// Serve `keyring` on `connection`. Request the name after this, so that no call finds a
/// part of the service.
///
/// # Errors
///
/// A fault of the bus.
pub async fn serve(connection: &Connection, keyring: impl Keyring) -> zbus::Result<Tasks> {
    let bus = DBusProxy::new(connection).await?;
    // The third argument is the new owner, so an empty one is the end of a client.
    let departures = bus.receive_name_owner_changed_with_args(&[(2, "")]).await?;
    let clients = Arc::new(Clients::default());
    let (owner, owner_task, changes) = Owner::new(keyring);
    let context = Context {
        owner,
        clients: clients.clone(),
        bus,
    };

    // An object that exists only as a registered path answers with an error of zbus when it
    // is gone. These fallbacks answer for each path, so a client gets the errors of the draft.
    let server = connection.object_server();
    let service = Guarded::new(Service(context.clone()));
    server.at(path::ROOT, service).await?;
    for parent in [path::COLLECTIONS, path::ALIASES] {
        let collections = Guarded::with_probe(Collection(context.clone()), "Locked");
        server.at_fallback(parent, collections).await?;
    }

    let items = Guarded::with_probe(Item(context.clone()), "Locked");
    server.at_fallback(path::COLLECTIONS, items).await?;
    let sessions = Guarded::new(Session(context.clone()));
    server.at_fallback(path::SESSIONS, sessions).await?;
    let prompts = Guarded::new(Prompt(context));
    server.at_fallback(path::PROMPTS, prompts).await?;

    let mut tasks = JoinSet::new();
    tasks.spawn(owner_task);
    tasks.spawn(announce(connection.clone(), changes));
    tasks.spawn(watch(departures, clients));

    Ok(Tasks(tasks))
}

/// Send a signal for each change, in the order of the changes.
async fn announce(connection: Connection, mut changes: UnboundedReceiver<Change>) {
    while let Some(change) = changes.recv().await {
        // Only the end of the bus stops a signal, and `watch` ends then too.
        let _ = emit(&connection, change).await;
    }
}

async fn emit(connection: &Connection, change: Change) -> zbus::Result<()> {
    let id = match &change {
        Change::Collection(name) => {
            let emitter = SignalEmitter::new(connection, path::ROOT)?;
            let collection = path::child(path::COLLECTIONS, name);

            return Service::collection_changed(&emitter, collection.into()).await;
        }
        Change::Created(id) | Change::Changed(id) | Change::Deleted(id) => id,
    };
    let emitter = SignalEmitter::new(connection, path::child(path::COLLECTIONS, &id.collection))?;
    let item = path::item(id).into();
    match change {
        Change::Created(_) => Collection::item_created(&emitter, item).await,
        Change::Deleted(_) => Collection::item_deleted(&emitter, item).await,
        Change::Changed(_) | Change::Collection(_) => {
            Collection::item_changed(&emitter, item).await
        }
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
