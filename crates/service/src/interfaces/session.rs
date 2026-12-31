// zbus gives a method its header and its emitter by value.
#![expect(clippy::needless_pass_by_value)]

use zbus::interface;
use zbus::message::Header;
use zbus::object_server::SignalEmitter;

use super::{Context, caller, no_session};
use crate::error::Error;
use crate::path;

/// The sessions of all clients. Each client reaches only its own.
pub struct Session(pub Context);

#[interface(name = "org.freedesktop.Secret.Session")]
impl Session {
    /// Close the session. Only its client can do that.
    fn close(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), Error> {
        let client = caller(&header)?;
        path::name(emitter.path(), path::SESSIONS)
            .and_then(|name| self.0.clients.sessions.remove(client, name))
            .map(|_| ())
            .ok_or_else(no_session)
    }
}
