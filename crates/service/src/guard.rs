//! The boundary that turns a panic of one request into a D-Bus error.

use std::collections::HashMap;
use std::fmt::Write;
use std::panic::AssertUnwindSafe;

use async_trait::async_trait;
use futures_util::FutureExt;
use zbus::message::{Header, Message};
use zbus::names::{InterfaceName, MemberName};
use zbus::object_server::{DispatchResult, Interface, SignalEmitter};
use zbus::{BoxDBusError, Connection, ObjectServer, OwnedVariant, Variant, fdo};

/// The object server of a connection. It serves each interface behind the boundary.
///
/// Only the module `interfaces` can name the types of the service, and it registers them
/// here. An interface that misses the boundary then does not compile.
pub struct GuardedServer<'connection>(&'connection ObjectServer);

impl<'connection> GuardedServer<'connection> {
    /// The server of `connection`.
    pub fn new(connection: &'connection Connection) -> Self {
        Self(connection.object_server())
    }

    /// Serve the object at `path`.
    pub async fn at(&self, path: &'static str, interface: impl Interface) -> zbus::Result<()> {
        let guarded = Guarded {
            interface,
            probe: None,
        };
        self.0.at(path, guarded).await?;

        Ok(())
    }

    /// Serve each object below `parent`.
    ///
    /// The probe is a property that each of these objects has. An interface without
    /// properties has none.
    pub async fn below(
        &self,
        parent: &'static str,
        interface: impl Interface,
        probe: Option<&'static str>,
    ) -> zbus::Result<()> {
        self.0
            .at_fallback(parent, Guarded { interface, probe })
            .await?;

        Ok(())
    }
}

/// An interface whose requests cannot panic.
///
/// zbus runs a call as a task. A panic ends only that task, and the client then
/// waits for an answer that never comes. This wrapper sends an error instead. The
/// state of a request goes with it, and the keyring lives in another task.
struct Guarded<I> {
    interface: I,
    /// A property that each object of the interface has.
    probe: Option<&'static str>,
}

/// What a client hears of a panic. The log holds the place.
fn fault() -> fdo::Error {
    fdo::Error::Failed("the request met a fault of the daemon".to_owned())
}

/// Wait for `request`, and give its panic as an error.
async fn catch<T>(request: impl Future<Output = T>) -> Result<T, fdo::Error> {
    AssertUnwindSafe(request)
        .catch_unwind()
        .await
        .map_err(|_| fault())
}

fn guard(result: DispatchResult<'_>) -> DispatchResult<'_> {
    match result {
        DispatchResult::Async(request) => DispatchResult::Async(Box::pin(async {
            catch(request)
                .await
                .unwrap_or_else(|error| Err(error.into()))
        })),
        other => other,
    }
}

#[async_trait]
impl<I: Interface> Interface for Guarded<I> {
    fn name() -> InterfaceName<'static> {
        I::name()
    }

    fn spawn_tasks_for_methods(&self) -> bool {
        self.interface.spawn_tasks_for_methods()
    }

    async fn get(
        &self,
        name: &str,
        server: &ObjectServer,
        connection: &Connection,
        header: Option<&Header<'_>>,
        emitter: &SignalEmitter<'_>,
    ) -> Option<Result<OwnedVariant, BoxDBusError>> {
        catch(
            self.interface
                .get(name, server, connection, header, emitter),
        )
        .await
        .unwrap_or_else(|error| Some(Err(error.into())))
    }

    async fn get_all(
        &self,
        server: &ObjectServer,
        connection: &Connection,
        header: Option<&Header<'_>>,
        emitter: &SignalEmitter<'_>,
    ) -> fdo::Result<HashMap<String, OwnedVariant>> {
        let all = catch(self.interface.get_all(server, connection, header, emitter)).await??;
        // zbus leaves out each property whose getter fails. The object would then look like one with
        // fewer properties, so the probe asks for its error.
        if let Some(probe) = self.probe
            && !all.contains_key(probe)
            && let Some(Err(error)) = self.get(probe, server, connection, header, emitter).await
        {
            return Err(fdo::Error::ZBus(zbus::Error::DBus(error.into())));
        }

        Ok(all)
    }

    fn set<'call>(
        &'call self,
        name: &'call str,
        value: &'call Variant<'_>,
        server: &'call ObjectServer,
        connection: &'call Connection,
        header: Option<&'call Header<'_>>,
        emitter: &'call SignalEmitter<'_>,
    ) -> DispatchResult<'call> {
        guard(
            self.interface
                .set(name, value, server, connection, header, emitter),
        )
    }

    async fn set_mut(
        &mut self,
        name: &str,
        value: &Variant<'_>,
        server: &ObjectServer,
        connection: &Connection,
        header: Option<&Header<'_>>,
        emitter: &SignalEmitter<'_>,
    ) -> Option<Result<(), BoxDBusError>> {
        catch(
            self.interface
                .set_mut(name, value, server, connection, header, emitter),
        )
        .await
        .unwrap_or_else(|error| Some(Err(error.into())))
    }

    fn call<'call>(
        &'call self,
        server: &'call ObjectServer,
        connection: &'call Connection,
        message: &'call Message,
        name: MemberName<'call>,
    ) -> DispatchResult<'call> {
        guard(self.interface.call(server, connection, message, name))
    }

    fn call_mut<'call>(
        &'call mut self,
        server: &'call ObjectServer,
        connection: &'call Connection,
        message: &'call Message,
        name: MemberName<'call>,
    ) -> DispatchResult<'call> {
        guard(self.interface.call_mut(server, connection, message, name))
    }

    fn introspect_to_writer(&self, writer: &mut dyn Write, level: usize) {
        self.interface.introspect_to_writer(writer, level);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use zbus::connection::Builder;
    use zbus::{Guid, interface};

    use super::*;

    struct Faulty(&'static str);

    #[interface(name = "org.example.Faulty")]
    impl Faulty {
        fn call(&self) {
            panic!("{}", self.0);
        }

        #[zbus(property)]
        fn state(&self) -> u32 {
            panic!("{}", self.0);
        }

        #[zbus(property)]
        fn set_state(&self, value: u32) {
            panic!("{} {value}", self.0);
        }
    }

    #[tokio::test]
    async fn a_panic_becomes_an_error_reply() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let (service, client) = tokio::try_join!(
            Builder::unix_stream(ours)
                .server(Guid::generate())
                .p2p()
                .build(),
            // Without the boundary, the first call gets no answer.
            Builder::unix_stream(theirs)
                .p2p()
                .method_timeout(Duration::from_secs(5))
                .build(),
        )
        .unwrap();
        GuardedServer::new(&service)
            .at("/faulty", Faulty("synthetic"))
            .await
            .unwrap();
        let properties = "org.freedesktop.DBus.Properties";
        let name = "org.example.Faulty";
        let value = Variant::from(1_u32);

        // The second round shows that the first one left a working service.
        for _ in 0..2 {
            let replies = [
                client
                    .call_method(None::<&str>, "/faulty", Some(name), "Call", &())
                    .await,
                client
                    .call_method(
                        None::<&str>,
                        "/faulty",
                        Some(properties),
                        "Get",
                        &(name, "State"),
                    )
                    .await,
                client
                    .call_method(
                        None::<&str>,
                        "/faulty",
                        Some(properties),
                        "GetAll",
                        &(name,),
                    )
                    .await,
                client
                    .call_method(
                        None::<&str>,
                        "/faulty",
                        Some(properties),
                        "Set",
                        &(name, "State", &value),
                    )
                    .await,
            ];
            for reply in replies {
                let error = reply.unwrap_err();

                assert!(error.to_string().contains("fault of the daemon"), "{error}");
            }
        }
    }
}
