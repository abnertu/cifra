//! The collection `login` of a running gnome-keyring, over D-Bus.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use cifra_control::guard::{BusRefusal, session_bus};
use cifra_crypto::SecretBytes;
use cifra_store::{Meta, Secret};
use cifra_transport::{DH, Offer, Transport};
use serde::{Deserialize, Serialize};
use zbus::names::OwnedUniqueName;
use zbus::zvariant::{DynamicType, Type};
use zbus::{
    Connection, DBusError, Message, ObjectPath, OwnedObjectPath, OwnedVariant, Variant, connection,
};
use zeroize::Zeroizing;

use crate::{Failure, GUARDED};

const ROOT: &str = "/org/freedesktop/secrets";
/// The collection of the file `login.keyring`, which the import read.
const LOGIN: &str = "/org/freedesktop/secrets/collection/login";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const BUS: &str = "org.freedesktop.DBus";
const NO_OWNER: &str = "org.freedesktop.DBus.Error.NameHasNoOwner";
/// The longest wait for an answer.
const PATIENCE: Duration = Duration::from_secs(30);

/// The session, the parameters, the value and the content type.
type WireSecret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

/// An item of the target.
///
/// Nobody wipes the attributes here or in the clock of the export. The buffers of the D-Bus library
/// keep them in any case (docs/threat-model.md).
pub struct Other {
    path: OwnedObjectPath,
    pub label: Zeroizing<String>,
    pub attributes: BTreeMap<String, String>,
    pub secret: SecretBytes,
    /// The seconds since 1970 at the last change.
    pub modified: u64,
}

impl Other {
    /// The ID of gnome-keyring, which is the end of the path. Another end is not printed.
    pub fn id(&self) -> String {
        let id = self.path.as_str().rsplit('/').next();

        id.and_then(|id| id.parse::<u64>().ok())
            .map_or_else(|| "without a number".to_owned(), |id| id.to_string())
    }
}

/// An open session with gnome-keyring.
pub struct Target {
    connection: Connection,
    /// The unique name, so that no other program gets a secret after gnome-keyring ends.
    owner: OwnedUniqueName,
    session: OwnedObjectPath,
    transport: Transport,
}

impl Target {
    /// Find gnome-keyring with the open keyring `login`. This writes nothing.
    pub async fn find() -> Result<Self, Failure> {
        let address = session_bus(!cfg!(feature = "fixture")).map_err(|refusal| match refusal {
            BusRefusal::Login => Failure::Refused(
                GUARDED,
                "refused: this build uses only a private bus, not that of a login session"
                    .to_owned(),
            ),
            BusRefusal::Address => {
                Failure::Other("DBUS_SESSION_BUS_ADDRESS names no single socket file".to_owned())
            }
        })?;
        let connection = async {
            connection::Builder::address(address)
                .method_timeout(PATIENCE)
                .build()
                .await
        }
        .await
        .map_err(|_| Failure::Other("cannot connect to the session bus".to_owned()))?;

        let secrets = owner(&connection, "org.freedesktop.secrets").await?;
        // Each other provider lacks the second name, Cifra too. An export from Cifra to itself
        // would find that all is well.
        let owner = match (secrets, owner(&connection, "org.gnome.keyring").await?) {
            (Some(one), Some(other)) if one == other => one,
            (None, _) => {
                return Err(Failure::Other(
                    "no program provides org.freedesktop.secrets. Start gnome-keyring, and try \
                     again"
                        .to_owned(),
                ));
            }
            _ => {
                return Err(Failure::Other(
                    "another program than gnome-keyring provides org.freedesktop.secrets. End it, \
                     start gnome-keyring, and try again"
                        .to_owned(),
                ));
            }
        };

        let (offer, public) = Offer::make().map_err(transfer)?;
        let (answer, session): (OwnedVariant, OwnedObjectPath) = read(
            &call(
                &connection,
                &owner,
                ROOT,
                SERVICE,
                "OpenSession",
                &(DH, Variant::from(public)),
            )
            .await?,
        )?;
        let public = Vec::<u8>::try_from(answer).map_err(|_| malformed())?;
        let target = Self {
            transport: offer.accept(&public).map_err(transfer)?,
            connection,
            owner,
            session,
        };
        target.require_login().await?;

        Ok(target)
    }

    async fn require_login(&self) -> Result<(), Failure> {
        let alias = self.call(ROOT, SERVICE, "ReadAlias", &("default",)).await?;
        if read::<OwnedObjectPath>(&alias)?.as_str() != LOGIN {
            return Err(Failure::Other(
                "the default keyring of gnome-keyring is not `login`. Make `login` the default \
                 one, and try again"
                    .to_owned(),
            ));
        }

        let locked = self
            .call(LOGIN, PROPERTIES, "Get", &(COLLECTION, "Locked"))
            .await?;
        if bool::try_from(read::<OwnedVariant>(&locked)?).map_err(|_| malformed())? {
            return Err(locked_target());
        }

        Ok(())
    }

    /// Read each item with its secret.
    pub async fn items(&self) -> Result<Vec<Other>, Failure> {
        let paths = self
            .call(LOGIN, PROPERTIES, "Get", &(COLLECTION, "Items"))
            .await?;
        let paths = Vec::<OwnedObjectPath>::try_from(read::<OwnedVariant>(&paths)?)
            .map_err(|_| malformed())?;
        let mut items = Vec::new();
        for path in paths {
            let reply = self.call(&path, PROPERTIES, "GetAll", &(ITEM,)).await?;
            let mut all: HashMap<String, OwnedVariant> = read(&reply)?;
            let mut take = |name: &str| all.remove(name).ok_or_else(malformed);
            let label = String::try_from(take("Label")?).map_err(|_| malformed())?;
            let attributes = HashMap::<String, String>::try_from(take("Attributes")?);
            let modified = u64::try_from(take("Modified")?).map_err(|_| malformed())?;

            let reply = self
                .call(&path, ITEM, "GetSecret", &(&self.session,))
                .await?;
            let ((_, parameters, value, _),): (WireSecret,) = read(&reply)?;
            items.push(Other {
                path,
                label: label.into(),
                attributes: attributes.map_err(|_| malformed())?.into_iter().collect(),
                secret: self.transport.open(&parameters, value).map_err(transfer)?,
                modified,
            });
        }

        Ok(items)
    }

    /// Add an item. This never replaces another one.
    pub async fn create(&self, meta: &Meta, secret: &Secret) -> Result<(), Failure> {
        let attributes: HashMap<&str, &str> = meta.attributes().collect();
        let properties = HashMap::from([
            (
                "org.freedesktop.Secret.Item.Label",
                Variant::from(meta.label()),
            ),
            (
                "org.freedesktop.Secret.Item.Attributes",
                Variant::from(attributes),
            ),
        ]);
        let sealed = self.transport.seal(secret.value()).map_err(transfer)?;
        let wire = self.wire(&sealed, secret);
        let reply = self
            .call(LOGIN, COLLECTION, "CreateItem", &(properties, wire, false))
            .await?;
        let (_, prompt): (OwnedObjectPath, OwnedObjectPath) = read(&reply)?;

        // A locked keyring answers a prompt, and then there is no item.
        if prompt.as_str() == "/" {
            Ok(())
        } else {
            Err(locked_target())
        }
    }

    /// Change the secret of an item.
    pub async fn set_secret(&self, item: &Other, secret: &Secret) -> Result<(), Failure> {
        let sealed = self.transport.seal(secret.value()).map_err(transfer)?;
        let wire = self.wire(&sealed, secret);

        self.call(&item.path, ITEM, "SetSecret", &(wire,))
            .await
            .map(drop)
    }

    /// Change the label of an item.
    pub async fn set_label(&self, item: &Other, label: &str) -> Result<(), Failure> {
        let change = (ITEM, "Label", Variant::from(label));

        self.call(&item.path, PROPERTIES, "Set", &change)
            .await
            .map(drop)
    }

    fn wire<'a>(
        &'a self,
        sealed: &'a cifra_transport::Sealed,
        secret: &'a Secret,
    ) -> (&'a ObjectPath<'static>, &'a [u8], &'a [u8], &'a str) {
        (
            &self.session,
            &sealed.parameters,
            &sealed.value,
            secret.content_type(),
        )
    }

    async fn call<B: Serialize + DynamicType>(
        &self,
        path: &str,
        interface: &str,
        member: &str,
        body: &B,
    ) -> Result<Message, Failure> {
        call(&self.connection, &self.owner, path, interface, member, body).await
    }
}

/// The program that owns a name. `None` when nobody does. This starts no program.
async fn owner(connection: &Connection, name: &str) -> Result<Option<OwnedUniqueName>, Failure> {
    let reply = connection
        .call_method(
            Some(BUS),
            "/org/freedesktop/DBus",
            Some(BUS),
            "GetNameOwner",
            &(name,),
        )
        .await;

    match reply {
        Ok(reply) => read(&reply).map(Some),
        Err(error) if name_of(&error).as_deref() == Some(NO_OWNER) => Ok(None),
        Err(error) => Err(refused("GetNameOwner", &error)),
    }
}

async fn call<B: Serialize + DynamicType>(
    connection: &Connection,
    owner: &OwnedUniqueName,
    path: &str,
    interface: &str,
    member: &str,
    body: &B,
) -> Result<Message, Failure> {
    connection
        .call_method(Some(owner.as_str()), path, Some(interface), member, body)
        .await
        .map_err(|error| refused(member, &error))
}

/// Name the error, and not its text. The text can hold a label.
fn refused(member: &str, error: &zbus::Error) -> Failure {
    let reason = name_of(error).unwrap_or_else(|| "no answer".to_owned());

    Failure::Other(format!(
        "{member} of gnome-keyring failed: {reason}. Each item so far is whole. Run the command \
         again"
    ))
}

/// The D-Bus name of an error. `None` when no answer came.
fn name_of(error: &zbus::Error) -> Option<String> {
    match error {
        zbus::Error::MethodError(name, ..) => Some(name.to_string()),
        zbus::Error::FDO(error) => Some(error.name().to_string()),
        _ => None,
    }
}

fn read<T>(reply: &Message) -> Result<T, Failure>
where
    T: for<'a> Deserialize<'a> + Type,
{
    reply.body().deserialize().map_err(|_| malformed())
}

fn malformed() -> Failure {
    Failure::Other("gnome-keyring gave an answer of another form".to_owned())
}

fn locked_target() -> Failure {
    Failure::Other(
        "the keyring `login` of gnome-keyring is locked. Open it with its password, and try again"
            .to_owned(),
    )
}

#[allow(clippy::needless_pass_by_value)]
fn transfer(error: cifra_transport::Error) -> Failure {
    Failure::Other(
        match error {
            cifra_transport::Error::Invalid => "the encrypted session with gnome-keyring failed",
            cifra_transport::Error::NoRandom => "the system gave no random bytes",
        }
        .to_owned(),
    )
}
