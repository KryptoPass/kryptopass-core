//! The D-Bus API of the vault owner: `org.kryptopass.Vault` on the session bus.
//!
//! Whoever holds that name owns the vault (today the desktop app, later
//! `kryptopassd`); every other program asks it. The design, with the access
//! level of each method, is in `kryptopass-desktop/docs/plan-api-dbus.md`.
//!
//! This crate knows nothing about the UI. The owner passes a [`Host`] that
//! receives the [`Action`]s, and pushes its state with [`Service::set_locked`]
//! and [`Service::set_devices`]. Phase 1 serves `Session`, `Window` and
//! `Devices` (levels 0 and 1, no vault data); `Items` and `Approvals` follow.

use std::sync::{Arc, Mutex, PoisonError};

use zbus::object_server::SignalEmitter;
use zbus::zvariant::{DeserializeDict, SerializeDict, Type};

/// Well-known name of the vault owner.
pub const BUS_NAME: &str = "org.kryptopass.Vault";
/// The one object every interface lives on.
pub const OBJECT_PATH: &str = "/org/kryptopass/Vault";

/// Longest search text `Window.Search` accepts, in characters.
const MAX_QUERY_CHARS: usize = 256;

/// What a caller asked the owner's UI to do. The owner runs it on its own
/// thread; the bus never waits for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Show,
    NewItem,
    Search(String),
    Configure,
    ShowDevices,
    Lock,
    RequestUnlock,
    SyncNow(String),
}

impl Action {
    /// Stable name for logs and for the owner's dispatcher.
    pub fn name(&self) -> &'static str {
        match self {
            Action::Show => "show",
            Action::NewItem => "newItem",
            Action::Search(_) => "search",
            Action::Configure => "configure",
            Action::ShowDevices => "showDevices",
            Action::Lock => "lock",
            Action::RequestUnlock => "requestUnlock",
            Action::SyncNow(_) => "syncNow",
        }
    }

    /// The text argument, if the action has one.
    pub fn argument(&self) -> &str {
        match self {
            Action::Search(text) | Action::SyncNow(text) => text,
            _ => "",
        }
    }
}

/// The owner side: receives actions from the bus thread. It must hand them
/// to its UI thread and return at once.
pub trait Host: Send + Sync + 'static {
    fn dispatch(&self, action: Action);
}

/// One trusted device, as `Devices.List` returns it (`a{sv}` per device, so
/// fields can be added without breaking callers).
#[derive(Debug, Clone, Default, PartialEq, Eq, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct Device {
    /// 64 hex characters.
    pub id: String,
    pub name: String,
    /// `phone` | `desktop`; empty while devices do not announce it.
    pub kind: String,
    /// `android` | `linux` | `windows` | `macos`; empty while unknown.
    pub platform: String,
    /// `lan` | `internet` | `none`.
    pub route: String,
    pub connected: bool,
    /// Unix seconds; 0 if never or unknown.
    pub last_seen: i64,
    /// `idle` | `syncing` | `error`.
    pub sync: String,
}

/// `org.kryptopass.Error.*`. None of them carries vault data.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.kryptopass.Error")]
pub enum Error {
    #[zbus(error)]
    ZBus(zbus::Error),
    Locked(String),
    Denied(String),
    NotFound(String),
    Busy(String),
    InvalidArgument(String),
}

/// State shared by the interfaces and the owner.
struct Shared {
    host: Arc<dyn Host>,
    devices: Mutex<Vec<Device>>,
}

impl Shared {
    fn dispatch(&self, action: Action) {
        tracing::info!(phase = "bus", action = action.name(), "bus action");
        self.host.dispatch(action);
    }
}

struct Session {
    shared: Arc<Shared>,
    locked: bool,
}

#[zbus::interface(name = "org.kryptopass.Vault.Session")]
impl Session {
    /// Level 0.
    #[zbus(property)]
    fn locked(&self) -> bool {
        self.locked
    }

    /// Level 0.
    fn lock(&self) {
        self.shared.dispatch(Action::Lock);
    }

    /// Level 0. Only shows the owner's unlock screen; the passphrase never
    /// crosses the bus. The answer arrives as a `Locked` change.
    fn request_unlock(&self) {
        self.shared.dispatch(Action::RequestUnlock);
    }
}

struct Window {
    shared: Arc<Shared>,
}

#[zbus::interface(name = "org.kryptopass.Vault.Window")]
impl Window {
    fn show(&self) {
        self.shared.dispatch(Action::Show);
    }

    fn new_item(&self) {
        self.shared.dispatch(Action::NewItem);
    }

    /// Opens the window with `query` typed in the search field.
    fn search(&self, query: String) -> Result<(), Error> {
        if query.chars().count() > MAX_QUERY_CHARS || query.chars().any(char::is_control) {
            tracing::warn!(phase = "bus", reason = "query", "bus search refused");
            return Err(Error::InvalidArgument("query".into()));
        }
        self.shared.dispatch(Action::Search(query));
        Ok(())
    }

    fn configure(&self) {
        self.shared.dispatch(Action::Configure);
    }

    fn show_devices(&self) {
        self.shared.dispatch(Action::ShowDevices);
    }
}

struct Devices {
    shared: Arc<Shared>,
}

#[zbus::interface(name = "org.kryptopass.Vault.Devices")]
impl Devices {
    /// Level 1: trusted devices and their state; never vault data.
    fn list(&self) -> Vec<Device> {
        self.shared
            .devices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Level 1: asks the owner to sync with `id` now.
    fn sync_now(&self, id: String) -> Result<(), Error> {
        if !is_device_id(&id) {
            return Err(Error::InvalidArgument("id".into()));
        }
        let known = self
            .shared
            .devices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|device| device.id == id);
        if !known {
            return Err(Error::NotFound("device".into()));
        }
        self.shared.dispatch(Action::SyncNow(id));
        Ok(())
    }

    /// A device appeared, changed or went away.
    #[zbus(signal)]
    async fn changed(emitter: &SignalEmitter<'_>, id: &str) -> zbus::Result<()>;
}

fn is_device_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// The running API. Dropping it releases the name and stops serving.
pub struct Service {
    connection: zbus::blocking::Connection,
    shared: Arc<Shared>,
}

impl Service {
    /// Exports the interfaces and takes `org.kryptopass.Vault`. Fails if
    /// another process already owns it: there is one vault owner.
    pub fn start(host: Arc<dyn Host>, locked: bool) -> zbus::Result<Self> {
        let shared = Arc::new(Shared {
            host,
            devices: Mutex::new(Vec::new()),
        });
        let connection = zbus::blocking::connection::Builder::session()?
            .serve_at(
                OBJECT_PATH,
                Session {
                    shared: shared.clone(),
                    locked,
                },
            )?
            .serve_at(
                OBJECT_PATH,
                Window {
                    shared: shared.clone(),
                },
            )?
            .serve_at(
                OBJECT_PATH,
                Devices {
                    shared: shared.clone(),
                },
            )?
            .name(BUS_NAME)?
            .build()?;
        tracing::info!(phase = "bus", name = BUS_NAME, "vault bus started");
        Ok(Self { connection, shared })
    }

    /// Publishes the lock state; emits `PropertiesChanged` when it changes.
    pub fn set_locked(&self, locked: bool) {
        let result = (|| -> zbus::Result<bool> {
            let interface = self
                .connection
                .object_server()
                .interface::<_, Session>(OBJECT_PATH)?;
            let mut session = interface.get_mut();
            if session.locked == locked {
                return Ok(false);
            }
            session.locked = locked;
            zbus::block_on(session.locked_changed(interface.signal_emitter()))?;
            Ok(true)
        })();
        match result {
            Ok(true) => tracing::info!(phase = "bus", locked, "bus lock state published"),
            Ok(false) => {}
            Err(error) => tracing::warn!(phase = "bus", %error, "bus lock state not published"),
        }
    }

    /// Replaces the device list and emits `Changed` for every device that
    /// appeared, changed or went away.
    pub fn set_devices(&self, devices: Vec<Device>) {
        let changed: Vec<String> = {
            let mut current = self
                .shared
                .devices
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut ids: Vec<String> = devices
                .iter()
                .filter(|device| !current.contains(device))
                .map(|device| device.id.clone())
                .collect();
            ids.extend(
                current
                    .iter()
                    .filter(|old| !devices.iter().any(|device| device.id == old.id))
                    .map(|old| old.id.clone()),
            );
            *current = devices;
            ids
        };
        if changed.is_empty() {
            return;
        }
        let result = (|| -> zbus::Result<()> {
            let interface = self
                .connection
                .object_server()
                .interface::<_, Devices>(OBJECT_PATH)?;
            for id in &changed {
                zbus::block_on(Devices::changed(interface.signal_emitter(), id))?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => tracing::debug!(
                phase = "bus",
                changed = changed.len(),
                "bus devices published"
            ),
            Err(error) => tracing::warn!(phase = "bus", %error, "bus devices not published"),
        }
    }
}
