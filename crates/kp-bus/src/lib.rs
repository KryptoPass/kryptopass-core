//! The D-Bus API of the vault owner: `org.kryptopass.Vault` on the session bus.
//!
//! Whoever holds that name owns the vault (today the desktop app, later
//! `kryptopassd`); every other program asks it. The design, with the access
//! level of each method, is in `kryptopass-desktop/docs/plan-api-dbus.md`.
//!
//! This crate knows nothing about the UI or the store. The owner passes a
//! [`Host`] (its UI) and a [`Vault`] (read access), pushes its state with
//! [`Service::set_locked`] and [`Service::set_devices`], and answers the
//! approvals with [`Service::answer`].

mod caller;
mod fill;
mod generator;
mod items;
mod new_password;
mod policy;
mod save;
mod shown_user;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use zeroize::Zeroizing;

pub use fill::{
    FieldPlace, FillAccount, FillChoice, FillField, FillNotice, FillQuestion, FillValues,
    KeptAccount,
};
pub use generator::{GeneratorAnalysis, GeneratorOptions, GeneratorProfile};
pub use kryptopass_sites::{Closeness, Page, saved_address, saved_origin};
pub use new_password::{
    KeptPassword, PageRules, PasswordAnswer, PasswordChoices, PasswordNotice, PasswordQuestion,
    PasswordUse, UserWanted,
};
pub use save::{KnownLogin, LoginDraft, LoginEdit, SaveAnswer, SaveQuestion, TypedLogin};

use zbus::object_server::SignalEmitter;
use zbus::zvariant::{DeserializeDict, SerializeDict, Type, as_value};

/// Well-known name of the vault owner.
pub const BUS_NAME: &str = "org.kryptopass.Vault";
/// The one object every interface lives on.
pub const OBJECT_PATH: &str = "/org/kryptopass/Vault";

/// Longest search text `Window.Search` accepts, in characters.
const MAX_QUERY_CHARS: usize = 256;
/// Longest XDG activation token `Window.SetActivationToken` accepts.
const MAX_ACTIVATION_TOKEN_BYTES: usize = 256;

/// Largest icon edge an owner sends for a result; KRunner accepts up to 2048.
pub const MAX_ICON_DIMENSION: u32 = 64;
/// RGBA8888 pixels for the largest allowed icon.
pub const MAX_ICON_RGBA_BYTES: usize =
    (MAX_ICON_DIMENSION as usize) * (MAX_ICON_DIMENSION as usize) * 4;
pub const ICON_KIND_THEME: &str = "theme";
pub const ICON_KIND_RASTER: &str = "raster";

/// What a caller asked the owner's UI to do. The owner runs it on its own
/// thread; the bus never waits for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Show,
    NewItem,
    Search(String),
    Configure,
    ShowDevices,
    /// Lock at once; an unsaved draft is lost.
    Lock,
    /// Lock, letting the user keep an unsaved draft first.
    RequestLock,
    /// Show the unlock screen; the user starts it.
    RequestUnlock,
    /// Ask for the passphrase now: the user has just made the gesture. The
    /// owner reports a refusal with [`Service::unlock_dismissed`].
    Unlock,
    /// XDG activation token the next window activation should use.
    ActivationToken(String),
    SyncNow(String),
    /// An approval appeared or ended; the owner shows the oldest one.
    ApprovalsChanged,
    /// `Approvals.Show(id)`: bring that approval to the front.
    ShowApproval(String),
    /// A level-2 or level-3 permission was granted, revoked or cleared.
    GrantsChanged,
    /// A login was saved from the browser: the list is out of date.
    VaultChanged,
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
            Action::RequestLock => "requestLock",
            Action::RequestUnlock => "requestUnlock",
            Action::Unlock => "unlock",
            Action::ActivationToken(_) => "activationToken",
            Action::SyncNow(_) => "syncNow",
            Action::ApprovalsChanged => "approvalsChanged",
            Action::ShowApproval(_) => "showApproval",
            Action::GrantsChanged => "grantsChanged",
            Action::VaultChanged => "vaultChanged",
        }
    }

    /// The text argument, if the action has one.
    pub fn argument(&self) -> &str {
        match self {
            Action::Search(text)
            | Action::ActivationToken(text)
            | Action::SyncNow(text)
            | Action::ShowApproval(text) => text,
            _ => "",
        }
    }
}

/// The owner side: receives actions from the bus thread. It must hand them
/// to its UI thread and return at once.
pub trait Host: Send + Sync + 'static {
    fn dispatch(&self, action: Action);
    /// Puts an approved secret on the owner's clipboard, which clears it on
    /// its own timer. Called from the bus thread.
    fn copy_secret(&self, value: Zeroizing<String>);
    /// Seconds until the owner clears a copied value; 0 if it does not.
    /// Called from the bus thread.
    fn clipboard_seconds(&self) -> u32;
    /// Id of the profile for passwords the user chose last; empty if none.
    /// Called from the bus thread.
    fn password_profile(&self) -> String;
    /// Asks the user which account to fill, `None` if they dismiss the
    /// question. Without accounts they can still look for one of another site.
    /// Blocks until then; called on a blocking thread.
    fn choose_account(&self, question: &FillQuestion) -> Option<FillChoice>;
    /// Asks whether to fill in the page the only account of the question,
    /// which is of another site. Blocks like `choose_account`.
    fn confirm_other(&self, question: &FillQuestion) -> bool;
    /// Tells the user why nothing was filled. May block; called on a blocking
    /// thread.
    fn fill_notice(&self, notice: FillNotice);
    /// Takes down the questions of `choose_account` that are on screen.
    fn close_questions(&self);
    /// Asks whether to save a login the user has just typed; `None` if they
    /// dismiss it. Blocks like `choose_account`.
    fn offer_save(&self, question: &SaveQuestion) -> Option<SaveAnswer>;
    /// Takes down the questions of `offer_save` with a lower number, also one
    /// that is about to be shown.
    fn close_save_questions(&self, before: u64);
    /// Shows a login for the user to correct, `None` if they leave it as it is.
    /// Blocks like `choose_account`, but only `close_edits` takes it down: what
    /// they are typing outlives other questions.
    fn edit_login(&self, draft: &LoginDraft) -> Option<LoginEdit>;
    /// Takes down those of `edit_login`: the vault was locked.
    fn close_edits(&self);
    /// Tells the user that a login they chose to save, or what they changed in
    /// it, was not saved.
    fn save_failed(&self);
    /// Shows a password for the user to accept, `None` if they dismiss it.
    /// Blocks like `choose_account`, and `close_questions` takes it down.
    fn choose_password(&self, question: &PasswordQuestion) -> Option<PasswordAnswer>;
    /// Tells the user that a new password is in the vault, with an empty `user`
    /// if nobody knows it. Blocks; whether they want to correct it.
    fn password_saved(&self, site: &str, user: &str) -> bool;
    /// Tells the user what was done with a new password. May block.
    fn password_notice(&self, notice: &PasswordNotice);
    /// Asks whether the account or the change went well, to save its password:
    /// `false` to discard it, `None` if they do not say. Blocks.
    fn confirm_password(&self, site: &str, user: &str) -> Option<bool>;
}

/// The open vault: read access, and saving a login the user accepted. Called
/// on a blocking thread.
pub trait Vault: Send + Sync + 'static {
    /// Items whose title or indexed fields match `query`, best first; an
    /// empty query lists everything.
    fn search(&self, query: &str, options: &SearchOptions) -> Result<Vec<Item>, VaultError>;
    fn get(&self, id: &str) -> Result<Item, VaultError>;
    /// The item's normalized icon: a theme name or bounded RGBA pixels.
    fn icon(&self, id: &str) -> Result<Icon, VaultError>;
    /// One field of one item: `password`, `username` or `totp` (the current
    /// code).
    fn secret(&self, id: &str, field: &str) -> Result<Zeroizing<String>, VaultError>;
    /// Logins whose signed content has an address that belongs to `page`.
    fn accounts(&self, page: &Page) -> Result<Vec<FillAccount>, VaultError>;
    /// One login, from its signed content, whatever its site.
    fn account(&self, id: &str) -> Result<FillAccount, VaultError>;
    /// The values of `fields` the item has. Opens the item and compares its
    /// addresses again: `NotFound` unless it still has the `approved` one (as
    /// [`saved_origin`] writes it) and it is as close as when it was chosen. Without
    /// `closeness` the user approved an account of another site.
    fn fill_values(
        &self,
        id: &str,
        page: &Page,
        approved: &str,
        closeness: Option<Closeness>,
        fields: &[FillField],
    ) -> Result<FillValues, VaultError>;
    /// Compares what was typed with the signed content of the accounts of that
    /// same site.
    fn known_login(&self, login: &TypedLogin) -> Result<KnownLogin, VaultError>;
    /// Writes it: a new item, or only the password of the one that `known`
    /// names. Fails if the vault no longer matches `known`.
    fn save_login(&self, login: &TypedLogin, known: &KnownLogin) -> Result<(), VaultError>;
    /// Changes only what is given of the login `id`.
    fn edit_login(
        &self,
        id: &str,
        user: Option<&str>,
        password: Option<&Zeroizing<String>>,
    ) -> Result<(), VaultError>;
    /// Users of the person's accounts that a new one may have, the likely first.
    fn usual_users(&self, wanted: UserWanted) -> Result<Vec<String>, VaultError>;
    /// Puts a password in the history, encrypted and on disk when it returns.
    fn keep_password(&self, kept: &KeptPassword) -> Result<(), VaultError>;
    /// Those of `page` that are in the history and not in the vault.
    fn kept_passwords(&self, page: &Page) -> Result<Vec<KeptPassword>, VaultError>;
    /// Writes it in the account it is for, or in a new one. Returns the UUID of
    /// the account.
    fn settle_password(&self, kept: &KeptPassword) -> Result<String, VaultError>;
    /// Stops offering it. It stays in the history for a while.
    fn discard_password(&self, id: &str);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultError {
    Locked,
    NotFound,
    Unavailable,
}

impl From<VaultError> for Error {
    fn from(error: VaultError) -> Self {
        match error {
            VaultError::Locked => Error::Locked("vault".into()),
            VaultError::NotFound => Error::NotFound("item".into()),
            VaultError::Unavailable => Error::Busy("vault".into()),
        }
    }
}

/// Most items one `Items.Search` returns.
pub const MAX_SEARCH_RESULTS: u32 = 50;

/// How `Items.Search` looks, as `a{sv}`: a missing key keeps its default and
/// an unknown one is ignored, so options can be added without breaking callers.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Type)]
#[zvariant(signature = "a{sv}")]
#[serde(default)]
pub struct SearchOptions {
    /// At most this many items, from 1 to [`MAX_SEARCH_RESULTS`].
    #[serde(with = "as_value")]
    pub limit: u32,
    /// Leave out items without a field to copy, before `limit` applies.
    #[serde(with = "as_value")]
    pub copyable: bool,
    /// Folder names match too.
    #[serde(with = "as_value")]
    pub folders: bool,
    /// Names of the item types match too.
    #[serde(with = "as_value")]
    pub kinds: bool,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            limit: MAX_SEARCH_RESULTS,
            copyable: false,
            folders: false,
            kinds: false,
        }
    }
}

/// An item summary for `Items.Search` and `Items.Get`; never a secret.
#[derive(Debug, Clone, Default, PartialEq, Eq, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct Item {
    /// UUID.
    pub id: String,
    /// The item's template, such as `login`.
    pub kind: String,
    pub title: String,
    /// Username or email; empty if none.
    pub user: String,
    /// Host of the first web address; empty if none.
    pub domain: String,
    /// Folder path, `Work/Banks`; empty at the top.
    pub folder: String,
    /// Fields `Copy` and `Read` can deliver: `password`, `username`, `totp`.
    pub fields: Vec<String>,
    /// Opaque key of the item's icon: `theme:<name>` or `raster:<...>`;
    /// empty when no icon is available. Pixels come from `Items.Icon`.
    pub icon_key: String,
}

/// A normalized item icon returned by `Items.Icon`.
///
/// Theme icons carry only `name`. Raster icons carry bounded RGBA8888 rows
/// (`width * height * 4` bytes in `rgba`), ready for KRunner's `icon-data`
/// property.
#[derive(Debug, Clone, Default, PartialEq, Eq, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct Icon {
    pub key: String,
    /// `theme` | `raster`.
    pub kind: String,
    /// Theme icon name when `kind` is `theme`; empty otherwise.
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub row_stride: u32,
    pub rgba: Vec<u8>,
}

impl Icon {
    /// Whether this is a valid theme icon entry from the owner.
    pub fn valid_theme(&self) -> bool {
        self.kind == ICON_KIND_THEME
            && self.key.starts_with("theme:")
            && !self.name.is_empty()
            && self.name.len() <= 128
            && self
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
    }

    /// Whether this is a bounded RGBA8888 icon from the owner.
    pub fn valid_raster(&self) -> bool {
        self.kind == ICON_KIND_RASTER
            && self.key.starts_with("raster:")
            && self.width > 0
            && self.width <= MAX_ICON_DIMENSION
            && self.height > 0
            && self.height <= MAX_ICON_DIMENSION
            && self.row_stride == self.width.saturating_mul(4)
            && self.rgba.len() == (self.row_stride as usize).saturating_mul(self.height as usize)
            && self.rgba.len() <= MAX_ICON_RGBA_BYTES
    }
}

/// A request waiting for the user in the owner's window.
#[derive(Debug, Clone, Default, PartialEq, Eq, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct Approval {
    pub id: String,
    /// `read` (search the vault) | `secret` (one field of one item).
    pub kind: String,
    /// Real executable of the caller.
    pub program: String,
    /// Friendly name of the caller for the approval UI.
    pub program_name: String,
    /// The caller is one of KryptoPass's own helpers.
    pub program_own: bool,
    /// Item title; empty for `read`.
    pub item: String,
    /// Field asked for; empty for `read`.
    pub field: String,
    /// Unix seconds.
    pub since: i64,
}

/// One individual-entry secret permission, until the vault locks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryGrant {
    /// Real executable of the program.
    pub program: String,
    /// Item UUID used by the policy.
    pub item_id: String,
    /// Item title captured when the permission was granted.
    pub item: String,
}

/// Current level-2 and level-3 permissions for the settings window.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grants {
    /// Programs remembered for search access (`bus-grants-v1.json`).
    pub readers: Vec<String>,
    /// Origins where saving a login is never offered, also remembered.
    pub never_save: Vec<String>,
    /// Programs allowed to copy secrets from every entry until lock.
    pub all_entries: Vec<String>,
    /// Programs allowed to copy secrets from one entry until lock.
    pub entries: Vec<EntryGrant>,
}

/// The user's answer to an [`Approval`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Deny,
    /// `read`: this program may search the vault from now on.
    AllowReader,
    /// `secret`: this item, for this program, until the vault locks.
    AllowItem,
    /// `secret`: every item, for this program, until the vault locks.
    AllowProgram,
}

/// How often one of KryptoPass's own programs asks before copying a secret.
/// A program without a choice asks for each entry and may be allowed all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyConfirmation {
    /// Never while the vault is open.
    Automatic,
    /// The first copy can allow every entry until the vault locks.
    Session,
    /// Every entry needs its own approval.
    EachEntry,
}

/// One of KryptoPass's own helpers: its exact executable and how to call it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnProgram {
    pub path: PathBuf,
    pub name: String,
}

/// Fixed choices of the owner.
#[derive(Debug, Clone, Default)]
pub struct Config {
    /// Programs with level 2 without asking (KRunner runner, `kp`).
    pub trusted: Vec<PathBuf>,
    /// KryptoPass helpers and their user-facing names; their path is not
    /// shown in the approval window.
    pub own_programs: Vec<OwnProgram>,
    /// Where level-2 grants are kept between runs.
    pub grants_path: Option<PathBuf>,
    /// The browser extension's native host: the only program that may use
    /// `Fill`, and only when one of `browsers` started it.
    pub fill_host: Option<PathBuf>,
    /// Real executables of the supported browsers.
    pub browsers: Vec<PathBuf>,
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
pub(crate) struct Shared {
    host: Arc<dyn Host>,
    vault: Arc<dyn Vault>,
    own_programs: Vec<OwnProgram>,
    locked: AtomicBool,
    devices: Mutex<Vec<Device>>,
    policy: Mutex<policy::Policy>,
    connection: OnceLock<zbus::Connection>,
    fill: fill::State,
    save: save::State,
    new_password: new_password::State,
}

impl Shared {
    fn dispatch(&self, action: Action) {
        tracing::info!(phase = "bus", action = action.name(), "bus action");
        self.host.dispatch(action);
    }

    fn policy(&self) -> MutexGuard<'_, policy::Policy> {
        self.policy.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The configured name of one of KryptoPass's own helpers, by exact path.
    pub(crate) fn own_program_name(&self, program: &std::path::Path) -> Option<&str> {
        self.own_programs
            .iter()
            .find(|known| known.path == program)
            .map(|known| known.name.as_str())
    }

    fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Acquire)
    }

    /// Tells the UI and the bus that the pending list changed.
    async fn approvals_changed(&self) {
        self.host.dispatch(Action::ApprovalsChanged);
        let Some(connection) = self.connection.get() else {
            return;
        };
        let result = async {
            let interface = connection
                .object_server()
                .interface::<_, items::Approvals>(OBJECT_PATH)
                .await?;
            items::Approvals::changed(interface.signal_emitter()).await
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(phase = "bus", %error, "approvals change not signalled");
        }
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

    /// Level 0. Locks at once; an unsaved draft is lost.
    fn lock(&self) {
        self.shared.dispatch(Action::Lock);
    }

    /// Level 0. Like `Lock`, but the owner first asks about an unsaved draft,
    /// so the vault may stay open. The answer arrives as a `Locked` change.
    fn request_lock(&self) {
        self.shared.dispatch(Action::RequestLock);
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

    /// Level 0. Lets the window this caller is about to cause (unlock,
    /// approval) take the focus on Wayland. The compositor validates the
    /// token, so a made-up one has no effect.
    fn set_activation_token(&self, token: String) -> Result<(), Error> {
        if token.is_empty()
            || token.len() > MAX_ACTIVATION_TOKEN_BYTES
            || !token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            tracing::warn!(phase = "bus", reason = "token", "activation token refused");
            return Err(Error::InvalidArgument("token".into()));
        }
        self.shared.dispatch(Action::ActivationToken(token));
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
    pub fn start(
        host: Arc<dyn Host>,
        vault: Arc<dyn Vault>,
        config: Config,
        locked: bool,
    ) -> zbus::Result<Self> {
        let Config {
            trusted,
            own_programs,
            grants_path,
            fill_host,
            browsers,
        } = config;
        let shared = Arc::new(Shared {
            host,
            vault,
            own_programs,
            policy: Mutex::new(policy::Policy::new(trusted, grants_path)),
            locked: AtomicBool::new(locked),
            devices: Mutex::new(Vec::new()),
            connection: OnceLock::new(),
            fill: fill::State::new(fill_host, browsers),
            save: save::State::default(),
            new_password: new_password::State::default(),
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
            .serve_at(
                OBJECT_PATH,
                items::Items {
                    shared: shared.clone(),
                },
            )?
            .serve_at(
                OBJECT_PATH,
                items::Approvals {
                    shared: shared.clone(),
                },
            )?
            .serve_at(
                OBJECT_PATH,
                fill::Fill {
                    shared: shared.clone(),
                },
            )?
            .serve_at(
                OBJECT_PATH,
                save::Save {
                    shared: shared.clone(),
                },
            )?
            .serve_at(
                OBJECT_PATH,
                new_password::NewPassword {
                    shared: shared.clone(),
                },
            )?
            .serve_at(
                OBJECT_PATH,
                generator::Generator {
                    shared: shared.clone(),
                },
            )?
            // zbus lets any program take the name by default: it would receive
            // the logins browsers offer to save.
            .allow_name_replacements(false)
            .replace_existing_names(false)
            .name(BUS_NAME)?
            .build()?;
        let _ = shared.connection.set(connection.inner().clone());
        tracing::info!(phase = "bus", name = BUS_NAME, "vault bus started");
        Ok(Self { connection, shared })
    }

    /// Publishes the lock state; emits `PropertiesChanged` when it changes.
    pub fn set_locked(&self, locked: bool) {
        let was_locked = self.shared.locked.swap(locked, Ordering::AcqRel);
        if locked && !was_locked {
            let had_pending = {
                let mut policy = self.shared.policy();
                let had = !policy.pending.is_empty();
                policy.lock();
                had
            };
            self.shared.fill.lock();
            self.shared.new_password.lock();
            self.shared.host.close_questions();
            self.shared.host.close_edits();
            let next = self.shared.save.end();
            self.shared.host.close_save_questions(next);
            tracing::info!(phase = "bus", had_pending, "bus grants cleared on lock");
            self.shared.dispatch(Action::GrantsChanged);
            if had_pending {
                zbus::block_on(self.shared.approvals_changed());
            }
        }
        if was_locked && !locked {
            self.shared.fill.unlocked();
        }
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

    /// Approvals waiting for the user, oldest first.
    pub fn pending(&self) -> Vec<Approval> {
        let policy = self.shared.policy();
        let mut list: Vec<Approval> = policy
            .pending
            .values()
            .map(|pending| pending.approval.clone())
            .collect();
        list.sort_by_key(|approval| approval.id.parse::<u64>().unwrap_or(u64::MAX));
        list
    }

    /// The user's answer, from the owner's window. False if it was no
    /// longer waiting.
    pub fn answer(&self, id: &str, answer: Answer) -> bool {
        let pending = self.shared.policy().pending.remove(id);
        let Some(pending) = pending else {
            return false;
        };
        tracing::info!(phase = "bus", id, ?answer, kind = %pending.approval.kind, "approval answered");
        let _ = pending.reply.try_send(answer);
        zbus::block_on(self.shared.approvals_changed());
        true
    }

    /// Current permissions for the owner's settings window.
    pub fn grants(&self) -> Grants {
        self.shared.policy().grants()
    }

    /// How `program` asks before copying, if the owner chose it.
    pub fn copy_confirmation(&self, program: &str) -> Option<CopyConfirmation> {
        self.shared
            .policy()
            .confirmation(std::path::Path::new(program))
    }

    /// Sets how `program` asks before copying and drops its permissions.
    pub fn set_copy_confirmation(&self, program: &std::path::Path, choice: CopyConfirmation) {
        if self.shared.policy().set_confirmation(program, choice) {
            tracing::info!(phase = "bus", program = %program.display(), ?choice, "copy confirmation set");
            self.shared.dispatch(Action::GrantsChanged);
        }
    }

    /// Forgets a program's remembered search access.
    pub fn revoke_reader(&self, program: &str) -> bool {
        let removed = self
            .shared
            .policy()
            .revoke_reader(std::path::Path::new(program));
        if removed {
            self.shared.dispatch(Action::GrantsChanged);
        }
        removed
    }

    /// Removes a program's all-entries secret permission.
    pub fn revoke_all_entries(&self, program: &str) -> bool {
        let removed = self
            .shared
            .policy()
            .revoke_all_entries(std::path::Path::new(program));
        if removed {
            self.shared.dispatch(Action::GrantsChanged);
        }
        removed
    }

    /// Offers again to save logins in a site.
    pub fn revoke_never_save(&self, origin: &str) -> bool {
        let removed = self.shared.policy().revoke_never_save(origin);
        if removed {
            self.shared.dispatch(Action::GrantsChanged);
        }
        removed
    }

    /// The user did not unlock the vault: whoever waited for it stops.
    pub fn unlock_dismissed(&self) {
        self.shared.fill.unlock_dismissed();
    }

    /// Removes one program's permission for one entry, and ends the logins
    /// it had in progress with it.
    pub fn revoke_entry(&self, program: &str, item_id: &str) -> bool {
        let removed = self
            .shared
            .policy()
            .revoke_entry(std::path::Path::new(program), item_id);
        // After the permission, so no new login starts with it in between.
        self.shared
            .fill
            .revoke(std::path::Path::new(program), item_id);
        if removed {
            self.shared.dispatch(Action::GrantsChanged);
        }
        removed
    }
}
