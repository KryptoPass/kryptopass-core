//! The icons of the items, from `kp-icons`.
//!
//! Whoever opens the vault makes a [`VaultIcons`] with the table and the OpenPGP of
//! the app, and locks it with the vault. What to fetch, save or ask for is decided
//! there, never in the app.

use std::sync::{Arc, Mutex, PoisonError};

use kp_icons::{
    BlobId, Color, ExchangeError, Host, IconRef, Icons, IconsConfig, IconsHandle, ImageId, KeyId,
    Kind, Observer, Parts, Seal, SealError, Sealed, Storage, StorageError, StoredBlob, Usage,
};

/// The icon of an item.
#[derive(Clone, Debug, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum FfiIcon {
    /// That of a site, by its public name.
    Site { host: String },
    /// An image that came in as a file, by its SHA-256 in hexadecimal.
    Custom { image: String },
}

/// An icon some items use, and the fingerprints of the keys that open them.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiIconUsage {
    pub icon: FfiIcon,
    pub keys: Vec<String>,
}

/// An OpenPGP message for one key.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiSealedIcons {
    /// The fingerprint of the key.
    pub key: String,
    pub message: Vec<u8>,
}

/// A row of the table of icons.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiStoredIcons {
    pub id: String,
    pub message: Vec<u8>,
}

/// An icon ready for the screen: rows of premultiplied RGBA.
#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiIconPixels {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// The table of icons did not read or write.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum FfiIconStorageError {
    #[error("the table of icons failed")]
    Failed,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for FfiIconStorageError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed
    }
}

/// OpenPGP did not encrypt or open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum FfiIconSealError {
    #[error("the key is locked")]
    Locked,
    #[error("the message is damaged or for another key")]
    Unreadable,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for FfiIconSealError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Unreadable
    }
}

/// Why the icons could not be exchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum FfiIconsError {
    #[error("the icons are locked")]
    Locked,
    #[error("OpenPGP failed")]
    Seal,
    #[error("the table of icons failed")]
    Storage,
    #[error("the message is damaged or from another version")]
    Unreadable,
}

impl From<ExchangeError> for FfiIconsError {
    fn from(error: ExchangeError) -> Self {
        match error {
            ExchangeError::Locked => Self::Locked,
            ExchangeError::Seal(_) => Self::Seal,
            ExchangeError::Storage(_) => Self::Storage,
            ExchangeError::Unreadable => Self::Unreadable,
        }
    }
}

/// The table of icons of the app. Called from one thread of the core, which waits.
#[uniffi::export(with_foreign)]
pub trait FfiIconStorage: Send + Sync {
    fn read(&self, key: String) -> Result<Vec<FfiStoredIcons>, FfiIconStorageError>;
    /// Adds a row and gives its id. It is on disk when this returns.
    fn add(&self, icons: FfiSealedIcons) -> Result<String, FfiIconStorageError>;
    /// Puts a row in the place of those in `joined`, all or nothing, and gives its id.
    fn replace(
        &self,
        pack: FfiSealedIcons,
        joined: Vec<String>,
    ) -> Result<String, FfiIconStorageError>;
}

/// The OpenPGP of the app. It never asks the person.
#[uniffi::export(with_foreign)]
pub trait FfiIconSeal: Send + Sync {
    fn seal(&self, content: Vec<u8>, key: String) -> Result<Vec<u8>, FfiIconSealError>;
    fn open(&self, message: Vec<u8>) -> Result<Vec<u8>, FfiIconSealError>;
}

/// Told which icons came, changed or went. It must not wait.
#[uniffi::export(with_foreign)]
pub trait FfiIconObserver: Send + Sync {
    fn changed(&self, icons: Vec<FfiIcon>);
}

/// The icons of the open vault.
#[derive(uniffi::Object)]
pub struct VaultIcons {
    /// Taken out to lock.
    open: Mutex<Option<Icons>>,
    handle: IconsHandle,
}

impl std::fmt::Debug for VaultIcons {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VaultIcons")
    }
}

#[uniffi::export]
impl VaultIcons {
    /// Without `downloads` no site is asked for anything: only the other devices.
    #[uniffi::constructor]
    pub fn new(
        storage: Arc<dyn FfiIconStorage>,
        seal: Arc<dyn FfiIconSeal>,
        observer: Arc<dyn FfiIconObserver>,
        downloads: bool,
    ) -> Self {
        let mut config = IconsConfig::default();
        if !downloads {
            config.service.downloads = 0;
        }
        let icons = Icons::open(
            config,
            Parts {
                storage: Arc::new(Table(storage)),
                seal: Arc::new(OpenPgp(seal)),
                observer: Arc::new(Announcer(observer)),
            },
        );
        Self {
            handle: icons.handle(),
            open: Mutex::new(Some(icons)),
        }
    }

    /// Saves what is pending and wipes the icons from memory. It waits for that.
    pub fn lock(&self) {
        let closing = self
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(closing);
    }

    /// Reads the icons of a key that is open.
    pub fn open_key(&self, key: String) {
        if let Some(icons) = &*self.open.lock().unwrap_or_else(PoisonError::into_inner) {
            icons.open_key(KeyId(key));
        }
    }

    /// Takes out what only that key, which closed, may see.
    pub fn close_key(&self, key: String) {
        if let Some(icons) = &*self.open.lock().unwrap_or_else(PoisonError::into_inner) {
            icons.close_key(&KeyId(key));
        }
    }

    /// Every icon the items use, after the vault opens and each time that changes.
    pub fn set_used(&self, used: Vec<FfiIconUsage>) {
        let used = used.into_iter().filter_map(|usage| {
            Some(Usage {
                icon: reference(&usage.icon)?,
                keys: usage.keys.into_iter().map(KeyId).collect(),
            })
        });
        self.handle.set_used(used.collect());
    }

    /// The icon, to fit in a square of `side` pixels. `touch` asks for the one for
    /// Apple devices, large and with a background. `text` is `0xRRGGBB`, the color of
    /// the text around it. `None` until it comes.
    ///
    /// It decodes the image: not in the thread of the screen.
    pub fn draw(&self, icon: FfiIcon, touch: bool, side: u32, text: u32) -> Option<FfiIconPixels> {
        let kind = if touch { Kind::Touch } else { Kind::Normal };
        let [_, red, green, blue] = text.to_be_bytes();
        let pixels = self
            .handle
            .get(&reference(&icon)?, kind)?
            .draw(side, Color { red, green, blue });
        Some(FfiIconPixels {
            width: pixels.width,
            height: pixels.height,
            rgba: pixels.rgba,
        })
    }

    /// What to ask another device for, one message per key.
    pub async fn request(&self) -> Result<Vec<FfiSealedIcons>, FfiIconsError> {
        let requests = self.handle.request().await?;
        Ok(requests.into_iter().map(Into::into).collect())
    }

    /// Answers another device. `None` if this one has nothing of that.
    pub async fn answer(
        &self,
        request: FfiSealedIcons,
    ) -> Result<Option<FfiSealedIcons>, FfiIconsError> {
        Ok(self.handle.answer(request.into()).await?.map(Into::into))
    }

    /// Joins what another device answered.
    pub async fn accept(&self, answer: FfiSealedIcons) -> Result<(), FfiIconsError> {
        Ok(self.handle.accept(answer.into()).await?)
    }
}

/// The site whose icon goes with a web address, if it can have one.
#[uniffi::export]
#[must_use]
pub fn icon_site(address: String) -> Option<String> {
    Host::of_address(&address).map(|host| host.as_str().to_owned())
}

fn reference(icon: &FfiIcon) -> Option<IconRef> {
    match icon {
        FfiIcon::Site { host } => Host::parse(host).ok().map(IconRef::Site),
        FfiIcon::Custom { image } => image_id(image).map(IconRef::Custom),
    }
}

fn image_id(digits: &str) -> Option<ImageId> {
    let mut bytes = [0; 32];
    if digits.len() != bytes.len() * 2 {
        return None;
    }
    for (byte, pair) in bytes.iter_mut().zip(digits.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(ImageId(bytes))
}

impl From<&IconRef> for FfiIcon {
    fn from(icon: &IconRef) -> Self {
        match icon {
            IconRef::Site(host) => Self::Site {
                host: host.as_str().to_owned(),
            },
            IconRef::Custom(ImageId(id)) => Self::Custom {
                image: id.iter().map(|byte| format!("{byte:02x}")).collect(),
            },
        }
    }
}

impl From<Sealed> for FfiSealedIcons {
    fn from(sealed: Sealed) -> Self {
        Self {
            key: sealed.key.0,
            message: sealed.message,
        }
    }
}

impl From<FfiSealedIcons> for Sealed {
    fn from(icons: FfiSealedIcons) -> Self {
        Self {
            key: KeyId(icons.key),
            message: icons.message,
        }
    }
}

struct Table(Arc<dyn FfiIconStorage>);

impl Storage for Table {
    fn read(&self, key: &KeyId) -> Result<Vec<StoredBlob>, StorageError> {
        let rows = self.0.read(key.0.clone()).map_err(|_| StorageError)?;
        Ok(rows
            .into_iter()
            .map(|row| StoredBlob {
                id: BlobId(row.id),
                message: row.message,
            })
            .collect())
    }

    fn add(&self, blob: &Sealed) -> Result<BlobId, StorageError> {
        let added = self.0.add(blob.clone().into());
        added.map(BlobId).map_err(|_| StorageError)
    }

    fn replace(&self, pack: &Sealed, joined: &[BlobId]) -> Result<BlobId, StorageError> {
        let joined = joined.iter().map(|blob| blob.0.clone()).collect();
        let replaced = self.0.replace(pack.clone().into(), joined);
        replaced.map(BlobId).map_err(|_| StorageError)
    }
}

struct OpenPgp(Arc<dyn FfiIconSeal>);

impl Seal for OpenPgp {
    fn seal(&self, content: &[u8], key: &KeyId) -> Result<Vec<u8>, SealError> {
        // Kotlin takes its own copy, which nobody can wipe from here.
        Ok(self.0.seal(content.to_vec(), key.0.clone())?)
    }

    fn open(&self, message: &[u8]) -> Result<Vec<u8>, SealError> {
        Ok(self.0.open(message.to_vec())?)
    }
}

impl From<FfiIconSealError> for SealError {
    fn from(error: FfiIconSealError) -> Self {
        match error {
            FfiIconSealError::Locked => Self::Locked,
            FfiIconSealError::Unreadable => Self::Unreadable,
        }
    }
}

struct Announcer(Arc<dyn FfiIconObserver>);

impl Observer for Announcer {
    fn changed(&self, icons: &[IconRef]) {
        self.0.changed(icons.iter().map(Into::into).collect());
    }
}
