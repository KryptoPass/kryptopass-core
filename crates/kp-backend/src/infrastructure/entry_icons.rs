//! Bounded local image ingestion and vault-scoped image-provider resources.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use anyhow::{Result, ensure};
use kryptopass_bus::{MAX_ICON_DIMENSION, MAX_ICON_RGBA_BYTES};
use kryptopass_core::{EntryIcon, EntryIconAsset};
use uuid::Uuid;

/// Turns any supported image into the PNG the vault stores. The UI installs it
/// at start-up until the backend decodes images itself.
static NORMALIZER: OnceLock<IconNormalizer> = OnceLock::new();

pub type IconNormalizer = fn(&[u8]) -> Vec<u8>;

/// Installs the image normalizer. Only the first call counts.
pub fn set_icon_normalizer(normalize: IconNormalizer) {
    let _ = NORMALIZER.set(normalize);
}

/// RGBA8888 pixels scaled down for the bus icon protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IconRaster {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// Decodes a canonical vault PNG into a bounded RGBA icon. Desktop installs
/// it using Qt; without it rasters fall back to theme icons.
pub type IconRasterizer = fn(&[u8]) -> Option<IconRaster>;
static RASTERIZER: OnceLock<IconRasterizer> = OnceLock::new();

/// Installs the bus icon rasterizer. Only the first call counts.
pub fn set_icon_rasterizer(rasterize: IconRasterizer) {
    let _ = RASTERIZER.set(rasterize);
}

/// Reads a cached favicon PNG by host. Desktop installs it; it must only read
/// the local cache and never perform network requests.
pub type FaviconCacheReader = fn(&str) -> Vec<u8>;
static FAVICON_READER: OnceLock<FaviconCacheReader> = OnceLock::new();

/// Installs the cached favicon reader. Only the first call counts.
pub fn set_favicon_cache_reader(reader: FaviconCacheReader) {
    let _ = FAVICON_READER.set(reader);
}

/// Cheap cache stamp (mtime + size) for a cached favicon; zero when absent.
pub type FaviconCacheStamp = fn(&str) -> u64;
static FAVICON_STAMP: OnceLock<FaviconCacheStamp> = OnceLock::new();

/// Installs the favicon cache stamp reader used to compute item icon keys
/// without reading or decoding the PNG on every search.
pub fn set_favicon_cache_stamp(stamp: FaviconCacheStamp) {
    let _ = FAVICON_STAMP.set(stamp);
}

pub fn cached_favicon_stamp(host: &str) -> Option<u64> {
    let read = FAVICON_STAMP.get()?;
    let stamp = read(host);
    (stamp != 0).then_some(stamp)
}

/// Returns normalized RGBA pixels for a canonical PNG, valid for the bus.
pub fn rasterize_icon(png: &[u8]) -> Option<IconRaster> {
    let rasterize = RASTERIZER.get()?;
    let raster = rasterize(png)?;
    let expected = (raster.width as usize)
        .checked_mul(raster.height as usize)?
        .checked_mul(4)?;
    (raster.width > 0
        && raster.width <= MAX_ICON_DIMENSION
        && raster.height > 0
        && raster.height <= MAX_ICON_DIMENSION
        && raster.rgba.len() == expected
        && expected <= MAX_ICON_RGBA_BYTES)
        .then_some(raster)
}

/// Returns the validated normalized PNG of a cached favicon, if present.
pub fn cached_favicon_png(host: &str) -> Option<Vec<u8>> {
    let read = FAVICON_READER.get()?;
    let png = read(host);
    if png.is_empty() || png.len() > kryptopass_core::MAX_ENTRY_ICON_BYTES {
        return None;
    }
    EntryIconAsset {
        id: Uuid::new_v4(),
        png: png.clone(),
    }
    .validate()
    .ok()?;
    Some(png)
}

#[derive(Default)]
struct IconStore {
    path: Option<PathBuf>,
    scope: Uuid,
    staged: Option<EntryIconAsset>,
}

fn store() -> &'static Mutex<IconStore> {
    static STORE: OnceLock<Mutex<IconStore>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(IconStore::default()))
}

pub fn bind_store(path: &Path) {
    if let Ok(mut state) = store().lock() {
        if state.path.as_deref() != Some(path) {
            state.path = Some(path.to_owned());
            state.scope = Uuid::new_v4();
            state.staged = None;
        }
    }
}

pub fn source_for(icon: Option<&EntryIcon>) -> String {
    if let Some(EntryIcon::Favicon { host }) = icon {
        return format!("image://org.kryptopass.entryicons/favicon/{host}");
    }
    let Some(EntryIcon::Image { asset_id }) = icon else {
        return String::new();
    };
    let Ok(state) = store().lock() else {
        return String::new();
    };
    format!(
        "image://org.kryptopass.entryicons/{}/{}",
        state.scope, asset_id
    )
}

pub fn stage(asset: &EntryIconAsset) {
    if let Ok(mut state) = store().lock() {
        state.staged = Some(asset.clone());
    }
}

pub fn clear_stage() {
    if let Ok(mut state) = store().lock() {
        state.staged = None;
    }
}

pub fn prepare_image(path: &Path) -> Result<EntryIconAsset> {
    const MAX_INPUT: u64 = 4 * 1024 * 1024;
    let file = File::open(path)?;
    ensure!(file.metadata()?.is_file(), "icon source is not a file");
    ensure!(
        file.metadata()?.len() <= MAX_INPUT,
        "icon source is too large"
    );
    let mut input = Vec::new();
    file.take(MAX_INPUT + 1).read_to_end(&mut input)?;
    ensure!(input.len() as u64 <= MAX_INPUT, "icon source is too large");
    let normalize = NORMALIZER
        .get()
        .ok_or_else(|| anyhow::anyhow!("no icon normalizer is installed"))?;
    let png = normalize(&input);
    let asset = EntryIconAsset {
        id: Uuid::new_v4(),
        png,
    };
    asset.validate()?;
    Ok(asset)
}

pub fn entry_icon_bytes(source: &str) -> Vec<u8> {
    read_resource(source).unwrap_or_default()
}

fn read_resource(source: &str) -> Result<Vec<u8>> {
    let (scope, asset) = source
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("invalid icon source"))?;
    let scope = Uuid::parse_str(scope)?;
    let id = Uuid::parse_str(asset)?;
    let path = {
        let state = store()
            .lock()
            .map_err(|_| anyhow::anyhow!("icon store unavailable"))?;
        ensure!(scope == state.scope, "icon belongs to another vault");
        if let Some(asset) = &state.staged {
            if asset.id == id {
                return Ok(asset.png.clone());
            }
        }
        state
            .path
            .clone()
            .ok_or_else(|| anyhow::anyhow!("no icon store"))?
    };
    use kryptopass_core::vault::Store as _;
    let store =
        kryptopass_store::SqliteStore::open_existing(&path, crate::vault_access::identity()?)?;
    store
        .icon_asset(id)?
        .map(|asset| asset.png)
        .ok_or_else(|| anyhow::anyhow!("icon not found"))
}
