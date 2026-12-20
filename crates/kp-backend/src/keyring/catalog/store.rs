//! Reading and atomically updating the catalog file.

use anyhow::{Context, Result, bail};

use super::Catalog;

fn decode(bytes: Option<Vec<u8>>) -> Result<Catalog> {
    let catalog: Catalog = match bytes {
        Some(bytes) => serde_json::from_slice(&bytes).context("invalid identity catalog")?,
        None => Catalog {
            version: 1,
            ..Default::default()
        },
    };
    if catalog.version != 1 {
        bail!("unsupported identity catalog version");
    }
    Ok(catalog)
}

pub fn read() -> Result<Catalog> {
    crate::storage::paths::with_identity_catalog(|bytes| Ok((decode(bytes)?, None)))
}

pub fn update(edit: impl FnOnce(&mut Catalog) -> Result<()>) -> Result<Catalog> {
    crate::storage::paths::with_identity_catalog(|bytes| {
        let mut catalog = decode(bytes)?;
        edit(&mut catalog)?;
        let bytes = serde_json::to_vec(&catalog)?;
        Ok((catalog, Some(bytes)))
    })
}
