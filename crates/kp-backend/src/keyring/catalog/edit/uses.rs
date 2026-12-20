//! Uses and labels of the subkeys of one identity.

use anyhow::{Context, Result, bail};
use kryptopass_i18n::ki18n;
use kryptopass_openpgp::{Fingerprint, KeyInfo};

use super::super::Catalog;
use super::super::model::{KeyUse, Purpose};
use super::{key, label};

pub(super) fn add(
    catalog: &mut Catalog,
    keys: &[KeyInfo],
    fingerprint: &str,
    target: &str,
    name: String,
    purpose: Purpose,
) -> Result<()> {
    let key = key(keys, fingerprint)?;
    let target = Fingerprint::parse(target)?;
    let subkey = key
        .subkeys
        .iter()
        .find(|subkey| subkey.fingerprint.as_ref() == Some(&target))
        .context(ki18n!("Select a key of this identity."))?;
    let compatible = match purpose {
        Purpose::Encrypt => subkey.can_encrypt,
        Purpose::Sign => subkey.can_sign,
        Purpose::Authenticate => subkey.can_authenticate,
        Purpose::General => true,
    };
    if !compatible
        || key.revoked
        || key.expired
        || key.disabled
        || key.invalid
        || subkey.revoked
        || subkey.expired
        || subkey.disabled
        || subkey.invalid
    {
        bail!(ki18n!("The key is not available for that use."));
    }
    let identity = catalog
        .identities
        .entry(key.fingerprint.to_string())
        .or_default();
    if identity.uses.len() >= 128 {
        bail!(ki18n!("This identity already has 128 uses."));
    }
    identity.uses.push(KeyUse {
        id: uuid::Uuid::new_v4().to_string(),
        label: label(name)?,
        purpose,
        fingerprint: target.to_string(),
    });
    Ok(())
}

pub(super) fn remove(
    catalog: &mut Catalog,
    keys: &[KeyInfo],
    fingerprint: &str,
    id: &str,
) -> Result<()> {
    let key = key(keys, fingerprint)?;
    catalog
        .identities
        .entry(key.fingerprint.to_string())
        .or_default()
        .uses
        .retain(|usage| usage.id != id);
    Ok(())
}

pub(super) fn set_label(
    catalog: &mut Catalog,
    keys: &[KeyInfo],
    fingerprint: &str,
    target: &str,
    name: String,
) -> Result<()> {
    let key = key(keys, fingerprint)?;
    let target = Fingerprint::parse(target)?;
    if !key
        .subkeys
        .iter()
        .any(|subkey| subkey.fingerprint.as_ref() == Some(&target))
    {
        bail!(ki18n!("Select a key of this identity."));
    }
    let name = if name.trim().is_empty() {
        None
    } else {
        Some(label(name)?)
    };
    let identity = catalog
        .identities
        .entry(key.fingerprint.to_string())
        .or_default();
    identity
        .uses
        .retain(|usage| usage.fingerprint != target.as_str());
    if let Some(label) = name {
        identity.uses.push(KeyUse {
            id: uuid::Uuid::new_v4().to_string(),
            label,
            purpose: Purpose::General,
            fingerprint: target.to_string(),
        });
    }
    Ok(())
}
