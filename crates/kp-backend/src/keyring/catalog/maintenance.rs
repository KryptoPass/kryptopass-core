//! Bookkeeping outside explicit edits: ownership discovery and export dates.

use anyhow::Result;
use kryptopass_openpgp::{Fingerprint, KeyInfo};

use super::store::update;

/// Preserve discovered ownership when private material is later moved off this device.
pub fn observe(keys: &[KeyInfo]) -> Result<()> {
    update(|catalog| {
        for key in keys.iter().filter(|key| key.has_secret) {
            let identity = catalog
                .identities
                .entry(key.fingerprint.to_string())
                .or_default();
            if identity.own.is_none() {
                identity.own = Some(true);
            }
        }
        Ok(())
    })?;
    Ok(())
}

pub fn record_export(fingerprint: &str, action: &str) -> Result<()> {
    if !matches!(action, "backupPrivate" | "prepareRevocation") {
        return Ok(());
    }
    let fingerprint = Fingerprint::parse(fingerprint)?;
    update(|catalog| {
        let identity = catalog
            .identities
            .entry(fingerprint.to_string())
            .or_default();
        if action == "backupPrivate" {
            identity.backup_exported_at = Some(super::now());
        } else {
            identity.revocation_exported_at = Some(super::now());
        }
        Ok(())
    })?;
    Ok(())
}
