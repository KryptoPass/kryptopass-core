//! Device certificates and revocations, already verified by whoever adds them.

use kryptopass_identity::PublicIdentity;
use kryptopass_sync::{Certificate, Fingerprint, Revocation, Statements};
use rusqlite::{Connection, params};

use super::device;
use crate::convert::{SqlResult, StoreResult, corrupt, fingerprint_bytes, fingerprint_text};
use kryptopass_core::vault::StoreError;

pub(super) fn load(connection: &Connection) -> StoreResult<Statements> {
    let mut statement = connection
        .prepare(
            "SELECT signing_key, static_key, fingerprint, created_at_millis, signature, device_id \
             FROM device_certificates ORDER BY device_id, fingerprint",
        )
        .sql()?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Vec<u8>>(4)?,
                row.get::<_, Vec<u8>>(5)?,
            ))
        })
        .sql()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .sql()?;
    let mut statements = Statements::default();
    for (signing, fixed, key, created, signature, id) in rows {
        let identity = PublicIdentity::new(public_key(&signing)?, public_key(&fixed)?)
            .map_err(|_| corrupt("device certificate"))?;
        if identity.device_id != device(&id)? {
            return Err(corrupt("device certificate"));
        }
        statements.certificates.push(Certificate {
            device: identity,
            key: fingerprint(&key)?,
            created_at_millis: millis(created)?,
            signature,
        });
    }
    let mut statement = connection
        .prepare(
            "SELECT device_id, fingerprint, created_at_millis, signature \
             FROM device_revocations ORDER BY device_id, fingerprint",
        )
        .sql()?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Vec<u8>>(3)?,
            ))
        })
        .sql()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .sql()?;
    for (id, key, created, signature) in rows {
        statements.revocations.push(Revocation {
            device: device(&id)?,
            key: fingerprint(&key)?,
            created_at_millis: millis(created)?,
            signature,
        });
    }
    Ok(statements)
}

pub(super) fn insert(connection: &Connection, news: &Statements) -> StoreResult<()> {
    for certificate in &news.certificates {
        connection
            .execute(
                "INSERT INTO device_certificates(device_id, fingerprint, signing_key, static_key, \
                     created_at_millis, signature) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT(device_id, fingerprint) DO NOTHING",
                params![
                    certificate.device.device_id.as_bytes().as_slice(),
                    fingerprint_text(certificate.key.as_bytes())?,
                    certificate.device.signing_public_key.as_slice(),
                    certificate.device.static_public_key.as_slice(),
                    millis_param(certificate.created_at_millis)?,
                    certificate.signature,
                ],
            )
            .sql()?;
    }
    for revocation in &news.revocations {
        connection
            .execute(
                "INSERT INTO device_revocations(device_id, fingerprint, created_at_millis, \
                     signature) VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(device_id, fingerprint) DO NOTHING",
                params![
                    revocation.device.as_bytes().as_slice(),
                    fingerprint_text(revocation.key.as_bytes())?,
                    millis_param(revocation.created_at_millis)?,
                    revocation.signature,
                ],
            )
            .sql()?;
    }
    Ok(())
}

fn public_key(bytes: &[u8]) -> StoreResult<[u8; 32]> {
    bytes.try_into().map_err(|_| corrupt("device certificate"))
}

fn fingerprint(raw: &str) -> StoreResult<Fingerprint> {
    Fingerprint::new(fingerprint_bytes(raw)?).map_err(|_| corrupt("certifying key"))
}

fn millis(value: i64) -> StoreResult<u64> {
    u64::try_from(value).map_err(|_| corrupt("statement date"))
}

fn millis_param(value: u64) -> StoreResult<i64> {
    i64::try_from(value).map_err(|_| StoreError::Rejected("invalid statement date"))
}
