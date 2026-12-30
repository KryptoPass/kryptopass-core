//! The two messages between devices: what is lacking, and a pack with it. Knows no
//! connection.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::icon::{Host, Icon, IconRef, ImageId, KeyId, Timestamp};
use crate::memory::Memory;
use crate::storage::message::{frame, open_frame};
use crate::storage::{SealError, StorageError};

const REQUEST: &[u8; 4] = b"KPQ1";

/// What a device lacks of what its items use.
#[derive(Debug, Default)]
pub(crate) struct Request {
    pub(crate) wanted: Vec<Wanted>,
}

#[derive(Debug)]
pub(crate) struct Wanted {
    pub(crate) icon: IconRef,
    /// The date of the one it has, if that expired: only a newer one is of use.
    pub(crate) newer_than: Option<Timestamp>,
}

#[derive(Debug, Error)]
pub enum ExchangeError {
    #[error("the icons are locked")]
    Locked,
    #[error(transparent)]
    Seal(#[from] SealError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("the message is damaged or from another version")]
    Unreadable,
}

#[derive(Default, Serialize, Deserialize)]
struct Written {
    sites: Vec<(String, Option<u64>)>,
    customs: Vec<[u8; 32]>,
}

impl Request {
    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut written = Written::default();
        for wanted in &self.wanted {
            match &wanted.icon {
                IconRef::Site(host) => written.sites.push((
                    host.as_str().to_owned(),
                    wanted.newer_than.map(|date| date.0),
                )),
                IconRef::Custom(id) => written.customs.push(id.0),
            }
        }
        frame(REQUEST, &written, &[])
    }

    pub(crate) fn decode(content: &[u8]) -> Result<Self, ExchangeError> {
        let (written, _) =
            open_frame::<Written>(REQUEST, content).map_err(|_| ExchangeError::Unreadable)?;
        let sites = written.sites.iter().filter_map(|(host, date)| {
            Some(Wanted {
                icon: IconRef::Site(Host::parse(host).ok()?),
                newer_than: date.map(Timestamp),
            })
        });
        let customs = written.customs.iter().map(|id| Wanted {
            icon: IconRef::Custom(ImageId(*id)),
            newer_than: None,
        });
        Ok(Self {
            wanted: sites.chain(customs).collect(),
        })
    }

    /// The icons of `memory` that answer it, among those `key` may see.
    pub(crate) fn answer<'a>(&self, memory: &'a Memory, key: &KeyId) -> Vec<&'a Icon> {
        self.wanted
            .iter()
            .filter(|wanted| memory.has_key(&wanted.icon, key))
            .filter_map(|wanted| {
                let icon = memory.icon(&wanted.icon)?;
                let of_use = match icon {
                    Icon::Site(site) => {
                        site.has_image()
                            && wanted.newer_than.is_none_or(|date| site.fetched_at > date)
                    }
                    Icon::Custom(_) => true,
                };
                of_use.then_some(icon)
            })
            .collect()
    }
}
