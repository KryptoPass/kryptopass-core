//! The icons of the open vault, compressed, and how two groups become one. Wiped on lock.

use std::collections::{HashMap, HashSet};

use crate::clean::CleanImage;
use crate::config::MemoryConfig;
use crate::icon::{Icon, IconRef, KeyId, Kind, Timestamp, Usage};

/// Only the service changes it. The others read.
pub(crate) struct Memory {
    config: MemoryConfig,
    icons: HashMap<IconRef, Kept>,
}

struct Kept {
    icon: Icon,
    /// The keys that may see it.
    keys: HashSet<KeyId>,
}

impl Memory {
    pub(crate) fn new(config: MemoryConfig) -> Self {
        Self {
            config,
            icons: HashMap::new(),
        }
    }

    pub(crate) fn image(&self, icon: &IconRef, kind: Kind) -> Option<CleanImage> {
        unimplemented!()
    }

    pub(crate) fn icon(&self, icon: &IconRef) -> Option<&Icon> {
        unimplemented!()
    }

    /// Joins what came from a site, a file, the disk or another device. Returns
    /// what changed.
    ///
    /// Of a site the newest stays, a date in the future counts as `now`, and one
    /// without images never takes the place of one that has them.
    pub(crate) fn merge(&mut self, icons: Vec<Icon>, key: &KeyId, now: Timestamp) -> Vec<IconRef> {
        unimplemented!()
    }

    /// What the items use now. Returns the keys whose pack must be saved again.
    pub(crate) fn set_used(&mut self, used: &[Usage], now: Timestamp) -> HashSet<KeyId> {
        unimplemented!()
    }

    /// The content of the pack of `key`.
    pub(crate) fn visible_to(&self, key: &KeyId) -> Vec<&Icon> {
        unimplemented!()
    }

    /// Takes out what only `key` may see.
    pub(crate) fn close_key(&mut self, key: &KeyId) {
        unimplemented!()
    }
}
