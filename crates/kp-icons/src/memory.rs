//! The icons of the open vault, compressed, and how two groups become one. Wiped on lock.

use std::collections::{HashMap, HashSet};

use crate::clean::CleanImage;
use crate::config::MemoryConfig;
use crate::icon::{Icon, IconRef, KeyId, Kind, Timestamp, Usage};

/// Only the service changes it. The others read.
pub(crate) struct Memory {
    config: MemoryConfig,
    icons: HashMap<IconRef, Kept>,
    bytes: usize,
}

struct Kept {
    icon: Icon,
    /// The keys whose pack has it, or will have it.
    keys: HashSet<KeyId>,
}

/// What is in memory and not on disk.
#[derive(Default)]
pub(crate) struct Unsaved {
    /// The keys whose pack changed.
    pub(crate) packs: HashSet<KeyId>,
    /// What a key that is not open must get, on its own.
    pub(crate) loose: Vec<(KeyId, Icon)>,
}

impl Memory {
    pub(crate) fn new(config: MemoryConfig) -> Self {
        Self {
            config,
            icons: HashMap::new(),
            bytes: 0,
        }
    }

    pub(crate) fn image(&self, icon: &IconRef, kind: Kind) -> Option<CleanImage> {
        Some(self.icon(icon)?.image(kind)?.content.clone())
    }

    pub(crate) fn icon(&self, icon: &IconRef) -> Option<&Icon> {
        self.icons.get(icon).map(|kept| &kept.icon)
    }

    /// Whether no more icons of sites fit. None is ever taken out to make room,
    /// since what is here is what will be saved.
    pub(crate) fn is_full(&self) -> bool {
        self.bytes >= self.config.bytes
    }

    pub(crate) fn has_key(&self, icon: &IconRef, key: &KeyId) -> bool {
        self.icons
            .get(icon)
            .is_some_and(|kept| kept.keys.contains(key))
    }

    /// Joins what came from a site, a file, the disk or another device. Returns
    /// what changed.
    ///
    /// Of a site the newest stays, a date in the future counts as `now`, and one
    /// without images never takes the place of one that has them.
    pub(crate) fn merge(
        &mut self,
        icons: impl IntoIterator<Item = Icon>,
        keys: &[KeyId],
        now: Timestamp,
    ) -> Vec<IconRef> {
        let mut changed = Vec::new();
        for mut icon in icons {
            if let Icon::Site(site) = &mut icon {
                site.fetched_at = site.fetched_at.min(now);
            }
            let reference = icon.reference();
            let size = size(&icon);
            let Some(kept) = self.icons.get_mut(&reference) else {
                self.bytes += size;
                let keys = keys.iter().cloned().collect();
                self.icons.insert(reference.clone(), Kept { icon, keys });
                changed.push(reference);
                continue;
            };
            kept.keys.extend(keys.iter().cloned());
            match (&mut kept.icon, icon) {
                (Icon::Site(old), Icon::Site(new)) if new.fetched_at > old.fetched_at => {
                    if new.has_image() || !old.has_image() {
                        let ids = |icon: &crate::icon::SiteIcon| {
                            [&icon.normal, &icon.touch]
                                .map(|image| image.as_ref().map(|image| image.id))
                        };
                        let same = ids(old) == ids(&new);
                        self.bytes = self.bytes + size - self::size(&kept.icon);
                        kept.icon = Icon::Site(new);
                        if !same {
                            changed.push(reference);
                        }
                    } else {
                        // It was there today, so there is no need to ask again so soon.
                        (old.fetched_at, old.ttl) = (new.fetched_at, new.ttl);
                    }
                }
                (Icon::Custom(old), Icon::Custom(new)) => {
                    // Used by either of them is used.
                    old.unused_since = old.unused_since.and(new.unused_since);
                }
                _ => {}
            }
        }
        changed
    }

    /// What the items use now, with the packs of the keys in `loaded` at hand.
    pub(crate) fn set_used(
        &mut self,
        used: &[Usage],
        loaded: &HashSet<KeyId>,
        now: Timestamp,
    ) -> Unsaved {
        let used: HashMap<_, _> = used
            .iter()
            .map(|usage| (&usage.icon, &usage.keys))
            .collect();
        let mut unsaved = Unsaved::default();
        for (reference, kept) in &mut self.icons {
            let mut changed = false;
            let keys = used.get(reference);
            if let Some(keys) = keys {
                // The site gives its icon again when the other keys open. A custom one
                // must reach them now: whoever has it may be gone by then.
                let site = matches!(kept.icon, Icon::Site(_));
                let keys: HashSet<KeyId> = keys
                    .iter()
                    .filter(|key| !site || loaded.contains(*key) || kept.keys.contains(*key))
                    .cloned()
                    .collect();
                if keys != kept.keys {
                    changed = true;
                    let missing = keys.difference(&kept.keys);
                    for key in missing.filter(|key| !loaded.contains(*key)) {
                        unsaved.loose.push((key.clone(), kept.icon.clone()));
                    }
                    unsaved.packs.extend(kept.keys.iter().cloned());
                    kept.keys = keys;
                }
            }
            if let Icon::Custom(icon) = &mut kept.icon {
                let since = match keys {
                    Some(_) => None,
                    None => icon.unused_since.or(Some(now)),
                };
                changed |= icon.unused_since != since;
                icon.unused_since = since;
            }
            if changed {
                unsaved.packs.extend(kept.keys.iter().cloned());
            }
        }
        unsaved
    }

    /// Takes out what `may_go` says. Returns the keys whose pack must be saved again.
    pub(crate) fn remove(&mut self, may_go: impl Fn(&IconRef, &Icon) -> bool) -> HashSet<KeyId> {
        let mut stale = HashSet::new();
        self.icons.retain(|reference, kept| {
            let goes = may_go(reference, &kept.icon);
            if goes {
                self.bytes -= size(&kept.icon);
                stale.extend(kept.keys.iter().cloned());
            }
            !goes
        });
        stale
    }

    /// The content of the pack of `key`, each icon with all its keys.
    pub(crate) fn visible_to(&self, key: &KeyId) -> Vec<(&Icon, &HashSet<KeyId>)> {
        self.icons
            .values()
            .filter(|kept| kept.keys.contains(key))
            .map(|kept| (&kept.icon, &kept.keys))
            .collect()
    }

    /// Takes out what none of the keys still `open` may see.
    pub(crate) fn close_key(&mut self, open: &HashSet<KeyId>) {
        self.icons.retain(|_, kept| {
            let stays = !kept.keys.is_disjoint(open);
            if !stays {
                self.bytes -= size(&kept.icon);
            }
            stays
        });
    }

    pub(crate) fn clear(&mut self) {
        self.icons = HashMap::new();
        self.bytes = 0;
    }
}

fn size(icon: &Icon) -> usize {
    icon.images().map(|image| image.content.bytes().len()).sum()
}
