//! Which sites are being fetched, once each, and which go first.

use std::collections::{HashSet, VecDeque};

use crate::icon::Host;

pub(super) struct Queue {
    waiting: VecDeque<Host>,
    fetching: HashSet<Host>,
    /// How many may be fetched at once. With 0, none ever is.
    room: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Priority {
    /// Someone is looking at it.
    Visible,
    Ahead,
}

impl Queue {
    pub(super) fn new(room: usize) -> Self {
        Self {
            waiting: VecDeque::new(),
            fetching: HashSet::new(),
            room,
        }
    }

    /// Twenty requests for a site are one download.
    pub(super) fn push(&mut self, host: Host, priority: Priority) {
        if self.fetching.contains(&host) {
            return;
        }
        let place = self.waiting.iter().position(|waiting| *waiting == host);
        match (priority, place) {
            (Priority::Visible, place) => {
                if let Some(place) = place {
                    self.waiting.remove(place);
                }
                self.waiting.push_front(host);
            }
            (Priority::Ahead, None) => self.waiting.push_back(host),
            (Priority::Ahead, Some(_)) => {}
        }
    }

    /// The next one to fetch, if there is room.
    pub(super) fn start(&mut self) -> Option<Host> {
        if self.fetching.len() >= self.room {
            return None;
        }
        let host = self.waiting.pop_front()?;
        self.fetching.insert(host.clone());
        Some(host)
    }

    pub(super) fn finish(&mut self, host: &Host) {
        self.fetching.remove(host);
    }

    /// Takes them out of the line, and gives those that were in it. What is being
    /// fetched goes on.
    pub(super) fn forget(&mut self, hosts: &HashSet<Host>) -> Vec<Host> {
        let waiting = std::mem::take(&mut self.waiting).into_iter();
        let (forgotten, rest): (Vec<_>, Vec<_>) = waiting.partition(|host| hosts.contains(host));
        self.waiting = rest.into();
        forgotten
    }

    pub(super) fn is_fetching(&self, host: &Host) -> bool {
        self.fetching.contains(host)
    }
}
