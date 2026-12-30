//! Which sites are being fetched, once each, and which go first.

use std::collections::{HashSet, VecDeque};

use crate::icon::Host;

pub(super) struct Queue {
    waiting: VecDeque<Host>,
    fetching: HashSet<Host>,
    /// How many may be fetched at once.
    room: usize,
}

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
        unimplemented!()
    }

    /// The next one to fetch, if there is room.
    pub(super) fn start(&mut self) -> Option<Host> {
        unimplemented!()
    }

    pub(super) fn finish(&mut self, host: &Host) {
        unimplemented!()
    }
}
