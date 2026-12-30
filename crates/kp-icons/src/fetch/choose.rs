//! The order in which to try the icons a site offers.

use std::cmp::Reverse;

use super::page::Declared;
use crate::config::FetchConfig;
use crate::icon::Kind;

/// First the SVG, which is sharp at any size. Then the smallest with at least the
/// wanted side, and last the others from large to small.
pub(super) fn order<'a>(
    declared: &'a [Declared],
    kind: Kind,
    config: &FetchConfig,
) -> Vec<&'a Declared> {
    let mut icons: Vec<_> = declared.iter().filter(|icon| icon.kind == kind).collect();
    icons.sort_by_key(|icon| match icon.side {
        _ if icon.svg => (0, 0, Reverse(0)),
        Some(side) if side >= config.wanted_side => (1, side, Reverse(0)),
        // One that does not say its size may well be large.
        None => (2, 0, Reverse(0)),
        Some(side) => (3, 0, Reverse(side)),
    });
    icons
}
