//! The order in which to try the icons a site offers.

use super::page::Declared;
use crate::config::FetchConfig;
use crate::icon::Kind;

/// First the SVG, which is sharp at any size. Then the smallest with at least the
/// wanted side, and last the others from large to small.
pub(super) fn order(declared: Vec<Declared>, kind: Kind, config: &FetchConfig) -> Vec<Declared> {
    unimplemented!()
}
