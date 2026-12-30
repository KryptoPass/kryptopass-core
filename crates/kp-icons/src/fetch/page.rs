//! The icons a page declares, read without building the page.

use url::Url;

use crate::icon::Kind;

#[derive(Debug)]
pub(super) struct Declared {
    pub(super) url: Url,
    pub(super) kind: Kind,
    // What it says may be false: the content decides later.
    pub(super) svg: bool,
    /// The largest side.
    pub(super) side: Option<u32>,
}

/// `page` is where the HTML was, for the relative addresses.
pub(super) fn declared(html: &[u8], page: &Url) -> Vec<Declared> {
    unimplemented!()
}
