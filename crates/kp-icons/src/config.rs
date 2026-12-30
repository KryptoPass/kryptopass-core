//! Every option of this crate, with its default. Each part takes only its own.

use std::time::Duration;

/// The options of every part.
#[derive(Clone, Debug, Default)]
pub struct IconsConfig {
    pub fetch: FetchConfig,
    pub clean: CleanConfig,
    pub memory: MemoryConfig,
    pub freshness: FreshnessConfig,
    pub service: ServiceConfig,
}

#[derive(Clone, Debug)]
pub struct FetchConfig {
    /// What sites see. The default is that of a common browser.
    pub user_agent: String,
    /// Try `http` when `https` does not answer.
    pub allow_http: bool,
    pub page_bytes: usize,
    pub icon_bytes: usize,
    /// Without an SVG, the smallest icon with at least this side goes first, in pixels.
    pub wanted_side: u32,
    /// How many icons of a site to try, if the first ones are of no use.
    pub tries: usize,
    /// For everything that is asked of one site.
    pub site_timeout: Duration,
    pub redirects: usize,
}

impl Default for FetchConfig {
    fn default() -> Self {
        Self {
            user_agent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) \
                         Chrome/131.0.0.0 Safari/537.36"
                .to_owned(),
            allow_http: true,
            page_bytes: 256 * 1024,
            icon_bytes: 1024 * 1024,
            wanted_side: 128,
            tries: 3,
            site_timeout: Duration::from_secs(5),
            redirects: 5,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CleanConfig {
    pub site_pixels: u64,
    pub custom_bytes: usize,
    pub custom_pixels: u64,
    // What is kept. The format sets the largest value of these three.
    pub png_side: u32,
    pub svg_elements: usize,
    pub bytes: usize,
}

impl Default for CleanConfig {
    fn default() -> Self {
        Self {
            site_pixels: 1024 * 1024,
            custom_bytes: 10 * 1024 * 1024,
            custom_pixels: 50_000_000,
            png_side: 256,
            svg_elements: 5_000,
            bytes: 512 * 1024,
        }
    }
}

#[derive(Clone, Debug)]
pub struct MemoryConfig {
    /// Total of the compressed images.
    pub bytes: usize,
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self {
            bytes: 64 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Debug)]
pub struct FreshnessConfig {
    pub icon: Duration,
    /// How long to believe that a site has no icon.
    pub no_icon: Duration,
    pub first_retry: Duration,
    /// Each retry waits twice as long as the one before, up to this.
    pub longest_retry: Duration,
    /// How long to keep a custom icon that no item uses.
    pub unused_custom: Duration,
}

impl Default for FreshnessConfig {
    fn default() -> Self {
        let hour = Duration::from_secs(60 * 60);
        let day = hour * 24;
        Self {
            icon: day * 90,
            no_icon: day * 7,
            first_retry: hour,
            longest_retry: day,
            unused_custom: day * 30,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ServiceConfig {
    pub downloads: usize,
    /// How long nothing must change before the pack is saved.
    pub save_after: Duration,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            downloads: 6,
            save_after: Duration::from_secs(2),
        }
    }
}
