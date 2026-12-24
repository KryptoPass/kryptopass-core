//! Turns the browser extension on and off for this user, without root.
//!
//! Chromium browsers install by themselves the extensions announced in the
//! `External Extensions` folder of their profile, and drop them when the file
//! goes away. Both happen when the browser starts. Its own files are only read:
//! an extension the user removed from the browser stays removed.

mod files;
mod profile;

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const HOST_NAME: &str = "org.kryptopass.fill";
const HOST_BINARY: &str = "kryptopass-extension-host";

/// A browser KryptoPass supports, in the places its packages use.
#[derive(Debug)]
pub struct Browser {
    pub id: &'static str,
    pub name: &'static str,
    /// Icon names, by preference.
    pub icon: &'static str,
    /// Program behind the launch script, as `/proc` shows it. The system
    /// installs all of them, where only root can write.
    executables: &'static [&'static str],
    /// Its folder inside the user's config directory.
    folder: &'static str,
}

const BROWSERS: &[Browser] = &[
    Browser {
        id: "brave-origin",
        name: "Brave Origin",
        icon: "brave-origin",
        executables: &["/opt/brave-origin-bin/brave"],
        folder: "BraveSoftware/Brave-Origin",
    },
    Browser {
        id: "brave",
        name: "Brave",
        icon: "brave-browser",
        executables: &[
            "/opt/brave-bin/brave",
            "/opt/brave.com/brave/brave",
            "/usr/lib/brave-browser/brave",
        ],
        folder: "BraveSoftware/Brave-Browser",
    },
    Browser {
        id: "chromium",
        name: "Chromium",
        icon: "chromium",
        executables: &[
            "/usr/lib/chromium/chromium",
            "/usr/lib64/chromium-browser/chromium-browser",
        ],
        folder: "chromium",
    },
    Browser {
        id: "chrome",
        name: "Google Chrome",
        icon: "google-chrome",
        executables: &["/opt/google/chrome/chrome"],
        folder: "google-chrome",
    },
];

/// Every program that may run the extension's host.
pub fn executables() -> impl Iterator<Item = PathBuf> {
    BROWSERS
        .iter()
        .flat_map(|browser| browser.executables)
        .map(PathBuf::from)
}

/// Where the extension stands in one browser.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum State {
    Off,
    /// Asked for; the browser installs it when it starts.
    Installing,
    On,
    /// No longer asked for; the browser removes it when it starts.
    Removing,
    /// The user removed it from the browser, which refuses to install it again.
    Refused,
}

/// The extension and its host as the package installed them.
#[derive(Debug)]
pub struct Package {
    id: String,
    version: String,
    crx: PathBuf,
    host: PathBuf,
}

#[derive(Deserialize)]
struct Info {
    id: String,
    version: String,
}

#[derive(Serialize)]
struct External<'a> {
    external_crx: &'a Path,
    external_version: &'a str,
}

#[derive(Serialize)]
struct Host<'a> {
    name: &'a str,
    description: &'a str,
    path: &'a Path,
    #[serde(rename = "type")]
    kind: &'a str,
    allowed_origins: [String; 1],
}

impl Package {
    /// The one installed in the prefix of `bin`, the directory of KryptoPass'
    /// own binary. It is optional: `None` without it.
    pub fn installed(bin: &Path) -> Option<Self> {
        let data = bin.parent()?.join("share/kryptopass/browser");
        let host = bin.join(HOST_BINARY);
        let crx = data.join("kryptopass.crx");
        let info: Info = files::read_json(&data.join("extension.json"))?;
        let valid = info.id.len() == 32 && info.id.bytes().all(|byte| byte.is_ascii_lowercase());
        (valid && host.is_file() && crx.is_file()).then_some(Self {
            id: info.id,
            version: info.version,
            crx,
            host,
        })
    }

    fn external_file(&self, folder: &Path) -> PathBuf {
        folder
            .join("External Extensions")
            .join(format!("{}.json", self.id))
    }

    pub fn state(&self, browser: &Browser, config: &Path) -> State {
        let folder = config.join(browser.folder);
        let asked = self.external_file(&folder).is_file();
        let found = profile::look(&folder, &self.id);
        match (asked, found.installed) {
            (true, true) => State::On,
            (false, true) => State::Removing,
            (_, false) if found.refused => State::Refused,
            (true, false) => State::Installing,
            (false, false) => State::Off,
        }
    }

    /// Announces the extension to the browser and connects it to KryptoPass.
    pub fn install(&self, browser: &Browser, config: &Path) -> io::Result<()> {
        let folder = config.join(browser.folder);
        // First the host: the extension must never start without it.
        files::write_json(
            &host_file(&folder),
            &Host {
                name: HOST_NAME,
                description: "KryptoPass",
                path: &self.host,
                kind: "stdio",
                allowed_origins: [format!("chrome-extension://{}/", self.id)],
            },
        )?;
        files::write_json(
            &self.external_file(&folder),
            &External {
                external_crx: &self.crx,
                external_version: &self.version,
            },
        )
    }

    pub fn remove(&self, browser: &Browser, config: &Path) -> io::Result<()> {
        let folder = config.join(browser.folder);
        files::remove(&self.external_file(&folder))?;
        files::remove(&host_file(&folder))
    }

    /// Announces this version where another one was, after an update.
    pub fn refresh(&self, config: &Path) -> io::Result<()> {
        for browser in BROWSERS {
            if self.external_file(&config.join(browser.folder)).is_file() {
                self.install(browser, config)?;
            }
        }
        Ok(())
    }
}

fn host_file(folder: &Path) -> PathBuf {
    folder
        .join("NativeMessagingHosts")
        .join(format!("{HOST_NAME}.json"))
}

/// The supported browsers installed on this system.
pub fn installed() -> impl Iterator<Item = &'static Browser> {
    BROWSERS.iter().filter(|browser| {
        browser
            .executables
            .iter()
            .any(|path| Path::new(path).is_file())
    })
}

pub fn find(id: &str) -> Option<&'static Browser> {
    BROWSERS.iter().find(|browser| browser.id == id)
}

/// `$XDG_CONFIG_HOME`, or `~/.config`.
pub fn config_directory() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
}
