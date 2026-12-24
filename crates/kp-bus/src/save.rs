//! `Save` (level 4): logins the user has just typed in the browser.
//!
//! The extension hands over what was typed once the page moves on, and that is
//! all it learns: neither whether the account was already saved nor what the
//! user answered. Nothing is written unless the user says so in the owner's
//! own question, and the site is the one the browser reports.
//!
//! The password stays in this process, in memory, while the question is on
//! screen.

use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use kryptopass_process::Identity;
use kryptopass_sites::Page;
use zbus::message::Header;
use zeroize::Zeroizing;

use crate::fill::read_page;
use crate::{Action, Error, Shared, VaultError};

const MAX_USER_BYTES: usize = 1024;
const MAX_PASSWORD_BYTES: usize = 16 * 1024;
/// How long the host may take to write a password it already has.
const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// A login typed in a page.
pub struct TypedLogin {
    pub page: Page,
    pub user: String,
    pub password: Zeroizing<String>,
}

/// What the vault already has of a [`TypedLogin`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnownLogin {
    /// No account of that user in that same site.
    New,
    /// Already saved with that password.
    Saved,
    /// One account of that user, with another password.
    Changed { id: String, revision: u64 },
    /// Several accounts of that user, none with that password: nobody can tell
    /// which one changed.
    Several,
}

/// A question for the user; never the password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveQuestion {
    /// Host of the page, as the browser reports it.
    pub site: String,
    pub user: String,
    /// `None` while the vault is locked: it cannot tell.
    pub known: Option<KnownLogin>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveAnswer {
    Save,
    /// Not now: the next sign-in asks again.
    Later,
    /// Not in this site.
    Never,
}

/// The one offer that may be on screen.
#[derive(Default)]
pub(crate) struct State {
    number: AtomicU64,
    browser: Mutex<Option<Identity>>,
}

impl State {
    fn next(&self, browser: Option<Identity>) -> u64 {
        *self.browser.lock().unwrap_or_else(PoisonError::into_inner) = browser;
        self.number.fetch_add(1, Ordering::AcqRel) + 1
    }

    fn is_current(&self, number: u64) -> bool {
        self.number.load(Ordering::Acquire) == number
    }

    /// Forgets the offer on screen.
    pub(crate) fn end(&self) {
        self.next(None);
    }

    fn is_from(&self, browser: &Identity) -> bool {
        self.browser
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            == Some(browser)
    }
}

pub(crate) struct Save {
    pub(crate) shared: Arc<Shared>,
}

#[zbus::interface(name = "org.kryptopass.Vault.Save")]
impl Save {
    /// Level 4: offers to save what was typed in `origin`. `password` is a
    /// socket with the text. Returns once it is read; a new offer replaces the
    /// one on screen.
    async fn offer(
        &self,
        origin: String,
        user: String,
        password: zbus::zvariant::OwnedFd,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<(), Error> {
        let page = read_page(&origin)?;
        let user = user.trim().to_owned();
        if user.is_empty() || user.len() > MAX_USER_BYTES || user.chars().any(char::is_control) {
            return Err(Error::InvalidArgument("user".into()));
        }
        let client = self.shared.browser(connection, &header).await?;
        let password = blocking::unblock(move || read_password(password.into())).await?;
        if self.shared.policy().is_never_saved(page.origin()) {
            tracing::info!(phase = "save", reason = "never", "login not offered");
            return Ok(());
        }
        let number = self.shared.save.next(Some(client.browser));
        let shared = self.shared.clone();
        let login = Arc::new(TypedLogin {
            page,
            user,
            password,
        });
        connection
            .executor()
            .spawn(async move { shared.offer(number, login).await }, "save")
            .detach();
        Ok(())
    }

    /// Takes the question down: the sign-in did not work.
    async fn withdraw(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<(), Error> {
        let client = self.shared.browser(connection, &header).await?;
        if self.shared.save.is_from(&client.browser) {
            self.shared.save.end();
            self.shared.close_save_question().await;
            tracing::info!(phase = "save", reason = "withdrawn", "login not saved");
        }
        Ok(())
    }
}

impl Shared {
    async fn close_save_question(&self) {
        let host = self.host.clone();
        blocking::unblock(move || host.close_save_question()).await;
    }

    async fn offer(self: Arc<Self>, number: u64, login: Arc<TypedLogin>) {
        self.close_save_question().await;
        let known = if self.is_locked() {
            None
        } else {
            match self.known_login(&login).await {
                Ok(known) => Some(known),
                Err(VaultError::Locked) => None,
                Err(error) => {
                    tracing::warn!(phase = "save", ?error, "login not compared");
                    return;
                }
            }
        };
        tracing::info!(phase = "save", known = name(known.as_ref()), "login typed");
        if matches!(known, Some(KnownLogin::Saved | KnownLogin::Several))
            || !self.save.is_current(number)
        {
            return;
        }
        let question = SaveQuestion {
            site: login.page.address(),
            user: login.user.clone(),
            known: known.clone(),
        };
        let host = self.host.clone();
        let answer = blocking::unblock(move || host.offer_save(&question)).await;
        if !self.save.is_current(number) {
            return;
        }
        tracing::info!(phase = "save", ?answer, "save answered");
        match answer {
            Some(SaveAnswer::Save) => {}
            Some(SaveAnswer::Never) => {
                self.policy().never_save(login.page.origin());
                self.dispatch(Action::GrantsChanged);
                return;
            }
            Some(SaveAnswer::Later) | None => return,
        }
        // From here the user expects it saved: whatever happens, say so.
        match self.write(number, &login, known).await {
            Ok(true) => self.dispatch(Action::VaultChanged),
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(phase = "save", ?error, "login not saved");
                let host = self.host.clone();
                blocking::unblock(move || host.save_failed()).await;
            }
        }
    }

    /// False if it was already saved.
    async fn write(
        &self,
        number: u64,
        login: &Arc<TypedLogin>,
        known: Option<KnownLogin>,
    ) -> Result<bool, Error> {
        let known = match known {
            Some(known) => known,
            None => {
                let turn = self.fill.next_turn(None);
                self.wait_unlocked(turn).await?;
                self.known_login(login).await?
            }
        };
        if !self.save.is_current(number) {
            return Err(Error::Denied("cancelled".into()));
        }
        match known {
            KnownLogin::Saved => return Ok(false),
            KnownLogin::Several => return Err(Error::Busy("accounts".into())),
            KnownLogin::New | KnownLogin::Changed { .. } => {}
        }
        let (vault, login) = (self.vault.clone(), login.clone());
        blocking::unblock(move || vault.save_login(&login, &known)).await?;
        Ok(true)
    }

    async fn known_login(&self, login: &Arc<TypedLogin>) -> Result<KnownLogin, VaultError> {
        let (vault, login) = (self.vault.clone(), login.clone());
        blocking::unblock(move || vault.known_login(&login)).await
    }
}

fn name(known: Option<&KnownLogin>) -> &'static str {
    match known {
        None => "locked",
        Some(KnownLogin::New) => "new",
        Some(KnownLogin::Saved) => "saved",
        Some(KnownLogin::Changed { .. }) => "changed",
        Some(KnownLogin::Several) => "several",
    }
}

fn read_password(socket: OwnedFd) -> Result<Zeroizing<String>, Error> {
    let invalid = || Error::InvalidArgument("password".into());
    let mut socket = UnixStream::from(socket);
    // Also refuses anything that is not a socket, which could block forever.
    socket
        .set_read_timeout(Some(READ_TIMEOUT))
        .map_err(|_| invalid())?;
    // Room for all of it, so growing leaves no copies behind.
    let mut bytes = Zeroizing::new(vec![0; MAX_PASSWORD_BYTES + 1]);
    let mut length = 0;
    loop {
        match socket.read(&mut bytes[length..]) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(invalid()),
        }
    }
    if length == 0 || length > MAX_PASSWORD_BYTES {
        return Err(invalid());
    }
    std::str::from_utf8(&bytes[..length])
        .map(|text| Zeroizing::new(text.to_owned()))
        .map_err(|_| invalid())
}
