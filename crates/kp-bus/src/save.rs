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
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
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
    /// Grows with each question.
    pub number: u64,
    /// Host of the page, as the browser reports it.
    pub site: String,
    pub user: String,
    /// `None` while the vault is locked: it cannot tell.
    pub known: Option<KnownLogin>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveAnswer {
    Save,
    /// Correct it first, with [`Host::edit_login`](crate::Host::edit_login).
    Edit,
    /// Not now: the next sign-in asks again.
    Later,
    /// Not in this site.
    Never,
}

/// A login for the user to correct.
pub struct LoginDraft {
    /// Host of the page, as the browser reports it.
    pub site: String,
    pub user: String,
    pub password: Zeroizing<String>,
    /// It is in the vault already: leaving it as it is loses nothing.
    pub saved: bool,
}

/// What the user left in a [`LoginDraft`].
#[derive(Clone)]
pub struct LoginEdit {
    pub user: String,
    pub password: Zeroizing<String>,
}

/// The one offer that may be on screen, and whose it is. Offers are numbered,
/// so that a late step of an old one never touches the next.
#[derive(Default)]
pub(crate) struct State(Mutex<(u64, Option<Identity>)>);

impl State {
    fn current(&self) -> MutexGuard<'_, (u64, Option<Identity>)> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn next(&self, browser: Option<Identity>) -> u64 {
        let mut current = self.current();
        *current = (current.0 + 1, browser);
        current.0
    }

    fn is_current(&self, number: u64) -> bool {
        self.current().0 == number
    }

    /// Forgets the offer; the number that follows it comes back.
    pub(crate) fn end(&self) -> u64 {
        self.next(None)
    }

    /// The same, only if it is of `browser`.
    fn end_of(&self, browser: &Identity) -> Option<u64> {
        let mut current = self.current();
        (current.1.as_ref() == Some(browser)).then(|| {
            *current = (current.0 + 1, None);
            current.0
        })
    }
}

pub(crate) struct Save {
    pub(crate) shared: Arc<Shared>,
}

#[zbus::interface(name = "org.kryptopass.Vault.Save")]
impl Save {
    /// Level 4: offers to save what was typed in `origin`. `password` is a
    /// socket with the text. Returns once it is read; a new offer replaces the
    /// one on screen. One from `NewPassword` is saved without asking, and only
    /// then `user` may be empty.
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
        if user.len() > MAX_USER_BYTES || user.chars().any(char::is_control) {
            return Err(Error::InvalidArgument("user".into()));
        }
        let client = self.shared.browser(connection, &header).await?;
        let password = blocking::unblock(move || read_password(password.into())).await?;
        if self
            .shared
            .takes_new_password(connection, &client.browser, &page, &user, &password)
        {
            return Ok(());
        }
        if user.is_empty() {
            return Err(Error::InvalidArgument("user".into()));
        }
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
        if let Some(next) = self.shared.save.end_of(&client.browser) {
            self.shared.close_save_questions(next).await;
            tracing::info!(phase = "save", reason = "withdrawn", "login not saved");
        }
        Ok(())
    }
}

impl Shared {
    async fn close_save_questions(&self, before: u64) {
        let host = self.host.clone();
        blocking::unblock(move || host.close_save_questions(before)).await;
    }

    /// `None` if the user leaves it as it was.
    pub(crate) async fn edit(&self, draft: LoginDraft) -> Option<LoginEdit> {
        let host = self.host.clone();
        let (draft, edit) = blocking::unblock(move || {
            let edit = host.edit_login(&draft);
            (draft, edit)
        })
        .await;
        let mut edit = edit?;
        // Copied along with the text, and impossible to see.
        edit.user.retain(|c| !c.is_control());
        edit.user = edit.user.trim().to_owned();
        let fits = edit.user.len() <= MAX_USER_BYTES
            && (1..=MAX_PASSWORD_BYTES).contains(&edit.password.len());
        let changed = edit.user != draft.user || edit.password != draft.password;
        tracing::info!(phase = "save", fits, changed, "login edited");
        fits.then_some(edit)
    }

    async fn offer(self: Arc<Self>, number: u64, mut login: Arc<TypedLogin>) {
        self.close_save_questions(number).await;
        let mut known = if self.is_locked() {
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
            number,
            site: login.page.address(),
            user: login.user.clone(),
            known: known.clone(),
        };
        let answer = loop {
            let (host, question) = (self.host.clone(), question.clone());
            let answer = blocking::unblock(move || host.offer_save(&question)).await;
            tracing::info!(phase = "save", ?answer, "save answered");
            if answer != Some(SaveAnswer::Edit) {
                break answer;
            }
            let draft = LoginDraft {
                site: login.page.address(),
                user: login.user.clone(),
                password: login.password.clone(),
                saved: false,
            };
            let Some(edit) = self.edit(draft).await.filter(|edit| !edit.user.is_empty()) else {
                // Not editing it is not refusing to save it.
                if self.save.is_current(number) {
                    continue;
                }
                return;
            };
            if edit.user != login.user || edit.password != login.password {
                login = Arc::new(TypedLogin {
                    page: login.page.clone(),
                    user: edit.user,
                    password: edit.password,
                });
                // It may be another account now.
                known = if self.is_locked() {
                    None
                } else {
                    self.known_login(&login).await.ok()
                };
            }
            break Some(SaveAnswer::Save);
        };
        match answer {
            Some(SaveAnswer::Save | SaveAnswer::Edit) => {}
            Some(SaveAnswer::Never) => {
                self.policy().never_save(login.page.origin());
                self.dispatch(Action::GrantsChanged);
                return;
            }
            Some(SaveAnswer::Later) | None => return,
        }
        // From here the user expects it saved, whatever the page does next; if
        // it is not, say so.
        match self.write(&login, known).await {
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
