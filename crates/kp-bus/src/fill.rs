//! `Fill` (level 3): the browser extension's logins.
//!
//! The extension says which site it is on, as the browser reports it, and
//! which fields it found. The owner finds the accounts, asks the user and
//! hands over only the chosen one: the extension never sees the list.
//!
//! One login may take several pages, so `Start` also returns a ticket, and
//! the limits of the login are kept here instead of in the extension: the same
//! browser process, site and account, two minutes, each field once.

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use event_listener::Event;
use kryptopass_process::{Identity, Procfs, is_still};
use kryptopass_sites::{Closeness, Page};
use serde::Serialize;
use zbus::message::Header;
use zbus::zvariant::OwnedValue;
use zeroize::Zeroizing;

use crate::caller::Caller;
use crate::new_password::KeptPassword;
use crate::policy::{AllowedFill, record_delivery};
use crate::shown_user::{Resemblance, ShownUser};
use crate::{Action, Error, Shared, VaultError};

/// How long a login lasts from the moment an account is chosen.
const TICKET_LIFETIME: Duration = Duration::from_secs(120);
/// How long `Start` waits for the user to unlock the vault.
const UNLOCK_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_ORIGIN_BYTES: usize = 512;

/// A value the extension may ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillField {
    Username,
    Password,
    OneTimeCode,
}

impl FillField {
    const ALL: [Self; 3] = [Self::Username, Self::Password, Self::OneTimeCode];

    fn name(self) -> &'static str {
        match self {
            Self::Username => "username",
            Self::Password => "password",
            Self::OneTimeCode => "oneTimeCode",
        }
    }
}

/// What the user has to choose.
#[derive(Debug, Clone, PartialEq)]
pub struct FillQuestion {
    /// Host of the page, as the browser reports it.
    pub site: String,
    pub accounts: Vec<FillAccount>,
    /// The first account is the likely one, to be already selected.
    pub first_is_likely: bool,
    /// The browser that asks.
    pub browser_pid: u32,
    pub place: Option<FieldPlace>,
    /// Passwords generated for this site that never became an account.
    pub kept: Vec<KeptAccount>,
}

/// A password that was given to the page, without knowing whether it took it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptAccount {
    pub id: String,
    /// Empty if unknown.
    pub user: String,
    /// Unix seconds.
    pub created: i64,
}

/// The fields inside the browser's view, in screen pixels. Whoever writes the
/// page decides it: a hint of where to show the question, never more.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FieldPlace {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub view_width: f64,
    pub view_height: f64,
}

impl FieldPlace {
    /// `None` unless the fields are inside the view.
    pub(crate) fn read(hints: &HashMap<String, OwnedValue>) -> Option<Self> {
        let side = |name: &str| {
            let side = f64::try_from(hints.get(name)?).ok()?;
            side.is_finite().then_some(side)
        };
        let place = Self {
            x: side("x")?,
            y: side("y")?,
            width: side("width")?,
            height: side("height")?,
            view_width: side("viewWidth")?,
            view_height: side("viewHeight")?,
        };
        let fits = |start: f64, length: f64, view: f64| {
            start >= 0.0 && length > 0.0 && view <= 100_000.0 && start + length <= view + 1.0
        };
        (fits(place.x, place.width, place.view_width)
            && fits(place.y, place.height, place.view_height))
        .then_some(place)
    }
}

/// What the gesture means.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Gesture {
    /// Sign in: the last account used here goes in without asking.
    Login,
    /// The same gesture again, on what was just filled: another account.
    Change,
    /// A form that may not be a login: ask, and remember no permission.
    Guess,
}

/// A login that belongs to the page, for the user to choose; never a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FillAccount {
    /// UUID.
    pub id: String,
    pub title: String,
    /// Username or email; empty if none.
    pub user: String,
    /// Folder path; empty at the top.
    pub folder: String,
    /// Saved host, to show when it is not the page's.
    pub address: String,
    /// The same address as [`crate::saved_origin`] writes it.
    pub origin: String,
    /// `None` for an account of another site.
    pub closeness: Option<Closeness>,
}

/// The user's answer to a [`FillQuestion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FillChoice {
    /// The position of one of its accounts.
    Listed(usize),
    /// The UUID of another item of the vault.
    Other(String),
    /// The id of a [`KeptAccount`]: it becomes an account.
    Kept(String),
}

/// Values to write in the page. What the account lacks is `None`.
#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FillValues {
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "text")]
    pub username: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "text")]
    pub password: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "text")]
    pub one_time_code: Option<Zeroizing<String>>,
}

fn text<S: serde::Serializer>(
    value: &Option<Zeroizing<String>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(value.as_ref().map_or("", |value| value.as_str()))
}

impl FillValues {
    fn get(&self, field: FillField) -> Option<&Zeroizing<String>> {
        match field {
            FillField::Username => self.username.as_ref(),
            FillField::Password => self.password.as_ref(),
            FillField::OneTimeCode => self.one_time_code.as_ref(),
        }
    }
}

/// Why nothing was filled, when the page cannot tell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FillNotice {
    /// The page has no sign-in field.
    NoFields,
    /// The page has them, but the user already typed in them.
    FilledFields,
    /// The browser does not let extensions into this page.
    BlockedPage,
}

/// Logins in progress.
pub(crate) struct State {
    host: Option<PathBuf>,
    browsers: Vec<PathBuf>,
    tickets: Mutex<HashMap<String, Ticket>>,
    turn: Mutex<Turn>,
    /// The vault was unlocked, or the turn passed to another.
    changed: Event,
}

/// The `Start` that may ask: a new gesture replaces the one still waiting.
#[derive(Default)]
struct Turn {
    number: u64,
    browser: Option<Identity>,
}

#[derive(Clone)]
struct Ticket {
    browser: Identity,
    page: Page,
    item: String,
    /// The account's user; empty if none.
    user: String,
    /// The saved address the user approved.
    approved: String,
    /// `None` if the user approved an account of another site.
    closeness: Option<Closeness>,
    until: Instant,
    given: Vec<FillField>,
}

impl State {
    pub(crate) fn new(host: Option<PathBuf>, browsers: Vec<PathBuf>) -> Self {
        Self {
            host,
            browsers,
            tickets: Mutex::default(),
            turn: Mutex::default(),
            changed: Event::new(),
        }
    }

    /// Ends every login, and every choice that was on screen.
    pub(crate) fn lock(&self) {
        self.next_turn(None);
        self.tickets().clear();
    }

    /// Ends the turn of whoever waits for the unlock.
    pub(crate) fn unlock_dismissed(&self) {
        self.next_turn(None);
    }

    /// Ends the logins of one browser with one item.
    pub(crate) fn revoke(&self, program: &std::path::Path, item: &str) {
        self.tickets()
            .retain(|_, ticket| ticket.browser.exe != program || ticket.item != item);
    }

    pub(crate) fn unlocked(&self) {
        self.changed.notify(usize::MAX);
    }

    fn tickets(&self) -> MutexGuard<'_, HashMap<String, Ticket>> {
        self.tickets.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn turn(&self) -> MutexGuard<'_, Turn> {
        self.turn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends the current turn, waking whoever was waiting in it.
    pub(crate) fn next_turn(&self, browser: Option<Identity>) -> u64 {
        let number = {
            let mut turn = self.turn();
            turn.number += 1;
            turn.browser = browser;
            turn.number
        };
        self.changed.notify(usize::MAX);
        number
    }

    /// Starts a login; the ticket's name comes back.
    fn issue(&self, ticket: Ticket) -> String {
        let id = uuid::Uuid::new_v4().simple().to_string();
        self.tickets().insert(id.clone(), ticket);
        id
    }

    /// Whether a login is of the user the page shows. An account without a
    /// user cannot tell. `alex` is not enough for `alex@example.org`: it may
    /// be another account, and the user is not asked here.
    fn may_be(&self, id: &str, shown: &ShownUser) -> bool {
        self.tickets().get(id).is_none_or(|ticket| {
            ticket.user.is_empty() || shown.resembles(&ticket.user) == Some(Resemblance::Same)
        })
    }

    /// Ends the turn if `browser` is the one asking.
    fn cancel(&self, browser: &Identity) -> bool {
        {
            let mut turn = self.turn();
            if turn.browser.as_ref() != Some(browser) {
                return false;
            }
            turn.number += 1;
            turn.browser = None;
        }
        self.changed.notify(usize::MAX);
        true
    }

    /// Fails if this is no longer the current turn.
    pub(crate) fn check_turn(&self, turn: u64) -> Result<(), Error> {
        if self.turn().number == turn {
            Ok(())
        } else {
            Err(cancelled())
        }
    }

    /// Takes the fields still not given, before the vault is opened: a lost
    /// answer never allows a second copy.
    fn reserve(
        &self,
        id: &str,
        browser: &Identity,
        page: &Page,
        fields: &[FillField],
    ) -> Result<(Ticket, Vec<FillField>), Error> {
        let mut tickets = self.tickets();
        let now = Instant::now();
        tickets.retain(|_, ticket| now < ticket.until);
        let ticket = tickets
            .get_mut(id)
            .filter(|ticket| ticket.browser == *browser && ticket.page == *page)
            .ok_or_else(expired)?;
        let wanted: Vec<FillField> = fields
            .iter()
            .copied()
            .filter(|field| !ticket.given.contains(field))
            .collect();
        if wanted.is_empty() {
            return Err(expired());
        }
        ticket.given.extend(&wanted);
        Ok((ticket.clone(), wanted))
    }

    /// Whether the ticket is still valid once the values are ready.
    fn is_valid(&self, id: &str) -> bool {
        self.tickets()
            .get(id)
            .is_some_and(|ticket| Instant::now() < ticket.until)
    }
}

pub(crate) fn cancelled() -> Error {
    Error::Denied("cancelled".into())
}

pub(crate) fn expired() -> Error {
    Error::NotFound("ticket".into())
}

/// What a `Start` knows when it has to ask.
struct Asking {
    gesture: Gesture,
    /// Whether the username is among the fields, so `shown` was typed in it.
    fills_user: bool,
    shown: Option<ShownUser>,
    place: Option<FieldPlace>,
    turn: u64,
}

/// The native host that calls and the browser that started it.
pub(crate) struct Client {
    pub(crate) caller: Caller,
    pub(crate) browser: Identity,
}

pub(crate) struct Fill {
    pub(crate) shared: Arc<Shared>,
}

#[zbus::interface(name = "org.kryptopass.Vault.Fill")]
impl Fill {
    /// Level 3: finds the account for `origin`, asking if needed, and returns
    /// a ticket for the rest of the login and the values, as JSON in a pipe.
    /// With the vault locked it first waits for the user to unlock it.
    /// `gesture` is `login`, `change` or `guess`. `hints` is what the page
    /// says, never trusted with more than its name: where the fields are, see
    /// [`FieldPlace`], and `user`, whom it already shows signing in.
    async fn start(
        &self,
        origin: String,
        fields: Vec<String>,
        gesture: String,
        hints: HashMap<String, OwnedValue>,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<(String, zbus::zvariant::OwnedFd), Error> {
        let page = read_page(&origin)?;
        let fields = read_fields(&fields)?;
        let gesture = match gesture.as_str() {
            "login" => Gesture::Login,
            "change" => Gesture::Change,
            "guess" => Gesture::Guess,
            _ => return Err(Error::InvalidArgument("gesture".into())),
        };
        // A guess is about one field: never let it carry a password.
        if gesture == Gesture::Guess && fields != [FillField::Username] {
            return Err(Error::InvalidArgument("fields".into()));
        }
        let shown = hints
            .get("user")
            .and_then(|user| <&str>::try_from(user).ok())
            .and_then(ShownUser::read);
        let client = self.shared.browser(connection, &header).await?;
        let turn = self.shared.fill.next_turn(Some(client.browser.clone()));
        self.close_questions().await;

        self.shared.wait_unlocked(turn).await?;
        // The usual case, without opening every account of the site.
        if gesture == Gesture::Login
            && let Some(answer) = self
                .fill_known(&page, &fields, shown.as_ref(), &client, connection, turn)
                .await?
        {
            return Ok(answer);
        }
        let accounts = {
            let (vault, page) = (self.shared.vault.clone(), page.clone());
            blocking::unblock(move || vault.accounts(&page)).await?
        };
        self.shared.fill.check_turn(turn)?;
        tracing::info!(
            phase = "fill",
            accounts = accounts.len(),
            user_shown = shown.is_some(),
            asks = gesture != Gesture::Login,
            "fill requested"
        );
        let account = self
            .choose(
                &page,
                &client.browser,
                accounts,
                Asking {
                    gesture,
                    fills_user: fields.contains(&FillField::Username),
                    shown,
                    place: FieldPlace::read(&hints),
                    turn,
                },
            )
            .await?;
        self.shared.fill.check_turn(turn)?;

        let id = self.shared.fill.issue(Ticket {
            browser: client.browser.clone(),
            page: page.clone(),
            item: account.id.clone(),
            user: account.user.clone(),
            approved: account.origin.clone(),
            closeness: account.closeness,
            until: Instant::now() + TICKET_LIFETIME,
            given: Vec::new(),
        });
        let (values, any) = self
            .deliver(&id, &page, &fields, &client, connection, Some(turn))
            .await?;
        {
            let mut policy = self.shared.policy();
            // Locking clears the policy after raising the flag: a permission
            // written here cannot outlive it.
            if any && !self.shared.is_locked() {
                // One of another site is for this time only.
                if account.closeness.is_some() {
                    policy.set_last_filled(&client.browser.exe, page.origin(), &account.id);
                }
                // A guess proves nothing about the form, and another host of
                // the same domain must be chosen every time.
                if account.closeness == Some(Closeness::Exact) && gesture != Gesture::Guess {
                    let shown = format!("{} · {}", account.title, page.address());
                    policy.allow_fill(
                        &client.browser,
                        page.origin(),
                        &account.id,
                        AllowedFill {
                            shown,
                            approved: account.origin.clone(),
                            user: account.user.clone(),
                        },
                    );
                }
            }
        }
        self.shared.dispatch(Action::GrantsChanged);
        Ok((id, values))
    }

    /// Level 3: more fields of the same login. Never asks: an expired or used
    /// ticket needs a new gesture, and so does a page that now shows another
    /// user.
    #[zbus(name = "Continue")]
    async fn resume(
        &self,
        ticket: String,
        origin: String,
        fields: Vec<String>,
        shown: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<zbus::zvariant::OwnedFd, Error> {
        let page = read_page(&origin)?;
        let fields = read_fields(&fields)?;
        let client = self.shared.browser(connection, &header).await?;
        if let Some(shown) = ShownUser::read(&shown)
            && !self.shared.fill.may_be(&ticket, &shown)
        {
            tracing::info!(phase = "fill", reason = "other_user", "login ended");
            self.shared.fill.tickets().remove(&ticket);
            return Err(expired());
        }
        self.deliver(&ticket, &page, &fields, &client, connection, None)
            .await
            .map(|(values, _)| values)
    }

    /// Drops the `Start` still waiting and its question: the page that asked
    /// is gone. Logins already chosen go on.
    async fn cancel(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<(), Error> {
        let client = self.shared.browser(connection, &header).await?;
        if self.shared.fill.cancel(&client.browser) {
            self.close_questions().await;
        }
        Ok(())
    }

    /// Tells the user why the gesture did nothing: `noFields`,
    /// `filledFields` or `blockedPage`.
    async fn notice(
        &self,
        reason: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<(), Error> {
        self.shared.browser(connection, &header).await?;
        self.tell(match reason.as_str() {
            "noFields" => FillNotice::NoFields,
            "filledFields" => FillNotice::FilledFields,
            "blockedPage" => FillNotice::BlockedPage,
            _ => return Err(Error::InvalidArgument("reason".into())),
        });
        Ok(())
    }
}

impl Fill {
    fn tell(&self, notice: FillNotice) {
        let host = self.shared.host.clone();
        blocking::unblock(move || host.fill_notice(notice)).detach();
    }

    async fn close_questions(&self) {
        let host = self.shared.host.clone();
        blocking::unblock(move || host.close_questions()).await;
    }

    /// Fills without asking the account of the user the page shows or, if it
    /// shows nobody, the last one used here. `None` if that one has no
    /// permission, or it changed since: the user must choose.
    async fn fill_known(
        &self,
        page: &Page,
        fields: &[FillField],
        shown: Option<&ShownUser>,
        client: &Client,
        connection: &zbus::Connection,
        turn: u64,
    ) -> Result<Option<(String, zbus::zvariant::OwnedFd)>, Error> {
        let id = {
            // Held while the ticket is issued: a permission revoked meanwhile
            // takes this ticket with it.
            let policy = self.shared.policy();
            let last = policy.last_filled(&client.browser.exe, page.origin());
            let is_last = |item: &str| last.as_deref() == Some(item);
            let known = policy
                .allowed_fills(&client.browser, page.origin())
                .filter(|(item, allowed)| match shown {
                    Some(user) => user.resembles(&allowed.user) == Some(Resemblance::Same),
                    None => is_last(item),
                })
                .max_by_key(|(item, _)| is_last(item));
            let Some((item, allowed)) = known else {
                return Ok(None);
            };
            self.shared.fill.issue(Ticket {
                browser: client.browser.clone(),
                page: page.clone(),
                item: item.to_owned(),
                user: allowed.user.clone(),
                approved: allowed.approved.clone(),
                closeness: Some(Closeness::Exact),
                until: Instant::now() + TICKET_LIFETIME,
                given: Vec::new(),
            })
        };
        match self
            .deliver(&id, page, fields, client, connection, Some(turn))
            .await
        {
            Ok((values, _)) => {
                tracing::info!(phase = "fill", asks = false, "known account filled");
                Ok(Some((id, values)))
            }
            Err(Error::NotFound(_)) => {
                self.shared.fill.tickets().remove(&id);
                self.shared.fill.check_turn(turn)?;
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// The account the user chooses, of this site or of another.
    async fn choose(
        &self,
        page: &Page,
        browser: &Identity,
        mut accounts: Vec<FillAccount>,
        asking: Asking,
    ) -> Result<FillAccount, Error> {
        let Asking {
            gesture,
            fills_user,
            shown,
            place,
            turn,
        } = asking;
        let shown = shown.as_ref();
        let last = self
            .shared
            .policy()
            .last_filled(&browser.exe, page.origin());
        // Repeated on what was just filled. If someone typed over it, the last
        // one is as good as any.
        let wants_another = gesture == Gesture::Change && shown.is_none();
        // Whoever the page shows leads. Then the same site and, in it, the last
        // one used, except when the user wants another; then by name.
        let likeness = |account: &FillAccount| shown.and_then(|user| user.resembles(&account.user));
        accounts.sort_by_cached_key(|account| {
            (
                std::cmp::Reverse(likeness(account)),
                account.closeness != Some(Closeness::Exact),
                (last.as_deref() == Some(account.id.as_str())) == wants_another,
                account.user.to_lowercase(),
                account.title.to_lowercase(),
                account.id.clone(),
            )
        });
        // Another address of the same owner is never chosen for the user, unless
        // the page itself shows that account.
        let first_is_likely = accounts.first().is_some_and(|account| match shown {
            Some(_) if likeness(account).is_some() => true,
            // What was typed may be unfinished or wrong, and is replaced.
            Some(_) if !fills_user => false,
            _ => account.closeness == Some(Closeness::Exact),
        });
        let host = self.shared.host.clone();
        let kept = {
            let (vault, page) = (self.shared.vault.clone(), page.clone());
            blocking::unblock(move || vault.kept_passwords(&page))
                .await
                .unwrap_or_default()
        };
        let question = FillQuestion {
            site: page.address(),
            accounts,
            first_is_likely,
            browser_pid: browser.pid,
            place,
            kept: kept
                .iter()
                .map(|one| KeptAccount {
                    id: one.id.clone(),
                    user: one.user.clone(),
                    created: one.created,
                })
                .collect(),
        };
        let asked = Arc::clone(&host);
        let (mut question, chosen) = blocking::unblock(move || {
            let chosen = asked.choose_account(&question);
            (question, chosen)
        })
        .await;
        let id = match chosen {
            Some(FillChoice::Listed(at)) if at < question.accounts.len() => {
                return Ok(question.accounts.swap_remove(at));
            }
            Some(FillChoice::Kept(id)) => {
                let one = kept
                    .into_iter()
                    .find(|one| one.id == id)
                    .ok_or_else(cancelled)?;
                self.shared.fill.check_turn(turn)?;
                return self.adopt(one, page).await;
            }
            Some(FillChoice::Other(id)) => id,
            _ => {
                tracing::info!(phase = "fill", reason = "dismissed", "fill abandoned");
                return Err(cancelled());
            }
        };
        if let Some(at) = question.accounts.iter().position(|known| known.id == id) {
            return Ok(question.accounts.swap_remove(at));
        }
        self.shared.fill.check_turn(turn)?;

        // Read again from its signed content: the search uses the index.
        let vault = self.shared.vault.clone();
        let account = match blocking::unblock(move || vault.account(&id)).await {
            Ok(account) => account,
            Err(error) => {
                self.close_questions().await;
                return Err(error.into());
            }
        };
        question.accounts = vec![account];
        let (mut question, confirmed) = blocking::unblock(move || {
            let confirmed = host.confirm_other(&question);
            (question, confirmed)
        })
        .await;
        tracing::info!(phase = "fill", confirmed, "account of another site");
        question
            .accounts
            .pop()
            .filter(|_| confirmed)
            .ok_or_else(cancelled)
    }

    /// Puts a kept password in the vault, to go on as with any account.
    async fn adopt(&self, one: KeptPassword, page: &Page) -> Result<FillAccount, Error> {
        let (vault, page) = (self.shared.vault.clone(), page.clone());
        let account = blocking::unblock(move || {
            let id = vault.settle_password(&one)?;
            let accounts = vault.accounts(&page)?;
            accounts
                .into_iter()
                .find(|account| account.id == id)
                .ok_or(VaultError::NotFound)
        })
        .await?;
        tracing::info!(phase = "fill", "kept password saved");
        self.shared.dispatch(Action::VaultChanged);
        Ok(account)
    }

    /// Checks everything again and writes the values to a pipe. The flag says
    /// whether there was any. `turn` is that of the `Start` it belongs to.
    async fn deliver(
        &self,
        id: &str,
        page: &Page,
        fields: &[FillField],
        client: &Client,
        connection: &zbus::Connection,
        turn: Option<u64>,
    ) -> Result<(zbus::zvariant::OwnedFd, bool), Error> {
        if self.shared.is_locked() {
            return Err(expired());
        }
        let (ticket, wanted) = self
            .shared
            .fill
            .reserve(id, &client.browser, page, fields)?;
        let (vault, page, asked) = (self.shared.vault.clone(), page.clone(), wanted.clone());
        let values = blocking::unblock(move || {
            vault.fill_values(
                &ticket.item,
                &page,
                &ticket.approved,
                ticket.closeness,
                &asked,
            )
        })
        .await
        .map_err(|error| match error {
            // Deleted, or its address was changed meanwhile.
            VaultError::NotFound => expired(),
            error => error.into(),
        })?;
        let mut json = Zeroizing::new(Vec::new());
        // Room for every escaped byte, so growing leaves no copies behind.
        let size: usize = FillField::ALL
            .iter()
            .filter_map(|field| values.get(*field))
            .map(|value| value.len() * 6)
            .sum();
        json.reserve_exact(size + 128);
        serde_json::to_writer(&mut *json, &values).map_err(|_| Error::Busy("values".into()))?;

        if !is_still(&Procfs, &client.browser) || !client.caller.still_same(connection).await {
            tracing::warn!(phase = "fill", reason = "caller_changed", "values withheld");
            return Err(Error::Denied("caller".into()));
        }
        // After the last wait: nothing may change between this and the pipe.
        if self.shared.is_locked() || !self.shared.fill.is_valid(id) {
            return Err(expired());
        }
        if let Some(turn) = turn {
            self.shared.fill.check_turn(turn)?;
        }
        let reader = pipe(json)?;
        let mut any = false;
        for field in wanted {
            if values.get(field).is_some() {
                any = true;
                record_delivery(&client.browser.exe, field.name(), "fill");
            }
        }
        Ok((reader.into(), any))
    }
}

impl Shared {
    /// Asks for the passphrase if needed. Fails if the user dismisses it or
    /// `turn` passes to another.
    pub(crate) async fn wait_unlocked(&self, turn: u64) -> Result<(), Error> {
        if !self.is_locked() {
            return Ok(());
        }
        self.dispatch(Action::Unlock);
        let give_up = Instant::now() + UNLOCK_TIMEOUT;
        loop {
            let changed = self.fill.changed.listen();
            self.fill.check_turn(turn)?;
            if !self.is_locked() {
                return Ok(());
            }
            let in_time = futures_lite::future::or(
                async {
                    changed.await;
                    true
                },
                async {
                    async_io::Timer::at(give_up).await;
                    false
                },
            )
            .await;
            if !in_time {
                tracing::info!(phase = "fill", reason = "still_locked", "unlock abandoned");
                return Err(cancelled());
            }
        }
    }

    /// The extension's native host and the supported browser that started it.
    pub(crate) async fn browser(
        &self,
        connection: &zbus::Connection,
        header: &Header<'_>,
    ) -> Result<Client, Error> {
        let caller = Caller::of(connection, header).await?;
        if self.fill.host.as_deref() != Some(caller.program()) {
            tracing::warn!(phase = "fill", reason = "not_the_host", program = %caller.program().display(), "fill refused");
            return Err(Error::Denied("program".into()));
        }
        let parent = caller.parent();
        match parent {
            Some(browser) if self.fill.browsers.contains(&browser.exe) => {
                Ok(Client { caller, browser })
            }
            other => {
                let program = other.map(|parent| parent.exe).unwrap_or_default();
                tracing::warn!(phase = "fill", reason = "unknown_browser", program = %program.display(), "fill refused");
                Err(Error::Denied("browser".into()))
            }
        }
    }
}

/// Writes from another thread: a value may be larger than the pipe, and the
/// reader only starts once it has the answer.
pub(crate) fn pipe(bytes: Zeroizing<Vec<u8>>) -> Result<OwnedFd, Error> {
    let (mut writer, reader) =
        std::os::unix::net::UnixStream::pair().map_err(|_| Error::Busy("pipe".into()))?;
    blocking::unblock(move || {
        use std::io::Write;
        // The reader may leave; there is nobody left to tell.
        let _ = writer.set_write_timeout(Some(Duration::from_secs(5)));
        let _ = writer.write_all(&bytes);
    })
    .detach();
    Ok(OwnedFd::from(reader))
}

pub(crate) fn read_page(origin: &str) -> Result<Page, Error> {
    (origin.len() <= MAX_ORIGIN_BYTES)
        .then(|| Page::parse(origin))
        .flatten()
        .ok_or_else(|| Error::InvalidArgument("origin".into()))
}

/// One to three different fields.
fn read_fields(names: &[String]) -> Result<Vec<FillField>, Error> {
    let mut fields = Vec::with_capacity(FillField::ALL.len());
    for name in names {
        let field = FillField::ALL
            .into_iter()
            .find(|field| field.name() == name)
            .filter(|field| !fields.contains(field))
            .ok_or_else(|| Error::InvalidArgument("fields".into()))?;
        fields.push(field);
    }
    if fields.is_empty() {
        return Err(Error::InvalidArgument("fields".into()));
    }
    Ok(fields)
}
