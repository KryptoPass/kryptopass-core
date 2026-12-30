//! `NewPassword` (level 3): passwords for a new account, or to replace one.
//!
//! The extension says what the page asks for and gets the password the user
//! accepted. It is kept, encrypted, before the page has it: whatever happens
//! there, nobody is left out of an account. It becomes part of the vault once
//! the page goes on, which arrives as a [`crate::save`] offer with that same
//! password; if it never does, the user is asked.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kryptopass_generator::apple::parse_rules;
use kryptopass_generator::rand_core::OsRng;
use kryptopass_generator::{
    AnalysisResult, SitePolicy, SiteViolation, Strength, generate, inspect,
};
use kryptopass_generator_catalog::{Profiles, Request, Sites};
use kryptopass_process::{Identity, Procfs, is_still};
use kryptopass_sites::{Closeness, Page};
use serde::Serialize;
use zbus::message::Header;
use zbus::zvariant::OwnedValue;
use zeroize::Zeroizing;

use crate::fill::{Client, FieldPlace, cancelled, expired, pipe, read_page};
use crate::generator::{MAX_EXCLUDED_CHARS, MAX_RULES_BYTES, class_named};
use crate::policy::record_delivery;
use crate::save::LoginDraft;
use crate::shown_user::ShownUser;
use crate::{Action, Error, FillAccount, FillField, Shared, VaultError};

/// How long a page may take to accept or refuse a password.
const LIFETIME: Duration = Duration::from_secs(600);
/// As long as an email may be.
const MAX_USER_BYTES: usize = 254;
const MAX_PASSWORD_BYTES: usize = 16 * 1024;

/// What the password is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordUse {
    /// A new account.
    Create,
    /// The page asks for the current one too.
    Change,
    /// The page already knows who it is.
    Reset,
}

/// What the page wants in the empty field of who the account is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserWanted {
    Email,
    Name,
}

/// What the user chose in the generator, apart from what the page asks.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PasswordChoices {
    /// Id; empty for the one the user chose last.
    pub profile: String,
    /// 0 for what the profile says.
    pub size: u32,
    pub without: Vec<String>,
    pub excluded: String,
    /// The user may tell that the rules of the page were misread.
    pub follow_page: bool,
    /// Or that the letters of their language go in anyway.
    pub own_letters: bool,
}

impl Default for PasswordChoices {
    fn default() -> Self {
        Self {
            profile: String::new(),
            size: 0,
            without: Vec::new(),
            excluded: String::new(),
            follow_page: true,
            own_letters: false,
        }
    }
}

impl PasswordChoices {
    /// What the page asks, with the letters the user wants anyway.
    fn widen(&self, policy: Option<SitePolicy>) -> Option<SitePolicy> {
        match Profiles::built_in().get(&self.profile) {
            Some(entry) if self.own_letters => policy.map(|policy| entry.with_letters(policy)),
            _ => policy,
        }
    }
}

/// What the page asks of a password. Never trusted: its text is not shown, only
/// what was understood.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageRules {
    /// As in its `passwordrules` attribute; empty if nothing is known.
    pub rules: String,
    pub excluded: String,
}

/// A password the user has to accept.
#[derive(Debug, Clone, PartialEq)]
pub struct PasswordQuestion {
    pub purpose: PasswordUse,
    /// Host of the page, as the browser reports it.
    pub site: String,
    pub origin: String,
    /// The user the page shows; empty if none.
    pub user: String,
    /// Users to suggest, the likely one first, if the page has an empty field for
    /// it; `None` if it does not.
    pub users: Option<Vec<String>>,
    /// Whose password may be replaced, the likely one first.
    pub accounts: Vec<FillAccount>,
    /// The last choice was none of them.
    pub other: bool,
    pub page: PageRules,
    /// Follow the rules known for the site, better than those of the page. Not
    /// once the page has refused what they gave.
    pub known_rules: bool,
    pub choices: PasswordChoices,
    /// Show the options from the start.
    pub adjusting: bool,
    /// The page refused the last one.
    pub refused: bool,
    pub browser_pid: u32,
    pub place: Option<FieldPlace>,
}

pub struct PasswordAnswer {
    pub password: Zeroizing<String>,
    /// To write in its empty field; empty to leave it.
    pub user: String,
    /// Position of one of the accounts.
    pub account: Option<usize>,
    pub choices: PasswordChoices,
}

/// What the user is told without being asked anything.
#[derive(Debug, Clone, PartialEq)]
pub enum PasswordNotice {
    /// Another one was written, for what the page asks.
    Adjusted {
        site: String,
        /// Of those that broke a rule, only those with a number.
        min: Option<u32>,
        max: Option<u32>,
        place: Option<FieldPlace>,
        browser_pid: u32,
    },
    /// The page took it, but it could not be put in the vault. It is still kept.
    NotSaved { site: String },
}

/// A password given to a page that has not said whether it took it.
#[derive(Clone)]
pub struct KeptPassword {
    /// UUID.
    pub id: String,
    pub origin: String,
    /// Empty if the page did not show it.
    pub user: String,
    /// The account it replaces the password of.
    pub item: Option<String>,
    /// Unix seconds.
    pub created: i64,
    pub password: Zeroizing<String>,
}

#[derive(Clone)]
struct Ticket {
    browser: Identity,
    page: Page,
    purpose: PasswordUse,
    /// Whose password it replaces.
    account: Option<FillAccount>,
    /// The user that the page showed; empty if none.
    shown: String,
    kept: KeptPassword,
    choices: PasswordChoices,
    until: Instant,
    /// What the page asked for when it refused one. The message goes with it.
    refused: Option<PageRules>,
    /// One was already changed without asking.
    adjusted: bool,
    /// Kept ones that the user changed for another. A page may have taken one
    /// without anybody noticing: see [`Shared::settle`].
    former: Vec<Former>,
}

#[derive(Clone)]
struct Former {
    id: String,
    user: String,
}

impl Ticket {
    /// Whose password it is, instead of whoever was chosen before.
    fn choose(&mut self, account: Option<FillAccount>) {
        self.kept.user = account
            .as_ref()
            .map_or_else(|| self.shown.clone(), |account| account.user.clone());
        self.kept.item = account.as_ref().map(|account| account.id.clone());
        self.account = account;
    }
}

#[derive(Default)]
pub(crate) struct State(Mutex<HashMap<String, Ticket>>);

impl State {
    fn tickets(&self) -> MutexGuard<'_, HashMap<String, Ticket>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Forgets those in progress. What was given stays in the vault's care.
    pub(crate) fn lock(&self) {
        self.tickets().clear();
    }

    fn find(&self, id: &str, browser: &Identity, page: &Page) -> Result<Ticket, Error> {
        self.tickets()
            .get(id)
            .filter(|ticket| {
                ticket.browser == *browser && ticket.page == *page && Instant::now() < ticket.until
            })
            .cloned()
            .ok_or_else(expired)
    }

    /// Ends the ticket whose password a page has just taken.
    fn taken(&self, browser: &Identity, page: &Page, password: &str) -> Option<Ticket> {
        let mut tickets = self.tickets();
        let id = tickets.iter().find_map(|(id, ticket)| {
            (ticket.browser == *browser
                && ticket.page == *page
                && ticket.kept.password.as_str() == password)
                .then(|| id.clone())
        })?;
        tickets.remove(&id)
    }

    /// Ends it if its time is over; otherwise, how much is left.
    fn over(&self, id: &str) -> Result<Option<Ticket>, Duration> {
        let mut tickets = self.tickets();
        let Some(ticket) = tickets.get(id) else {
            return Ok(None);
        };
        let left = ticket.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Ok(tickets.remove(id))
        } else {
            Err(left)
        }
    }
}

/// Values to write in the page.
#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct Values<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_password: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<&'a str>,
}

impl Values<'_> {
    fn pipe(&self) -> Result<zbus::zvariant::OwnedFd, Error> {
        let size: usize = [self.username, self.new_password, self.password]
            .into_iter()
            .flatten()
            .map(|value| value.len() * 6)
            .sum();
        // Room for every escaped byte, so growing leaves no copies behind.
        let mut json = Zeroizing::new(Vec::with_capacity(size + 128));
        serde_json::to_writer(&mut *json, self).map_err(|_| Error::Busy("values".into()))?;
        Ok(pipe(json)?.into())
    }
}

pub(crate) struct NewPassword {
    pub(crate) shared: Arc<Shared>,
}

#[zbus::interface(name = "org.kryptopass.Vault.NewPassword")]
impl NewPassword {
    /// Level 3: shows a password for `origin` and returns, once accepted, a
    /// ticket and the values, as JSON in a pipe. `operation` is `create`,
    /// `change` (also gives the current one) or `reset`. `page` has `rules` and
    /// `excluded`, what the page asks for; `hints`, as in `Fill.Start`, and
    /// `wanted` (`email` or `name`) if the page has an empty field for the user.
    async fn propose(
        &self,
        origin: String,
        operation: String,
        page: HashMap<String, OwnedValue>,
        hints: HashMap<String, OwnedValue>,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<(String, zbus::zvariant::OwnedFd), Error> {
        let site = read_page(&origin)?;
        let purpose = match operation.as_str() {
            "create" => PasswordUse::Create,
            "change" => PasswordUse::Change,
            "reset" => PasswordUse::Reset,
            _ => return Err(Error::InvalidArgument("operation".into())),
        };
        let rules = PageRules::read(&page)?;
        let user = shown(&hints);
        let client = self.shared.browser(connection, &header).await?;
        let turn = self.turn(&client).await;
        self.shared.wait_unlocked(turn).await?;
        let accounts = if purpose == PasswordUse::Create {
            Vec::new()
        } else {
            self.accounts(&site, &client, &user).await?
        };
        let users = self.users(purpose, &hints).await;
        self.shared.fill.check_turn(turn)?;
        tracing::info!(
            phase = "password",
            ?purpose,
            users = users.as_ref().map(Vec::len),
            accounts = accounts.len(),
            rules = !rules.rules.is_empty(),
            "password requested"
        );
        let question = PasswordQuestion {
            purpose,
            site: site.address(),
            origin: site.origin().to_owned(),
            user: user.clone(),
            users,
            accounts,
            other: false,
            page: rules,
            known_rules: true,
            choices: PasswordChoices::default(),
            adjusting: false,
            refused: false,
            browser_pid: client.browser.pid,
            place: FieldPlace::read(&hints),
        };
        let (mut question, answer) = self.ask(question).await?;
        self.shared.fill.check_turn(turn)?;
        let account = answer
            .account
            .filter(|at| *at < question.accounts.len())
            .map(|at| question.accounts.swap_remove(at));
        let given = question
            .users
            .is_some()
            .then_some(answer.user)
            .filter(|user| !user.is_empty());
        let current = self.current(purpose, account.as_ref(), &site).await?;
        let kept = KeptPassword {
            id: uuid::Uuid::new_v4().to_string(),
            origin: site.origin().to_owned(),
            user: account
                .as_ref()
                .map(|account| account.user.clone())
                .or_else(|| given.clone())
                .unwrap_or_else(|| user.clone()),
            item: account.as_ref().map(|account| account.id.clone()),
            created: now(),
            password: answer.password,
        };
        self.keep(&kept).await?;
        if let Err(error) = self.check(&client, connection, turn).await {
            self.discard(kept.id).await;
            return Err(error);
        }
        let values = Values {
            username: given.as_deref(),
            new_password: Some(&kept.password),
            password: current.as_ref().map(|current| current.as_str()),
        }
        .pipe()?;
        if given.is_some() {
            record_delivery(&client.browser.exe, "username", "password");
        }
        record_delivery(&client.browser.exe, "newPassword", "password");
        if current.is_some() {
            record_delivery(&client.browser.exe, "password", "password");
        }
        let id = uuid::Uuid::new_v4().simple().to_string();
        self.shared.new_password.tickets().insert(
            id.clone(),
            Ticket {
                browser: client.browser,
                page: site,
                purpose,
                account,
                shown: user,
                kept,
                choices: answer.choices,
                until: Instant::now() + LIFETIME,
                refused: None,
                adjusted: false,
                former: Vec::new(),
            },
        );
        self.watch(id.clone(), connection);
        Ok((id, values))
    }

    /// Level 3: the page asks for something else than when the password was
    /// given. Returns another in a pipe, or no value if that one already
    /// follows `page`. Without asking only once, and never a weak one.
    /// `reason`: `rules` if the page only shows new ones, `refused` if it did not
    /// take it, `emptied` if it only cleared the fields, `gesture` if the user
    /// wants another, or to say again whose it is. A change also gives the
    /// current one again.
    #[allow(clippy::too_many_arguments, reason = "the arguments of a bus method")]
    async fn adjust(
        &self,
        ticket: String,
        origin: String,
        reason: String,
        page: HashMap<String, OwnedValue>,
        hints: HashMap<String, OwnedValue>,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<zbus::zvariant::OwnedFd, Error> {
        let site = read_page(&origin)?;
        let mut rules = PageRules::read(&page)?;
        if !matches!(reason.as_str(), "rules" | "refused" | "emptied" | "gesture") {
            return Err(Error::InvalidArgument("reason".into()));
        }
        let client = self.shared.browser(connection, &header).await?;
        if self.shared.is_locked() {
            return Err(expired());
        }
        let mut known = self
            .shared
            .new_password
            .find(&ticket, &client.browser, &site)?;
        // It was worth a try.
        known.choices.own_letters &= reason != "refused";
        match reason.as_str() {
            "refused" => known.refused = Some(rules.clone()),
            "gesture" => rules = known.refused.clone().unwrap_or(rules),
            _ => {}
        }
        let policy = known.choices.widen(rules.policy());
        let broken = rules.broken(policy.as_ref(), &known.kept.password);
        let place = FieldPlace::read(&hints);
        let mut current = self
            .current(known.purpose, known.account.as_ref(), &site)
            .await?;
        if broken.is_empty() {
            match reason.as_str() {
                "rules" => return Values::default().pipe(),
                "emptied" => {
                    if !client.caller.still_same(connection).await || self.shared.is_locked() {
                        return Err(expired());
                    }
                    return Values {
                        username: None,
                        new_password: Some(&known.kept.password),
                        password: current.as_ref().map(|current| current.as_str()),
                    }
                    .pipe();
                }
                _ => {}
            }
        }
        let turn = self.turn(&client).await;
        let quiet = if reason == "gesture" || known.adjusted || broken.is_empty() {
            None
        } else {
            let (choices, rules, policy) = (known.choices.clone(), rules.clone(), policy.clone());
            blocking::unblock(move || another(choices, &rules, policy)).await
        };
        tracing::info!(
            phase = "password",
            reason,
            broken = broken.len(),
            asks = quiet.is_none(),
            "password adjusted"
        );
        let users = if quiet.is_some() {
            None
        } else {
            self.users(known.purpose, &hints).await
        };
        let (password, user, choices, adjusted) = if let Some(password) = quiet {
            let limit =
                |what: SiteViolation, value: Option<u32>| value.filter(|_| broken.contains(&what));
            let policy = policy.unwrap_or_default();
            self.tell(PasswordNotice::Adjusted {
                site: site.address(),
                min: limit(SiteViolation::TooShort, policy.min_length),
                max: limit(SiteViolation::TooLong, policy.max_length),
                place,
                browser_pid: client.browser.pid,
            });
            (password, String::new(), known.choices.clone(), true)
        } else {
            // As the first time: the one chosen may have been a mistake.
            let accounts = if reason == "gesture" && known.purpose != PasswordUse::Create {
                let mut accounts = self.accounts(&site, &client, &known.shown).await?;
                self.shared.fill.check_turn(turn)?;
                let last = known.account.as_ref().map(|account| account.id.as_str());
                accounts.sort_by_key(|account| Some(account.id.as_str()) != last);
                accounts
            } else {
                Vec::new()
            };
            let chooses = !accounts.is_empty();
            // To change who it is for, as when signing in, and not the password.
            let adjusting = reason != "gesture" || (users.is_none() && !chooses);
            let question = PasswordQuestion {
                purpose: known.purpose,
                site: site.address(),
                origin: site.origin().to_owned(),
                user: known.kept.user.clone(),
                users,
                accounts,
                other: known.account.is_none(),
                page: rules,
                known_rules: reason == "gesture" && known.refused.is_none(),
                choices: known.choices.clone(),
                adjusting,
                refused: reason == "refused",
                browser_pid: client.browser.pid,
                place,
            };
            let (mut question, answer) = self.ask(question).await?;
            if chooses {
                known.choose(
                    answer
                        .account
                        .filter(|at| *at < question.accounts.len())
                        .map(|at| question.accounts.swap_remove(at)),
                );
                current = self
                    .current(known.purpose, known.account.as_ref(), &site)
                    .await?;
            }
            let user = question.users.map_or_else(String::new, |_| answer.user);
            // Whoever asks for another begins again.
            let adjusted = known.adjusted && reason != "gesture";
            (answer.password, user, answer.choices, adjusted)
        };
        let kept = KeptPassword {
            id: uuid::Uuid::new_v4().to_string(),
            created: now(),
            password,
            user: if user.is_empty() {
                known.kept.user.clone()
            } else {
                user.clone()
            },
            ..known.kept.clone()
        };
        self.keep(&kept).await?;
        let checked = self.check(&client, connection, turn).await.and_then(|()| {
            let mut tickets = self.shared.new_password.tickets();
            // The page may have taken the last one meanwhile.
            let ticket = tickets
                .get_mut(&ticket)
                .filter(|ticket| ticket.kept.id == known.kept.id)
                .ok_or_else(expired)?;
            if reason == "gesture" {
                ticket.former.push(Former {
                    id: known.kept.id.clone(),
                    user: known.kept.user.clone(),
                });
            }
            ticket.kept = kept.clone();
            ticket.account = known.account.clone();
            ticket.choices = choices;
            ticket.refused = known.refused.clone();
            ticket.adjusted = adjusted;
            ticket.until = Instant::now() + LIFETIME;
            Ok(())
        });
        if let Err(error) = checked {
            self.discard(kept.id).await;
            return Err(error);
        }
        // The page said that it does not take it.
        if reason != "gesture" {
            self.discard(known.kept.id).await;
        }
        if !user.is_empty() {
            record_delivery(&client.browser.exe, "username", "password");
        }
        record_delivery(&client.browser.exe, "newPassword", "password");
        Values {
            username: Some(user.as_str()).filter(|user| !user.is_empty()),
            new_password: Some(&kept.password),
            password: current.as_ref().map(|current| current.as_str()),
        }
        .pipe()
    }
}

impl NewPassword {
    /// Only one question at a time, whatever asks it.
    async fn turn(&self, client: &Client) -> u64 {
        let turn = self.shared.fill.next_turn(Some(client.browser.clone()));
        let host = self.shared.host.clone();
        blocking::unblock(move || host.close_questions()).await;
        turn
    }

    fn tell(&self, notice: PasswordNotice) {
        let host = self.shared.host.clone();
        blocking::unblock(move || host.password_notice(&notice)).detach();
    }

    async fn ask(
        &self,
        question: PasswordQuestion,
    ) -> Result<(PasswordQuestion, PasswordAnswer), Error> {
        let host = self.shared.host.clone();
        let (question, answer) = blocking::unblock(move || {
            let answer = host.choose_password(&question);
            (question, answer)
        })
        .await;
        let answer = answer
            .filter(|answer| {
                (1..=MAX_PASSWORD_BYTES).contains(&answer.password.len())
                    && !answer.password.chars().any(char::is_control)
            })
            .map(|mut answer| {
                let user = answer.user.trim();
                answer.user = if ShownUser::read(user).is_some() && user.len() <= MAX_USER_BYTES {
                    user.to_owned()
                } else {
                    String::new()
                };
                answer
            })
            .ok_or_else(|| {
                tracing::info!(phase = "password", reason = "dismissed", "no password");
                cancelled()
            })?;
        Ok((question, answer))
    }

    /// Users to suggest, if a new account has nobody yet. Without them the field
    /// is still offered.
    async fn users(
        &self,
        purpose: PasswordUse,
        hints: &HashMap<String, OwnedValue>,
    ) -> Option<Vec<String>> {
        let wanted = hints
            .get("wanted")
            .and_then(|wanted| <&str>::try_from(wanted).ok());
        let wanted = match wanted {
            Some("email") if purpose == PasswordUse::Create => UserWanted::Email,
            Some("name") if purpose == PasswordUse::Create => UserWanted::Name,
            _ => return None,
        };
        let vault = self.shared.vault.clone();
        let users = blocking::unblock(move || vault.usual_users(wanted))
            .await
            .inspect_err(|error| tracing::warn!(phase = "password", ?error, "no users to suggest"))
            .unwrap_or_default();
        Some(users)
    }

    /// The accounts of the site: whoever the page shows, and then the last one
    /// used here.
    async fn accounts(
        &self,
        page: &Page,
        client: &Client,
        user: &str,
    ) -> Result<Vec<FillAccount>, Error> {
        let (vault, asked) = (self.shared.vault.clone(), page.clone());
        let mut accounts = blocking::unblock(move || vault.accounts(&asked)).await?;
        let last = self
            .shared
            .policy()
            .last_filled(&client.browser.exe, page.origin());
        let shown = ShownUser::read(user);
        accounts.sort_by_cached_key(|account| {
            (
                std::cmp::Reverse(
                    shown
                        .as_ref()
                        .and_then(|user| user.resembles(&account.user)),
                ),
                account.closeness != Some(Closeness::Exact),
                last.as_deref() != Some(account.id.as_str()),
                account.user.to_lowercase(),
                account.id.clone(),
            )
        });
        Ok(accounts)
    }

    /// What a change asks for besides the new one.
    async fn current(
        &self,
        purpose: PasswordUse,
        account: Option<&FillAccount>,
        page: &Page,
    ) -> Result<Option<Zeroizing<String>>, Error> {
        let Some(account) = account.filter(|_| purpose == PasswordUse::Change) else {
            return Ok(None);
        };
        let (vault, account, page) = (self.shared.vault.clone(), account.clone(), page.clone());
        let values = blocking::unblock(move || {
            vault.fill_values(
                &account.id,
                &page,
                &account.origin,
                account.closeness,
                &[FillField::Password],
            )
        })
        .await?;
        Ok(values.password)
    }

    /// Before anybody else has it.
    async fn keep(&self, kept: &KeptPassword) -> Result<(), Error> {
        let (vault, kept) = (self.shared.vault.clone(), kept.clone());
        blocking::unblock(move || vault.keep_password(&kept))
            .await
            .map_err(|error| {
                tracing::warn!(phase = "password", ?error, "password not kept");
                Error::from(error)
            })
    }

    async fn discard(&self, id: String) {
        let vault = self.shared.vault.clone();
        blocking::unblock(move || vault.discard_password(&id)).await;
    }

    async fn check(
        &self,
        client: &Client,
        connection: &zbus::Connection,
        turn: u64,
    ) -> Result<(), Error> {
        if !is_still(&Procfs, &client.browser) || !client.caller.still_same(connection).await {
            tracing::warn!(
                phase = "password",
                reason = "caller_changed",
                "values withheld"
            );
            return Err(Error::Denied("caller".into()));
        }
        if self.shared.is_locked() {
            return Err(expired());
        }
        self.shared.fill.check_turn(turn)
    }

    /// Asks about it if the page never said how it ended.
    fn watch(&self, id: String, connection: &zbus::Connection) {
        let shared = self.shared.clone();
        connection
            .executor()
            .spawn(
                async move {
                    let mut left = LIFETIME;
                    let ticket = loop {
                        async_io::Timer::after(left).await;
                        match shared.new_password.over(&id) {
                            Ok(Some(ticket)) => break ticket,
                            Ok(None) => return,
                            Err(more) => left = more,
                        }
                    };
                    tracing::info!(phase = "password", reason = "unknown_end", "asking");
                    let (host, site, user) = (
                        shared.host.clone(),
                        ticket.page.address(),
                        ticket.kept.user.clone(),
                    );
                    let saves =
                        blocking::unblock(move || host.confirm_password(&site, &user)).await;
                    match saves {
                        Some(true) => {
                            shared.settle(ticket.kept, ticket.former, ticket.page).await;
                        }
                        Some(false) => {
                            let vault = shared.vault.clone();
                            blocking::unblock(move || vault.discard_password(&ticket.kept.id))
                                .await;
                        }
                        // Offered again in that site.
                        None => {}
                    }
                },
                "password",
            )
            .detach();
    }
}

impl Shared {
    /// Whether the page has just taken a password from here. Then it goes to the
    /// vault without another question.
    pub(crate) fn takes_new_password(
        self: &Arc<Self>,
        connection: &zbus::Connection,
        browser: &Identity,
        page: &Page,
        user: &str,
        password: &str,
    ) -> bool {
        let Some(ticket) = self.new_password.taken(browser, page, password) else {
            return false;
        };
        let mut kept = ticket.kept;
        if kept.item.is_none() && !user.is_empty() {
            user.clone_into(&mut kept.user);
        }
        let shared = self.clone();
        connection
            .executor()
            .spawn(
                async move { shared.settle(kept, ticket.former, ticket.page).await },
                "password",
            )
            .detach();
        true
    }

    /// Puts it in the vault. Of those before it, only the ones of that same user
    /// are of no use: any other may be the password of another account.
    async fn settle(self: Arc<Self>, kept: KeptPassword, former: Vec<Former>, page: Page) {
        let vault = self.vault.clone();
        let draft = LoginDraft {
            site: page.address(),
            user: kept.user.clone(),
            password: kept.password.clone(),
            saved: true,
        };
        let written = blocking::unblock(move || {
            let id = vault.settle_password(&kept)?;
            let user = kept.user.to_lowercase();
            for old in former {
                if !user.is_empty() && old.user.to_lowercase() == user {
                    vault.discard_password(&old.id);
                }
            }
            Ok::<_, VaultError>(id)
        })
        .await;
        let host = self.host.clone();
        match written {
            Ok(id) => {
                tracing::info!(
                    phase = "password",
                    user = !draft.user.is_empty(),
                    "new password saved"
                );
                self.dispatch(Action::VaultChanged);
                self.correct(id, draft).await;
            }
            Err(error) => {
                tracing::warn!(phase = "password", ?error, "new password not saved");
                let notice = PasswordNotice::NotSaved { site: draft.site };
                blocking::unblock(move || host.password_notice(&notice)).await;
            }
        }
    }

    /// Says that the account `id` was saved, and lets the user correct it.
    async fn correct(&self, id: String, draft: LoginDraft) {
        let (host, site, user) = (self.host.clone(), draft.site.clone(), draft.user.clone());
        if !blocking::unblock(move || host.password_saved(&site, &user)).await {
            return;
        }
        let (user, password) = (draft.user.clone(), draft.password.clone());
        let Some(edit) = self.edit(draft).await else {
            return;
        };
        let user = (edit.user != user).then_some(edit.user);
        let password = (edit.password != password).then_some(edit.password);
        if user.is_none() && password.is_none() {
            return;
        }
        let vault = self.vault.clone();
        let written =
            blocking::unblock(move || vault.edit_login(&id, user.as_deref(), password.as_ref()))
                .await;
        match written {
            Ok(()) => self.dispatch(Action::VaultChanged),
            Err(error) => {
                tracing::warn!(phase = "password", ?error, "account not corrected");
                let host = self.host.clone();
                blocking::unblock(move || host.save_failed()).await;
            }
        }
    }
}

impl PageRules {
    fn read(page: &HashMap<String, OwnedValue>) -> Result<Self, Error> {
        let text = |name: &str| {
            page.get(name)
                .and_then(|value| <&str>::try_from(value).ok())
                .unwrap_or_default()
                .to_owned()
        };
        let read = Self {
            rules: text("rules"),
            excluded: text("excluded"),
        };
        if read.rules.len() > MAX_RULES_BYTES {
            return Err(Error::InvalidArgument("rules".into()));
        }
        if read.excluded.chars().count() > MAX_EXCLUDED_CHARS {
            return Err(Error::InvalidArgument("excluded".into()));
        }
        Ok(read)
    }

    /// `None` if nothing is known, or it makes no sense.
    #[must_use]
    pub fn policy(&self) -> Option<SitePolicy> {
        let mut policy = match self.rules.as_str() {
            "" if self.excluded.is_empty() => return None,
            "" => SitePolicy::default(),
            rules => parse_rules(rules)
                .inspect_err(|_| {
                    tracing::warn!(phase = "password", reason = "unreadable", "rules left out");
                })
                .ok()?,
        };
        policy.forbidden.push_str(&self.excluded);
        Some(policy)
    }

    fn broken(&self, policy: Option<&SitePolicy>, password: &str) -> Vec<SiteViolation> {
        policy.map_or_else(Vec::new, |policy| {
            inspect(password, Some(policy)).violations
        })
    }
}

/// Another password like the last one, for what the page asks. `None` if that
/// is not possible, or if the page would make it easy to guess.
fn another(
    choices: PasswordChoices,
    page: &PageRules,
    policy: Option<SitePolicy>,
) -> Option<Zeroizing<String>> {
    let request = Request {
        profile: choices.profile,
        size: NonZeroU32::new(choices.size),
        without: choices
            .without
            .iter()
            .filter_map(|class| class_named(class))
            .collect(),
        excluded: format!("{}{}", choices.excluded, page.excluded),
        address: None,
        rules: policy,
        own_letters: choices.own_letters,
    };
    let analysis = request
        .analyze(Profiles::built_in(), Sites::built_in())
        .ok()?;
    let plan = match analysis.result {
        AnalysisResult::Ready(plan) => plan,
        AnalysisResult::Degraded { alternative, .. } => alternative,
        AnalysisResult::Impossible(_) | AnalysisResult::BudgetExceeded(_) => return None,
    };
    if !matches!(
        plan.strength(),
        Some(Strength::Strong | Strength::VeryStrong)
    ) {
        return None;
    }
    let secret = generate(&plan, &mut OsRng).ok()?;
    Some(Zeroizing::new(secret.as_str().to_owned()))
}

/// The user the page shows, as it is written there.
fn shown(hints: &HashMap<String, OwnedValue>) -> String {
    hints
        .get("user")
        .and_then(|user| <&str>::try_from(user).ok())
        .map(str::trim)
        .filter(|user| ShownUser::read(user).is_some())
        .unwrap_or_default()
        .to_owned()
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_secs()).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(rules: &str, excluded: &str) -> PageRules {
        PageRules {
            rules: rules.into(),
            excluded: excluded.into(),
        }
    }

    fn password() -> PasswordChoices {
        PasswordChoices {
            profile: "password".into(),
            ..PasswordChoices::default()
        }
    }

    #[test]
    fn another_password_follows_what_the_page_asks() {
        let asked = page(
            "minlength: 8; maxlength: 14; required: digit; required: [!@#]; allowed: lower, upper, digit;",
            " <>",
        );
        for _ in 0..50 {
            let made = another(password(), &asked, asked.policy()).unwrap_or_default();
            assert_eq!(made.chars().count(), 14);
            assert_eq!(asked.broken(asked.policy().as_ref(), &made), []);
        }
    }

    #[test]
    fn a_list_of_symbols_leaves_the_letters_of_a_language_in() {
        let choices = || PasswordChoices {
            profile: "zh/password".into(),
            ..PasswordChoices::default()
        };
        let own = |asked: &PageRules| {
            let made = another(choices(), asked, asked.policy()).unwrap_or_default();
            assert_eq!(asked.broken(asked.policy().as_ref(), &made), []);
            made.chars()
                .filter(|character| !character.is_ascii())
                .count()
        };
        let listed = page("required: [!@#]; allowed: unicode;", " $%<>_、。《》");
        assert!(own(&listed) > 0);
        let latin = page("required: [!@#]; allowed: lower, upper, digit;", "");
        assert_eq!(own(&latin), 0);
        // The user wants them anyway: they do not break what the page asks.
        let wants = PasswordChoices {
            own_letters: true,
            ..choices()
        };
        let policy = wants.widen(latin.policy());
        let made = another(wants, &latin, latin.policy()).unwrap_or_default();
        assert!(!made.is_ascii());
        assert_eq!(latin.broken(policy.as_ref(), &made), []);
    }

    #[test]
    fn a_page_cannot_get_a_weak_one_without_asking() {
        for rules in [
            "maxlength: 6;",
            "allowed: digit; maxlength: 10;",
            "minlength: 9; maxlength: 4;",
        ] {
            let asked = page(rules, "");
            assert!(
                another(password(), &asked, asked.policy()).is_none(),
                "{rules}"
            );
        }
    }

    #[test]
    fn says_what_the_page_would_refuse() {
        let asked = page("maxlength: 12; allowed: unicode;", "<");
        let broken = |text: &str| asked.broken(asked.policy().as_ref(), text);
        assert_eq!(broken("abcdefgh1234"), []);
        assert_eq!(broken("abcdefgh12345"), [SiteViolation::TooLong]);
        assert_eq!(broken("abc<"), [SiteViolation::ForbiddenCharacters]);
        // What cannot be read asks for nothing.
        assert_eq!(page("whatever", "").policy(), None);
    }

    fn browser(pid: u32) -> Identity {
        Identity {
            pid,
            uid: 1000,
            start_time: 1,
            exe: "/usr/bin/browser".into(),
        }
    }

    fn ticket(origin: &str, password: &str, until: Instant) -> Option<Ticket> {
        Some(Ticket {
            browser: browser(1),
            page: Page::parse(origin)?,
            purpose: PasswordUse::Create,
            account: None,
            shown: "ana".into(),
            kept: KeptPassword {
                id: "one".into(),
                origin: origin.into(),
                user: String::new(),
                item: None,
                created: 0,
                password: Zeroizing::new(password.into()),
            },
            choices: PasswordChoices::default(),
            until,
            refused: None,
            adjusted: false,
            former: Vec::new(),
        })
    }

    #[test]
    fn the_last_choice_says_whose_password_it_is() {
        let Some(mut given) = ticket("https://example.org", "secret", Instant::now()) else {
            panic!("a ticket");
        };
        given.choose(Some(FillAccount {
            id: "two".into(),
            title: String::new(),
            user: "beto".into(),
            folder: String::new(),
            address: String::new(),
            origin: String::new(),
            closeness: None,
        }));
        assert_eq!(given.kept.user, "beto");
        assert_eq!(given.kept.item.as_deref(), Some("two"));
        // None of the vault: again whoever the page shows.
        given.choose(None);
        assert_eq!(given.kept.user, "ana");
        assert_eq!(given.kept.item, None);
        assert!(given.account.is_none());
    }

    #[test]
    fn only_the_page_that_got_a_password_can_have_taken_it() {
        let state = State::default();
        let later = Instant::now() + LIFETIME;
        let page = |origin: &str| Page::parse(origin);
        let (Some(here), Some(other), Some(given)) = (
            page("https://example.org"),
            page("https://example.com"),
            ticket("https://example.org", "Kx7!", later),
        ) else {
            panic!("both are origins");
        };
        state.tickets().insert("t".into(), given);

        assert!(state.taken(&browser(2), &here, "Kx7!").is_none());
        assert!(state.taken(&browser(1), &other, "Kx7!").is_none());
        assert!(state.taken(&browser(1), &here, "typed").is_none());
        assert!(state.find("t", &browser(2), &here).is_err());
        assert!(state.find("t", &browser(1), &other).is_err());
        assert!(state.find("t", &browser(1), &here).is_ok());
        assert!(state.taken(&browser(1), &here, "Kx7!").is_some());
        // Once: a second offer of the same is asked about, as any other.
        assert!(state.taken(&browser(1), &here, "Kx7!").is_none());
    }

    #[test]
    fn a_ticket_ends_when_its_time_does() {
        let state = State::default();
        let now = Instant::now();
        for (id, until) in [("old", now), ("new", now + LIFETIME)] {
            if let Some(given) = ticket("https://example.org", "Kx7!", until) {
                state.tickets().insert(id.into(), given);
            }
        }
        assert!(matches!(state.over("old"), Ok(Some(_))));
        assert!(matches!(state.over("old"), Ok(None)));
        assert!(state.over("new").is_err());
        state.lock();
        assert!(matches!(state.over("new"), Ok(None)));
    }
}
