//! The end that has the vault.

use std::time::Duration;

use async_trait::async_trait;
use kryptopass_pairing::{EstablishedSession, PairingError};
use kryptopass_protocol::{
    FILL_DENIED, FILL_EXPIRED, FILL_FILLED, FILL_NO_ACCOUNTS, FILL_UNAVAILABLE, MessagePayload,
    proto,
};
use kryptopass_sites::Page;
use kryptopass_transport::{
    PeerTransport, TransportError,
    time::{Instant, timeout},
};
use zeroize::Zeroize;

use crate::{Fields, LinkError, Route, Values, random_id, receive_hello, send_hello};

/// How long a login may go on, for a page that asks for the password after
/// the user, or for a code after both.
const LOGIN_LIFE: Duration = Duration::from_secs(120);

/// What the person is asked to approve.
pub struct Asked {
    pub page: Page,
    pub fields: Fields,
    /// The user the page already shows, or empty. A hint: the page wrote it.
    pub shown: String,
}

pub enum Choice {
    /// The person approved this account for this page.
    Account(String),
    Denied,
    NoAccounts,
    /// The vault cannot be read now.
    Unavailable,
}

/// The vault and its person.
#[async_trait]
pub trait Vault: Send {
    /// Shows the page and waits for the person. Dropped when the browser no
    /// longer waits or the time is over: close what is on screen then.
    async fn choose(&mut self, asked: &Asked) -> Choice;

    /// Values of an account that [`Self::choose`] returned; those it does not
    /// have stay empty. `None` if the vault cannot be read now.
    async fn read(&mut self, account: &str, fields: Fields) -> Option<Values>;
}

/// The login the person approved last, while it may go on.
struct Login {
    ticket: [u8; 16],
    page: Page,
    account: String,
    /// What has not been given yet: each value goes out once.
    left: Fields,
    until: Instant,
}

/// A device's session with a linked browser.
pub struct Device<T> {
    session: EstablishedSession<T>,
    login: Option<Login>,
}

enum Waited {
    Chosen(Choice),
    Expired,
    Cancelled,
}

impl<T: PeerTransport> Device<T> {
    /// Greets the browser and tells it where to find this device next time.
    /// Returns the name the browser gives itself, for showing only.
    pub async fn open(
        mut session: EstablishedSession<T>,
        name: &str,
        route: &Route,
    ) -> Result<(Self, String), LinkError> {
        send_hello(&mut session, name).await?;
        let browser = receive_hello(&mut session).await?;
        let announcement = proto::RouteAnnouncement {
            relay_origin: route.relay_origin.clone(),
            room: route.room.to_vec(),
        };
        session
            .send_message(proto::MessageType::RouteAnnouncement, &announcement)
            .await?;
        let device = Self {
            session,
            login: None,
        };
        Ok((device, browser))
    }

    /// Answers until the browser leaves. Anything but a Fill message is an
    /// error, and ends the session.
    pub async fn serve(mut self, vault: &mut dyn Vault) -> Result<(), LinkError> {
        let result = self.answer_all(vault).await;
        let _ = self.session.close().await;
        match result {
            // It left, or asked nothing for so long that the carrier gave up.
            Err(LinkError::Session(PairingError::Transport(
                TransportError::Closed | TransportError::ReceiveTimedOut,
            ))) => Ok(()),
            other => other,
        }
    }

    async fn answer_all(&mut self, vault: &mut dyn Vault) -> Result<(), LinkError> {
        loop {
            match self.session.receive_message().await?.payload {
                MessagePayload::FillRequest(request) => self.answer(vault, request).await?,
                // It crossed with the answer.
                MessagePayload::FillCancel(_) => {}
                _ => return Err(LinkError::Unexpected),
            }
        }
    }

    async fn answer(
        &mut self,
        vault: &mut dyn Vault,
        request: proto::FillRequest,
    ) -> Result<(), LinkError> {
        let fields = Fields {
            username: request.username,
            password: request.password,
            one_time_code: request.one_time_code,
        };
        // Only HTTPS, or this machine: the same pages Desktop fills.
        let Some(page) = Page::parse(&request.origin) else {
            tracing::warn!(reason = "origin", "Fill request refused");
            return self.refuse(request.request_id, FILL_DENIED).await;
        };
        if !request.ticket.is_empty() {
            if !self.goes_on(&request.ticket, &page, fields) {
                tracing::info!(reason = "ticket", "Fill request refused");
                return self.refuse(request.request_id, FILL_EXPIRED).await;
            }
            return self.fill(vault, request.request_id, fields).await;
        }
        self.login = None;
        let asked = Asked {
            page,
            fields,
            shown: request.shown,
        };
        let wait = Duration::from_millis(request.expires_in_millis.into());
        let outcome = match self
            .wait_for_choice(vault, &asked, &request.request_id, wait)
            .await?
        {
            Waited::Cancelled => {
                tracing::info!("Fill request cancelled by the browser");
                return Ok(());
            }
            Waited::Chosen(Choice::Account(account)) => {
                self.login = Some(Login {
                    ticket: random_id()?,
                    page: asked.page,
                    account,
                    left: Fields {
                        username: true,
                        password: true,
                        one_time_code: true,
                    },
                    until: Instant::now() + LOGIN_LIFE,
                });
                return self.fill(vault, request.request_id, fields).await;
            }
            Waited::Chosen(Choice::Denied) => FILL_DENIED,
            Waited::Chosen(Choice::NoAccounts) => FILL_NO_ACCOUNTS,
            Waited::Chosen(Choice::Unavailable) => FILL_UNAVAILABLE,
            Waited::Expired => FILL_EXPIRED,
        };
        self.refuse(request.request_id, outcome).await
    }

    async fn wait_for_choice(
        &mut self,
        vault: &mut dyn Vault,
        asked: &Asked,
        id: &[u8],
        wait: Duration,
    ) -> Result<Waited, LinkError> {
        let choice = timeout(wait, vault.choose(asked));
        tokio::pin!(choice);
        loop {
            // Receiving may be dropped: a frame is only taken once it is whole.
            let received = tokio::select! {
                choice = &mut choice => {
                    return Ok(choice.map_or(Waited::Expired, Waited::Chosen));
                }
                received = self.session.receive_message() => received?,
            };
            match received.payload {
                MessagePayload::FillCancel(cancel) if cancel.request_id == id => {
                    return Ok(Waited::Cancelled);
                }
                MessagePayload::FillCancel(_) => {}
                // One question at a time.
                _ => return Err(LinkError::Unexpected),
            }
        }
    }

    fn goes_on(&self, ticket: &[u8], page: &Page, fields: Fields) -> bool {
        self.login.as_ref().is_some_and(|login| {
            login.ticket == ticket
                && login.page == *page
                && fields.within(login.left)
                && Instant::now() < login.until
        })
    }

    async fn fill(
        &mut self,
        vault: &mut dyn Vault,
        request_id: Vec<u8>,
        fields: Fields,
    ) -> Result<(), LinkError> {
        let Some(login) = self.login.as_mut() else {
            return Err(LinkError::Unexpected);
        };
        let values = vault.read(&login.account, fields).await;
        let given = values.as_ref().map(Values::fields).unwrap_or_default();
        let (Some(mut values), true) = (values, given != Fields::default()) else {
            return self.refuse(request_id, FILL_UNAVAILABLE).await;
        };
        // Whatever the vault returned, only what was asked for leaves.
        if !given.within(fields) {
            return Err(LinkError::Unexpected);
        }
        login.left = login.left.without(given);
        let mut response = proto::FillResponse {
            request_id,
            outcome: FILL_FILLED,
            username: std::mem::take(&mut *values.username),
            password: std::mem::take(&mut *values.password),
            one_time_code: std::mem::take(&mut *values.one_time_code),
            ticket: login.ticket.to_vec(),
        };
        let sent = self
            .session
            .send_message(proto::MessageType::FillResponse, &response)
            .await;
        response.username.zeroize();
        response.password.zeroize();
        response.one_time_code.zeroize();
        Ok(sent?)
    }

    async fn refuse(&mut self, request_id: Vec<u8>, outcome: u32) -> Result<(), LinkError> {
        let response = proto::FillResponse {
            request_id,
            outcome,
            ..Default::default()
        };
        Ok(self
            .session
            .send_message(proto::MessageType::FillResponse, &response)
            .await?)
    }
}
