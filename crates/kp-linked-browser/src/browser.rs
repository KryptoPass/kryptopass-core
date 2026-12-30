//! The end that asks.

use std::future::Future;
use std::time::Duration;

use kryptopass_pairing::EstablishedSession;
use kryptopass_protocol::{
    FILL_DENIED, FILL_EXPIRED, FILL_FILLED, FILL_NO_ACCOUNTS, MAX_FILL_WAIT_MILLIS, MessagePayload,
    proto,
};
use kryptopass_transport::PeerTransport;
use zeroize::Zeroizing;

use crate::{Fields, LinkError, Route, Values, random_id, receive_hello, send_hello};

/// The login of a page.
pub struct Request {
    /// Origin of the page, as the browser knows it and never as the page says.
    pub origin: String,
    pub fields: Fields,
    /// The user the page already shows, if any.
    pub shown: String,
    /// The login this one goes on with, from [`Reply::Filled`].
    pub ticket: Option<[u8; 16]>,
    /// How long the person has to answer; five minutes at most.
    pub wait: Duration,
}

pub enum Reply {
    Filled {
        values: Values,
        ticket: [u8; 16],
    },
    Denied,
    NoAccounts,
    Unavailable,
    Expired,
    /// The browser stopped waiting.
    Cancelled,
}

/// A browser's session with the device that has the vault.
pub struct Browser<T> {
    session: EstablishedSession<T>,
    /// Requests cancelled while their answer may have been on its way.
    abandoned: Vec<[u8; 16]>,
}

impl<T: PeerTransport> Browser<T> {
    /// Greets the device. Returns its name, for showing, and where to find it
    /// the next time.
    pub async fn open(
        mut session: EstablishedSession<T>,
        name: &str,
    ) -> Result<(Self, String, Route), LinkError> {
        send_hello(&mut session, name).await?;
        let device = receive_hello(&mut session).await?;
        let MessagePayload::RouteAnnouncement(route) = session.receive_message().await?.payload
        else {
            return Err(LinkError::Unexpected);
        };
        let route = Route {
            relay_origin: route.relay_origin,
            room: route.room.try_into().map_err(|_| LinkError::Unexpected)?,
        };
        let browser = Self {
            session,
            abandoned: Vec::new(),
        };
        Ok((browser, device, route))
    }

    /// Asks and waits for the answer, or until `cancelled` resolves.
    ///
    /// An error ends the session. So does dropping the future: use `cancelled`.
    pub async fn ask(
        &mut self,
        request: Request,
        cancelled: impl Future<Output = ()>,
    ) -> Result<Reply, LinkError> {
        let id = random_id()?;
        let wait = u32::try_from(request.wait.as_millis()).unwrap_or(u32::MAX);
        let message = proto::FillRequest {
            request_id: id.to_vec(),
            origin: request.origin,
            username: request.fields.username,
            password: request.fields.password,
            one_time_code: request.fields.one_time_code,
            shown: request.shown,
            ticket: request.ticket.map(Vec::from).unwrap_or_default(),
            expires_in_millis: wait.clamp(1, MAX_FILL_WAIT_MILLIS),
        };
        self.session
            .send_message(proto::MessageType::FillRequest, &message)
            .await?;
        tokio::pin!(cancelled);
        loop {
            let received = tokio::select! {
                received = self.session.receive_message() => received?,
                () = &mut cancelled => {
                    let cancel = proto::FillCancel { request_id: id.to_vec() };
                    self.session
                        .send_message(proto::MessageType::FillCancel, &cancel)
                        .await?;
                    self.abandoned.push(id);
                    return Ok(Reply::Cancelled);
                }
            };
            let MessagePayload::FillResponse(response) = received.payload else {
                return Err(LinkError::Unexpected);
            };
            let values = Values {
                username: Zeroizing::new(response.username),
                password: Zeroizing::new(response.password),
                one_time_code: Zeroizing::new(response.one_time_code),
            };
            if response.request_id != id {
                let late = self
                    .abandoned
                    .iter()
                    .position(|old| response.request_id == old);
                self.abandoned
                    .swap_remove(late.ok_or(LinkError::Unexpected)?);
                continue;
            }
            return match response.outcome {
                FILL_FILLED if values.fields().within(request.fields) => Ok(Reply::Filled {
                    values,
                    ticket: response
                        .ticket
                        .try_into()
                        .map_err(|_| LinkError::Unexpected)?,
                }),
                FILL_FILLED => Err(LinkError::Unexpected),
                FILL_DENIED => Ok(Reply::Denied),
                FILL_NO_ACCOUNTS => Ok(Reply::NoAccounts),
                FILL_EXPIRED => Ok(Reply::Expired),
                _ => Ok(Reply::Unavailable),
            };
        }
    }

    pub async fn close(&mut self) {
        let _ = self.session.close().await;
    }
}
