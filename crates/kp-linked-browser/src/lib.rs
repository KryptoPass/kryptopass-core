//! A linked browser and the device that answers it.
//!
//! The browser has no vault. It asks for the login of one page and the device
//! decides, with its person, whether to give it. A linked browser is not a
//! trusted device: whoever keeps its identity must keep it apart from the
//! store that Sync reads, and give its sessions only to [`Device`], which
//! answers nothing but Fill messages.
//!
//! Both ends start from a session that Noise already authenticated. Its carrier
//! must wait for a frame longer than [`CARRIER_WAIT`]: a person may take that
//! long to answer, and nothing is sent meanwhile.

mod browser;
mod device;

pub use browser::{Browser, Reply, Request};
pub use device::{Asked, Choice, Device, Vault};

use std::time::Duration;

use kryptopass_identity::PublicIdentity;
use kryptopass_pairing::{EstablishedSession, PairingError};
use kryptopass_protocol::{FILL_VERSION, MAX_FILL_WAIT_MILLIS, MessagePayload, proto};
use kryptopass_transport::PeerTransport;
use thiserror::Error;
use zeroize::Zeroizing;

/// Shortest time the carrier may wait for a frame without giving up.
pub const CARRIER_WAIT: Duration = Duration::from_millis(MAX_FILL_WAIT_MILLIS as u64 + 10_000);

/// The values a page has fields for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fields {
    pub username: bool,
    pub password: bool,
    pub one_time_code: bool,
}

impl Fields {
    fn within(self, other: Self) -> bool {
        (!self.username || other.username)
            && (!self.password || other.password)
            && (!self.one_time_code || other.one_time_code)
    }

    fn without(self, other: Self) -> Self {
        Self {
            username: self.username && !other.username,
            password: self.password && !other.password,
            one_time_code: self.one_time_code && !other.one_time_code,
        }
    }
}

/// Values of a login, wiped when dropped. An empty one is not there.
#[derive(Default)]
pub struct Values {
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
    pub one_time_code: Zeroizing<String>,
}

impl Values {
    fn fields(&self) -> Fields {
        Fields {
            username: !self.username.is_empty(),
            password: !self.password.is_empty(),
            one_time_code: !self.one_time_code.is_empty(),
        }
    }
}

/// Where a device waits for the browser on the Internet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub relay_origin: String,
    pub room: [u8; 32],
}

#[derive(Debug, Error)]
pub enum LinkError {
    #[error(transparent)]
    Session(#[from] PairingError),
    #[error("the other end does not support linked browsers")]
    Unsupported,
    #[error("unexpected message in a linked browser session")]
    Unexpected,
    #[error("secure randomness failed")]
    Randomness,
}

fn random_id() -> Result<[u8; 16], LinkError> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| LinkError::Randomness)?;
    if id == [0; 16] {
        return Err(LinkError::Randomness);
    }
    Ok(id)
}

async fn send_hello<T: PeerTransport>(
    session: &mut EstablishedSession<T>,
    name: &str,
) -> Result<(), LinkError> {
    let hello = proto::SessionHello {
        session_version: 1,
        device_id: session.local_device_id().as_bytes().to_vec(),
        fill_version: FILL_VERSION,
        device_name: name.to_owned(),
        ..Default::default()
    };
    Ok(session
        .send_message(proto::MessageType::SessionHello, &hello)
        .await?)
}

/// The name the other end gives itself, for showing only.
async fn receive_hello<T: PeerTransport>(
    session: &mut EstablishedSession<T>,
) -> Result<String, LinkError> {
    let MessagePayload::SessionHello(hello) = session.receive_message().await?.payload else {
        return Err(LinkError::Unexpected);
    };
    let PublicIdentity { device_id, .. } = session.peer_identity();
    if hello.device_id != device_id.as_bytes() {
        return Err(LinkError::Unexpected);
    }
    if hello.fill_version != FILL_VERSION {
        return Err(LinkError::Unsupported);
    }
    Ok(hello.device_name)
}
