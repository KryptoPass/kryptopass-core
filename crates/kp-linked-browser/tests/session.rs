#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "Test setup fails with local context."
)]

use std::{
    future::{pending, ready},
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use kryptopass_identity::{
    DeviceId, DeviceIdentity, InvitationTokenHash, PublicIdentity, TrustStore, TrustStoreError,
};
use kryptopass_linked_browser::{
    Asked, Browser, CARRIER_WAIT, Choice, Device, Fields, LinkError, Reply, Request, Route, Values,
    Vault,
};
use kryptopass_pairing::{
    EstablishedSession, LocalApproval, LocalDecision, PairingConfig, PairingEngine, PairingRole,
    SasDisplay,
};
use kryptopass_protocol::proto;
use kryptopass_transport::{MemoryTransport, MemoryTransportConfig};

const PAGE: &str = "https://example.org";
const USER: Fields = Fields {
    username: true,
    password: false,
    one_time_code: false,
};
const PASSWORD: Fields = Fields {
    username: false,
    password: true,
    one_time_code: false,
};
const CODE: Fields = Fields {
    username: false,
    password: false,
    one_time_code: true,
};

struct Known(DeviceId, PublicIdentity);

impl TrustStore for Known {
    fn local_device_id(&self) -> DeviceId {
        self.0
    }
    fn authorize_peer(&mut self, _: &PublicIdentity, _: i64) -> Result<(), TrustStoreError> {
        Err(TrustStoreError::Storage)
    }
    fn lookup_trusted_peer(&self, id: &DeviceId) -> Result<PublicIdentity, TrustStoreError> {
        (self.1.device_id == *id)
            .then_some(self.1)
            .ok_or(TrustStoreError::UnknownOrRevokedPeer)
    }
    fn list_trusted_peers(&self) -> Result<Vec<PublicIdentity>, TrustStoreError> {
        Ok(vec![self.1])
    }
    fn revoke_peer(&mut self, _: &DeviceId, _: i64) -> Result<(), TrustStoreError> {
        Err(TrustStoreError::Storage)
    }
    fn forget_authorized_peer(&mut self, _: &DeviceId) -> Result<(), TrustStoreError> {
        Err(TrustStoreError::Storage)
    }
    fn register_invitation(
        &mut self,
        _: [u8; 16],
        _: &[u8; 32],
        _: i64,
        _: i64,
    ) -> Result<InvitationTokenHash, TrustStoreError> {
        Err(TrustStoreError::Storage)
    }
    fn consume_invitation(
        &mut self,
        _: &[u8; 16],
        _: &InvitationTokenHash,
        _: i64,
    ) -> Result<(), TrustStoreError> {
        Err(TrustStoreError::Storage)
    }
}

struct Never;

#[async_trait]
impl LocalApproval for Never {
    async fn confirm_sas(&mut self, _: &SasDisplay) -> LocalDecision {
        LocalDecision::Reject
    }
}

type Session = EstablishedSession<MemoryTransport>;

/// Two ends that already know each other: (browser, device).
async fn sessions() -> (Session, Session) {
    let (browser, device) = (
        DeviceIdentity::generate().unwrap(),
        DeviceIdentity::generate().unwrap(),
    );
    let (near, far) = MemoryTransport::pair(MemoryTransportConfig {
        receive_timeout: Some(CARRIER_WAIT),
        ..MemoryTransportConfig::default()
    })
    .unwrap();
    let engine = |transport, local: &'static DeviceIdentity, peer: PublicIdentity, role| {
        PairingEngine::new(
            transport,
            local,
            Box::new(Known(local.device_id(), peer)),
            PairingConfig::reconnect([7; 16], role, 1, peer),
        )
        .unwrap()
    };
    let (browser, device): (&'static _, &'static _) =
        (Box::leak(Box::new(browser)), Box::leak(Box::new(device)));
    let (one, other) = (
        engine(
            near,
            browser,
            device.public_identity(),
            PairingRole::Initiator,
        ),
        engine(
            far,
            device,
            browser.public_identity(),
            PairingRole::Responder,
        ),
    );
    let (mut near, mut far) = (Never, Never);
    let (one, other) = tokio::join!(one.run(None, &mut near), other.run(None, &mut far));
    (one.unwrap().session, other.unwrap().session)
}

/// What the person does, and what was put in front of them.
#[derive(Clone, Default)]
struct Person {
    answers: Arc<Mutex<Vec<Option<Choice>>>>,
    asked: Arc<Mutex<Vec<String>>>,
    /// Gives everything whatever is asked, as a broken vault would.
    leaks: bool,
}

impl Person {
    /// `None` leaves the question on screen.
    fn who(answers: impl IntoIterator<Item = Option<Choice>>) -> Self {
        let mut answers: Vec<_> = answers.into_iter().collect();
        answers.reverse();
        Self {
            answers: Arc::new(Mutex::new(answers)),
            ..Self::default()
        }
    }
    fn approves() -> Self {
        Self::who([Some(Choice::Account("ana".into()))])
    }
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait]
impl Vault for Person {
    async fn choose(&mut self, asked: &Asked) -> Choice {
        self.asked.lock().unwrap().push(asked.page.address());
        let answer = self.answers.lock().unwrap().pop().expect("not expected");
        match answer {
            Some(choice) => choice,
            None => pending().await,
        }
    }
    async fn read(&mut self, account: &str, fields: Fields) -> Option<Values> {
        assert_eq!(account, "ana");
        let give = |wanted: bool, value: &str| {
            if wanted || self.leaks { value } else { "" }
                .to_owned()
                .into()
        };
        // This account has no one-time code.
        Some(Values {
            username: give(fields.username, "ana@example.org"),
            password: give(fields.password, "invented-1234"),
            one_time_code: String::new().into(),
        })
    }
}

fn request(origin: &str, fields: Fields, ticket: Option<[u8; 16]>) -> Request {
    Request {
        origin: origin.into(),
        fields,
        shown: String::new(),
        ticket,
        wait: Duration::from_secs(60),
    }
}

fn name(reply: &Reply) -> &'static str {
    match reply {
        Reply::Filled { .. } => "filled",
        Reply::Denied => "denied",
        Reply::NoAccounts => "no accounts",
        Reply::Unavailable => "unavailable",
        Reply::Expired => "expired",
        Reply::Cancelled => "cancelled",
    }
}

/// A browser in a session that `person` answers in the background.
async fn linked(
    person: &Person,
) -> (
    Browser<MemoryTransport>,
    tokio::task::JoinHandle<Result<(), LinkError>>,
) {
    let (near, far) = sessions().await;
    let mut vault = person.clone();
    let device = tokio::spawn(async move {
        let route = Route {
            relay_origin: "wss://relay.example.org".into(),
            room: [9; 32],
        };
        let (device, browser) = Device::open(far, "Phone", &route).await?;
        assert_eq!(browser, "Browser");
        device.serve(&mut vault).await
    });
    let (browser, phone, route) = Browser::open(near, "Browser").await.expect("greeting");
    assert_eq!((phone.as_str(), route.room), ("Phone", [9; 32]));
    (browser, device)
}

async fn ask(browser: &mut Browser<MemoryTransport>, request: Request) -> Reply {
    browser.ask(request, pending()).await.expect("an answer")
}

#[tokio::test(start_paused = true)]
async fn a_login_in_two_steps_is_approved_once() {
    let person = Person::approves();
    let (mut browser, device) = linked(&person).await;
    let Reply::Filled { values, ticket } = ask(&mut browser, request(PAGE, USER, None)).await
    else {
        panic!("not filled")
    };
    assert_eq!(values.username.as_str(), "ana@example.org");
    assert!(values.password.is_empty(), "only what was asked for");
    let Reply::Filled { values, .. } =
        ask(&mut browser, request(PAGE, PASSWORD, Some(ticket))).await
    else {
        panic!("not filled")
    };
    assert_eq!(values.password.as_str(), "invented-1234");
    assert_eq!(person.asked(), ["example.org"]);
    // The account has none.
    let reply = ask(&mut browser, request(PAGE, CODE, Some(ticket))).await;
    assert_eq!(name(&reply), "unavailable");
    browser.close().await;
    device.await.unwrap().expect("a clean end");
}

#[tokio::test(start_paused = true)]
async fn a_ticket_is_for_one_page_one_time_and_two_minutes() {
    let person = Person::who((0..2).map(|_| Some(Choice::Account("ana".into()))));
    let (mut browser, _device) = linked(&person).await;
    let Reply::Filled { ticket, .. } = ask(&mut browser, request(PAGE, PASSWORD, None)).await
    else {
        panic!("not filled")
    };
    for (what, request) in [
        (
            "another page",
            request("https://example.com", USER, Some(ticket)),
        ),
        (
            "a subdomain",
            request("https://a.example.org", USER, Some(ticket)),
        ),
        ("twice", request(PAGE, PASSWORD, Some(ticket))),
        ("invented", request(PAGE, USER, Some([5; 16]))),
    ] {
        assert_eq!(name(&ask(&mut browser, request).await), "expired", "{what}");
    }
    tokio::time::sleep(Duration::from_secs(121)).await;
    let late = ask(&mut browser, request(PAGE, USER, Some(ticket))).await;
    assert_eq!(name(&late), "expired");
    // A new login ends the one before.
    let Reply::Filled { ticket: second, .. } = ask(&mut browser, request(PAGE, USER, None)).await
    else {
        panic!("not filled")
    };
    assert_ne!(ticket, second);
    let old = ask(&mut browser, request(PAGE, USER, Some(ticket))).await;
    assert_eq!(name(&old), "expired");
}

#[tokio::test(start_paused = true)]
async fn unsafe_pages_are_refused_without_asking() {
    let person = Person::default();
    let (mut browser, _device) = linked(&person).await;
    for origin in [
        "http://example.org",
        "https://example.org/login",
        "https://user@example.org",
        "file:///etc/passwd",
        "chrome-extension://abc",
        "nothing",
    ] {
        let reply = ask(&mut browser, request(origin, PASSWORD, None)).await;
        assert_eq!(name(&reply), "denied", "{origin}");
    }
    assert!(person.asked().is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_answers_of_the_person_arrive() {
    let answers = [Choice::Denied, Choice::NoAccounts, Choice::Unavailable];
    let person = Person::who(answers.into_iter().map(Some));
    let (mut browser, _device) = linked(&person).await;
    for expected in ["denied", "no accounts", "unavailable"] {
        let reply = ask(&mut browser, request(PAGE, PASSWORD, None)).await;
        assert_eq!(name(&reply), expected);
    }
}

#[tokio::test(start_paused = true)]
async fn a_question_ends_with_its_time_or_when_the_browser_leaves_it() {
    let person = Person::who([None, None, Some(Choice::Account("ana".into()))]);
    let (mut browser, _device) = linked(&person).await;
    let expired = ask(&mut browser, request(PAGE, PASSWORD, None)).await;
    assert_eq!(name(&expired), "expired");
    let left = browser
        .ask(
            request(PAGE, PASSWORD, None),
            tokio::time::sleep(Duration::from_secs(1)),
        )
        .await
        .unwrap();
    assert_eq!(name(&left), "cancelled");
    let next = ask(&mut browser, request(PAGE, PASSWORD, None)).await;
    assert_eq!(name(&next), "filled");
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_crossed_with_a_cancellation_fills_nothing() {
    let account = || Some(Choice::Account("ana".into()));
    let person = Person::who([account(), account()]);
    let (mut browser, _device) = linked(&person).await;
    // Cancelled at once, before the answer can be read.
    let left = browser
        .ask(request(PAGE, PASSWORD, None), ready(()))
        .await
        .unwrap();
    let next = ask(&mut browser, request("https://example.com", USER, None)).await;
    match (left, next) {
        (Reply::Cancelled, Reply::Filled { values, .. }) => {
            assert!(values.password.is_empty(), "the late answer was used");
            assert_eq!(values.username.as_str(), "ana@example.org");
        }
        // The answer won the race, which is as good.
        (Reply::Filled { .. }, Reply::Filled { .. }) => {}
        (left, next) => panic!("{} then {}", name(&left), name(&next)),
    }
}

#[tokio::test(start_paused = true)]
async fn a_vault_that_gives_too_much_ends_the_session() {
    let person = Person {
        leaks: true,
        ..Person::approves()
    };
    let (mut browser, device) = linked(&person).await;
    assert!(
        browser
            .ask(request(PAGE, USER, None), pending())
            .await
            .is_err()
    );
    assert!(matches!(device.await.unwrap(), Err(LinkError::Unexpected)));
}

/// What a trusted device may do and a browser may not.
#[tokio::test(start_paused = true)]
async fn a_browser_that_acts_as_a_device_is_cut_off() {
    use proto::MessageType as Type;
    for forbidden in [Type::SyncHello, Type::VaultKeys, Type::ApprovalRequest] {
        let (mut near, far) = sessions().await;
        let person = Person::default();
        let mut vault = person.clone();
        let route = Route {
            relay_origin: "wss://relay.example.org".into(),
            room: [9; 32],
        };
        let device = tokio::spawn(async move {
            Device::open(far, "Phone", &route)
                .await?
                .0
                .serve(&mut vault)
                .await
        });
        let hello = proto::SessionHello {
            session_version: 1,
            device_id: near.local_device_id().as_bytes().to_vec(),
            fill_version: 1,
            // Claiming more changes nothing.
            sync_version: 1,
            vault_keys_version: 1,
            approval_version: 1,
            ..Default::default()
        };
        near.send_message(Type::SessionHello, &hello).await.unwrap();
        near.receive_message().await.unwrap();
        near.receive_message().await.unwrap();
        let id = near.local_device_id().as_bytes().to_vec();
        match forbidden {
            Type::SyncHello => {
                let hello = proto::SyncHello {
                    device_id: id,
                    keys: vec![vec![1; 20]],
                    ..Default::default()
                };
                near.send_message(forbidden, &hello).await
            }
            Type::VaultKeys => {
                let keys = proto::VaultKeys {
                    openpgp_fingerprints: vec![vec![1; 20]],
                };
                near.send_message(forbidden, &keys).await
            }
            _ => {
                let approval = proto::ApprovalRequest {
                    request_id: vec![1; 16],
                    kind: 2,
                    expires_in_millis: 1000,
                    ..Default::default()
                };
                near.send_message(forbidden, &approval).await
            }
        }
        .expect("a valid message");
        assert!(
            near.receive_message().await.is_err(),
            "{}",
            forbidden.as_str_name()
        );
        assert!(
            matches!(device.await.unwrap(), Err(LinkError::Unexpected)),
            "{}",
            forbidden.as_str_name()
        );
        assert!(person.asked().is_empty());
    }
}

/// A trusted device that does not know linked browsers says so in its hello.
#[tokio::test(start_paused = true)]
async fn a_device_without_support_is_told_apart() {
    let (near, mut far) = sessions().await;
    let hello = proto::SessionHello {
        session_version: 1,
        device_id: far.local_device_id().as_bytes().to_vec(),
        ..Default::default()
    };
    far.send_message(proto::MessageType::SessionHello, &hello)
        .await
        .unwrap();
    assert!(matches!(
        Browser::open(near, "Browser").await,
        Err(LinkError::Unsupported)
    ));
}
