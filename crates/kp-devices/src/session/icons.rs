//! Icons over a connected session: asking when it starts and when the vault
//! lacks some, answering the peer, and cutting the messages into pieces.

use kryptopass_protocol::{MAX_FRAGMENT_SIZE, MAX_ICONS_PARTS};
use tokio::task::JoinSet;

use super::*;
use crate::icons::{IconExchange, SealedIcons};

/// Largest message that fits in its pieces.
const MAX_MESSAGE: usize = MAX_FRAGMENT_SIZE * MAX_ICONS_PARTS as usize;

pub(super) struct IconLink {
    exchange: Arc<dyn IconExchange>,
    /// The keys this session syncs. Nothing of another key is sent or taken.
    keys: Vec<Fingerprint>,
    asks: watch::Receiver<u64>,
    /// Encrypting and decrypting, apart from the session.
    work: JoinSet<Vec<Outgoing>>,
    outbox: VecDeque<Outgoing>,
    incoming: Option<Incoming>,
}

pub(super) struct Outgoing {
    kind: proto::IconsKind,
    icons: SealedIcons,
    sent: usize,
}

struct Incoming {
    kind: proto::IconsKind,
    key: Fingerprint,
    next: u32,
    count: u32,
    message: Vec<u8>,
}

pub(super) enum IconEvent {
    Ask,
    Worked(Vec<Outgoing>),
    Send,
}

impl IconLink {
    /// Asks at once for what is lacking.
    pub(super) fn new(exchange: Arc<dyn IconExchange>, keys: Vec<Fingerprint>) -> Self {
        let asks = exchange.asks();
        let mut link = Self {
            exchange,
            keys,
            asks,
            work: JoinSet::new(),
            outbox: VecDeque::new(),
            incoming: None,
        };
        link.ask();
        link
    }

    /// Without a peer that exchanges icons, there is never anything to do.
    pub(super) async fn next(link: &mut Option<Self>) -> IconEvent {
        let Some(link) = link else {
            return std::future::pending().await;
        };
        // Nobody will ask again, but what was asked goes on.
        let mut silent = link.asks.has_changed().is_err();
        loop {
            tokio::select! {
                changed = link.asks.changed(), if !silent => match changed {
                    Ok(()) => return IconEvent::Ask,
                    Err(_) => silent = true,
                },
                Some(done) = link.work.join_next() => match done {
                    Ok(messages) => return IconEvent::Worked(messages),
                    Err(error) => tracing::error!(panic = error.is_panic(), "an icon exchange failed"),
                },
                () = std::future::ready(()), if !link.outbox.is_empty() => return IconEvent::Send,
                else => return std::future::pending().await,
            }
        }
    }

    fn ask(&mut self) {
        self.asks.mark_unchanged();
        let request = self.exchange.request();
        self.work.spawn(async move {
            let requests = request.await;
            requests
                .into_iter()
                .map(|icons| Outgoing::new(proto::IconsKind::Request, icons))
                .collect()
        });
    }

    fn queue(&mut self, messages: Vec<Outgoing>) {
        for message in messages {
            if !self.keys.contains(&message.icons.key) {
                continue;
            }
            if message.icons.message.len() > MAX_MESSAGE {
                tracing::warn!("too many icons to send at once; the peer gets none");
                continue;
            }
            tracing::debug!(
                kind = message.kind.as_str_name(),
                bytes = message.icons.message.len(),
                "icons to send"
            );
            self.outbox.push_back(message);
        }
    }

    /// The next piece of what waits to be sent.
    fn next_part(&mut self) -> Option<proto::IconsPart> {
        let message = self.outbox.front_mut()?;
        let bytes = &message.icons.message;
        let count = bytes.len().div_ceil(MAX_FRAGMENT_SIZE);
        let end = bytes.len().min(message.sent + MAX_FRAGMENT_SIZE);
        let part = proto::IconsPart {
            kind: message.kind as i32,
            key: message.icons.key.as_bytes().to_vec(),
            part_index: (message.sent / MAX_FRAGMENT_SIZE) as u32,
            part_count: count as u32,
            data: bytes[message.sent..end].to_vec(),
        };
        message.sent = end;
        if end == bytes.len() {
            self.outbox.pop_front();
        }
        Some(part)
    }

    /// Joins a piece. A piece out of its place is an error of the peer.
    fn take(&mut self, part: proto::IconsPart) -> Result<(), SessionFailure> {
        let kind = part.kind();
        let key = Fingerprint::new(part.key).map_err(|_| SessionFailure::Protocol)?;
        if part.part_index == 0 && self.incoming.is_none() {
            self.incoming = Some(Incoming {
                kind,
                key: key.clone(),
                next: 0,
                count: part.part_count,
                message: Vec::new(),
            });
        }
        let Some(incoming) = self.incoming.as_mut().filter(|incoming| {
            incoming.kind == kind
                && incoming.key == key
                && incoming.next == part.part_index
                && incoming.count == part.part_count
        }) else {
            return Err(SessionFailure::Protocol);
        };
        incoming.next += 1;
        // A key that is not of this session is read to its end and dropped.
        let wanted = self.keys.contains(&key);
        if wanted {
            incoming.message.extend_from_slice(&part.data);
        }
        if incoming.next < incoming.count {
            return Ok(());
        }
        if let (true, Some(whole)) = (wanted, self.incoming.take()) {
            self.receive(whole);
        }
        self.incoming = None;
        Ok(())
    }

    fn receive(&mut self, whole: Incoming) {
        let icons = SealedIcons {
            key: whole.key,
            message: whole.message,
        };
        tracing::debug!(
            kind = whole.kind.as_str_name(),
            bytes = icons.message.len(),
            "icons received"
        );
        if whole.kind == proto::IconsKind::Answer {
            let accept = self.exchange.accept(icons);
            self.work.spawn(async move {
                accept.await;
                Vec::new()
            });
        } else {
            let answer = self.exchange.answer(icons);
            self.work.spawn(async move {
                let answer = answer.await;
                answer
                    .into_iter()
                    .map(|icons| Outgoing::new(proto::IconsKind::Answer, icons))
                    .collect()
            });
        }
    }
}

impl Outgoing {
    fn new(kind: proto::IconsKind, icons: SealedIcons) -> Self {
        Self {
            kind,
            icons,
            sent: 0,
        }
    }
}

impl<T: PeerTransport> Connected<'_, T> {
    pub(super) async fn on_icon_event(&mut self, event: IconEvent) -> Step {
        let Some(link) = self.icons.as_mut() else {
            return Ok(());
        };
        match event {
            IconEvent::Ask => link.ask(),
            IconEvent::Worked(messages) => link.queue(messages),
            IconEvent::Send => {
                if let Some(part) = link.next_part() {
                    send_control_bounded(&mut *self.session, proto::MessageType::IconsPart, &part)
                        .await
                        .map_err(failed)?;
                }
            }
        }
        Ok(())
    }

    /// Only a peer that advertised the exchange may send icons.
    pub(super) fn on_icons_part(&mut self, part: proto::IconsPart) -> Step {
        self.icons
            .as_mut()
            .ok_or(SessionFailure::Protocol)
            .and_then(|link| link.take(part))
            .map_err(failed)
    }
}
