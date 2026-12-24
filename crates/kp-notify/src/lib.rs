//! Desktop notifications whose buttons answer a question.
//!
//! Talks to `org.freedesktop.Notifications` directly, to control every hint:
//! these notifications may name a site and an account, so the server is asked
//! not to keep them in its history. Texts come translated from the caller.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_lite::StreamExt;
use zbus::message::Type;
use zbus::zvariant::Value;
use zbus::{MatchRule, MessageStream};

const NAME: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
/// How long the server shows it, unless the notice says otherwise.
const SHOWN: Duration = Duration::from_secs(20);
/// Some servers never say that a notification expired, for example while they
/// are silenced: stop waiting this much later on our own.
const PATIENCE: Duration = Duration::from_secs(5);

/// What to show. Buttons are `(key, label)`; the key comes back when pressed.
#[derive(Debug, Clone, Default)]
pub struct Notice {
    pub title: String,
    /// Plain text: it is escaped for servers that read markup.
    pub body: String,
    pub buttons: Vec<(String, String)>,
    pub shown: Option<Duration>,
}

/// Shows notifications in the name of one application.
pub struct Notifier {
    connection: zbus::blocking::Connection,
    app_name: String,
    /// Desktop entry, also its icon name.
    app_id: String,
    shown: Mutex<Vec<u32>>,
}

impl Notifier {
    pub fn connect(app_name: &str, app_id: &str) -> zbus::Result<Self> {
        Ok(Self {
            connection: zbus::blocking::Connection::session()?,
            app_name: app_name.to_owned(),
            app_id: app_id.to_owned(),
            shown: Mutex::default(),
        })
    }

    /// Shows it and blocks until a button is pressed; `None` if it is
    /// dismissed, expires or [`Notifier::close_all`] removes it.
    pub fn ask(&self, notice: &Notice) -> zbus::Result<Option<String>> {
        zbus::block_on(self.show_and_wait(notice))
    }

    /// Removes every notification that is still waiting.
    pub fn close_all(&self) {
        let shown = std::mem::take(&mut *self.shown());
        for id in shown {
            zbus::block_on(self.close(id));
        }
    }

    async fn show_and_wait(&self, notice: &Notice) -> zbus::Result<Option<String>> {
        // Subscribed before showing it, so a quick click is not lost.
        let rule = MatchRule::builder()
            .msg_type(Type::Signal)
            .sender(NAME)?
            .interface(NAME)?
            .path(PATH)?
            .build();
        let signals = MessageStream::for_match_rule(rule, self.connection.inner(), None).await?;
        let id = self.show(notice).await?;
        self.shown().push(id);
        let answer = futures_lite::future::or(wait(signals, id), async {
            async_io::Timer::after(notice.shown.unwrap_or(SHOWN) + PATIENCE).await;
            Ok(None)
        })
        .await;
        self.shown().retain(|shown| *shown != id);
        // A button does not always dismiss it.
        self.close(id).await;
        answer
    }

    async fn show(&self, notice: &Notice) -> zbus::Result<u32> {
        let actions: Vec<&str> = notice
            .buttons
            .iter()
            .flat_map(|(key, label)| [key.as_str(), label.as_str()])
            .collect();
        let hints = HashMap::from([
            ("desktop-entry", Value::from(self.app_id.as_str())),
            ("transient", Value::from(true)),
            // It answers something the user has just done.
            ("x-kde-user-action-feedback", Value::from(true)),
        ]);
        let reply = self
            .connection
            .inner()
            .call_method(
                Some(NAME),
                PATH,
                Some(NAME),
                "Notify",
                &(
                    self.app_name.as_str(),
                    0_u32,
                    self.app_id.as_str(),
                    notice.title.as_str(),
                    escape(&notice.body),
                    actions,
                    hints,
                    i32::try_from(notice.shown.unwrap_or(SHOWN).as_millis()).unwrap_or(i32::MAX),
                ),
            )
            .await?;
        reply.body().deserialize()
    }

    async fn close(&self, id: u32) {
        // Already gone is fine.
        let _ = self
            .connection
            .inner()
            .call_method(Some(NAME), PATH, Some(NAME), "CloseNotification", &(id,))
            .await;
    }

    fn shown(&self) -> MutexGuard<'_, Vec<u32>> {
        self.shown.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

async fn wait(mut signals: MessageStream, id: u32) -> zbus::Result<Option<String>> {
    while let Some(message) = signals.next().await {
        let message = message?;
        let header = message.header();
        match header.member().map(|member| member.as_str()) {
            Some("ActionInvoked") => {
                let (pressed, key): (u32, String) = message.body().deserialize()?;
                if pressed == id {
                    return Ok(Some(key));
                }
            }
            Some("NotificationClosed") => {
                let (closed, _reason): (u32, u32) = message.body().deserialize()?;
                if closed == id {
                    return Ok(None);
                }
            }
            _ => {}
        }
    }
    Ok(None)
}
