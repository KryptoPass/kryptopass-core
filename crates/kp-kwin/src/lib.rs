//! Where another program's window is.
//!
//! Wayland does not tell an application where any window is, not even its own.
//! KWin does, through its scripting interface: a short script reads the
//! geometry and calls back once. Without KWin, or if it is slow, there is no
//! answer and the caller must do without.

#![forbid(unsafe_code)]

use std::io::Write;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::time::Duration;

use serde::Deserialize;
use zbus::blocking::{Connection, connection};

const KWIN: &str = "org.kde.KWin";
const SCRIPTING: &str = "org.kde.kwin.Scripting";
const REPLY_PATH: &str = "/org/kryptopass/WindowQuery";
/// Someone is waiting to see the result.
const PATIENCE: Duration = Duration::from_millis(400);

/// In logical pixels of the whole desktop.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
pub struct Rect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
pub struct WindowPlace {
    /// The window without the title bar KWin may add.
    pub content: Rect,
    /// The screen it is on.
    pub screen: Rect,
}

/// Receives the script's only call. The name of the method and the query
/// identify it; nothing else is trusted from it but numbers.
struct Reply {
    query: String,
    found: SyncSender<Option<WindowPlace>>,
}

#[zbus::interface(name = "org.kryptopass.WindowQuery")]
impl Reply {
    fn found(&self, query: String, place: String) {
        if query == self.query {
            let _ = self.found.try_send(serde_json::from_str(&place).ok());
        }
    }
}

/// The topmost window of process `pid`. Blocks for a moment.
pub fn window_of(pid: u32) -> Option<WindowPlace> {
    let query = uuid::Uuid::new_v4().simple().to_string();
    let (sender, answer) = sync_channel(1);
    let connection = connection::Builder::session()
        .ok()?
        .serve_at(
            REPLY_PATH,
            Reply {
                query: query.clone(),
                found: sender,
            },
        )
        .ok()?
        .build()
        .ok()?;
    let address = connection.unique_name()?.to_string();

    let mut file = tempfile::Builder::new()
        .prefix("kryptopass-")
        .suffix(".js")
        .tempfile()
        .ok()?;
    file.write_all(script(pid, &address, &query).as_bytes())
        .ok()?;
    let name = format!("kryptopass-{query}");
    let place = run(&connection, file.path().to_str()?, &name)
        .and_then(|()| answer.recv_timeout(PATIENCE).ok().flatten());
    let _ = connection.call_method(
        Some(KWIN),
        "/Scripting",
        Some(SCRIPTING),
        "unloadScript",
        &(name,),
    );
    place.filter(|place| {
        [place.content, place.screen]
            .iter()
            .all(|rect| rect.width >= 1.0 && rect.height >= 1.0)
    })
}

fn run(connection: &Connection, path: &str, name: &str) -> Option<()> {
    let reply = connection
        .call_method(
            Some(KWIN),
            "/Scripting",
            Some(SCRIPTING),
            "loadScript",
            &(path, name),
        )
        .ok()?;
    let id: i32 = reply.body().deserialize().ok()?;
    if id < 0 {
        return None;
    }
    connection
        .call_method(
            Some(KWIN),
            format!("/Scripting/Script{id}"),
            Some("org.kde.kwin.Script"),
            "run",
            &(),
        )
        .ok()
        .map(|_| ())
}

/// `address` and `query` are made here, so nothing in it needs escaping.
fn script(pid: u32, address: &str, query: &str) -> String {
    format!(
        r#"const rect = (r) => ({{ x: r.x, y: r.y, width: r.width, height: r.height }});
const all = workspace.stackingOrder.filter((w) => w.pid === {pid} && w.normalWindow && !w.minimized);
const found = all.find((w) => w.active) || all[all.length - 1];
callDBus("{address}", "{REPLY_PATH}", "org.kryptopass.WindowQuery", "Found", "{query}",
    found ? JSON.stringify({{ content: rect(found.clientGeometry), screen: rect(found.output.geometry) }}) : "");
"#
    )
}
