//! Who is calling: the bus gives the sender's PID, `/proc` gives its
//! executable. What the caller says about itself is never used.

use std::path::Path;

use kryptopass_process::{
    Identity, ProcSource, Procfs, effective_uid, identify, is_still, runs_what_it_shows,
    status_ppid,
};
use zbus::message::Header;
use zbus::names::{BusName, OwnedUniqueName};

use crate::Error;

pub(crate) struct Caller {
    identity: Identity,
    sender: OwnedUniqueName,
}

impl Caller {
    pub(crate) async fn of(
        connection: &zbus::Connection,
        header: &Header<'_>,
    ) -> Result<Self, Error> {
        let sender: OwnedUniqueName = header
            .sender()
            .ok_or_else(|| Error::Denied("caller".into()))?
            .to_owned()
            .into();
        let pid = pid_of(connection, &sender).await?;
        let identity = identify(&Procfs, pid).ok_or_else(|| {
            tracing::warn!(
                phase = "bus",
                pid,
                reason = "unidentified",
                "caller refused"
            );
            Error::Denied("caller".into())
        })?;
        if identity.uid != effective_uid() {
            tracing::warn!(phase = "bus", pid, reason = "other_user", "caller refused");
            return Err(Error::Denied("caller".into()));
        }
        if !runs_what_it_shows(&Procfs, &identity) {
            tracing::warn!(phase = "bus", pid, reason = "false_path", program = %identity.exe.display(), "caller refused");
            return Err(Error::Denied("caller".into()));
        }
        Ok(Self { identity, sender })
    }

    pub(crate) fn program(&self) -> &Path {
        &self.identity.exe
    }

    pub(crate) fn pid(&self) -> u32 {
        self.identity.pid
    }

    /// The process that started the caller, if it belongs to the same user.
    pub(crate) fn parent(&self) -> Option<Identity> {
        let status = Procfs.read_status(self.identity.pid).ok()?;
        let parent = identify(&Procfs, status_ppid(&status)?)?;
        (parent.uid == self.identity.uid
            && runs_what_it_shows(&Procfs, &parent)
            && is_still(&Procfs, &self.identity))
        .then_some(parent)
    }

    /// Before handing anything over: the same connection still belongs to the
    /// same process, so a recycled PID cannot receive it.
    pub(crate) async fn still_same(&self, connection: &zbus::Connection) -> bool {
        pid_of(connection, &self.sender).await.ok() == Some(self.identity.pid)
            && is_still(&Procfs, &self.identity)
    }
}

async fn pid_of(connection: &zbus::Connection, sender: &OwnedUniqueName) -> Result<u32, Error> {
    let proxy = zbus::fdo::DBusProxy::new(connection).await?;
    proxy
        .get_connection_unix_process_id(BusName::Unique(sender.as_ref()))
        .await
        .map_err(|_| Error::Denied("caller".into()))
}
