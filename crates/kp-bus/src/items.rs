//! `Items` (levels 2 and 3) and `Approvals` (level 1).

use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use kryptopass_process::desktop_entry::XdgApps;
use kryptopass_process::program::identify_program;
use kryptopass_process::{Procfs, exe_basename};
use zbus::message::Header;
use zbus::object_server::SignalEmitter;

use crate::caller::Caller;
use crate::policy::{MAX_PENDING, Pending, now, record_delivery};
use crate::{
    Action, Answer, Approval, Error, Icon, Item, MAX_SEARCH_RESULTS, SearchOptions, Shared,
};

/// How long a caller waits for the user before it is denied.
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_QUERY_CHARS: usize = 256;

pub(crate) struct Items {
    pub(crate) shared: Arc<Shared>,
}

#[zbus::interface(name = "org.kryptopass.Vault.Items")]
impl Items {
    /// Level 2. Best matches first.
    async fn search(
        &self,
        query: String,
        mut options: SearchOptions,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Vec<Item>, Error> {
        if query.chars().count() > MAX_QUERY_CHARS || query.chars().any(char::is_control) {
            return Err(Error::InvalidArgument("query".into()));
        }
        let caller = self.shared.allow_read(connection, &header).await?;
        let vault = self.shared.vault.clone();
        options.limit = options.limit.clamp(1, MAX_SEARCH_RESULTS);
        let (items, options) =
            blocking::unblock(move || vault.search(&query, &options).map(|items| (items, options)))
                .await?;
        self.shared.still_unlocked()?;
        tracing::info!(phase = "bus", program = %caller.program().display(), results = items.len(), ?options, "bus search");
        Ok(items)
    }

    /// Level 2.
    async fn get(
        &self,
        id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Item, Error> {
        check_item_id(&id)?;
        self.shared.allow_read(connection, &header).await?;
        let vault = self.shared.vault.clone();
        let item = blocking::unblock(move || vault.get(&id)).await?;
        self.shared.still_unlocked()?;
        Ok(item)
    }

    /// Level 2.
    async fn icon(
        &self,
        id: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<Icon, Error> {
        check_item_id(&id)?;
        self.shared.allow_read(connection, &header).await?;
        let vault = self.shared.vault.clone();
        let icon = blocking::unblock(move || vault.icon(&id)).await?;
        self.shared.still_unlocked()?;
        Ok(icon)
    }

    /// Level 3: the owner copies the value and clears it on its own timer.
    async fn copy(
        &self,
        id: String,
        field: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<(), Error> {
        let (caller, value) = self
            .shared
            .reveal(connection, &header, &id, &field, Delivery::Copy)
            .await?;
        self.shared.host.copy_secret(value);
        record_delivery(caller.program(), &field, "copy");
        Ok(())
    }

    /// Level 1: seconds a copied value stays on the clipboard; 0 if the
    /// owner does not clear it.
    fn clipboard_seconds(&self) -> u32 {
        self.shared.host.clipboard_seconds()
    }

    /// Level 3: the value comes through a pipe, never inside the message.
    async fn read(
        &self,
        id: String,
        field: String,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> Result<zbus::zvariant::OwnedFd, Error> {
        let (caller, value) = self
            .shared
            .reveal(connection, &header, &id, &field, Delivery::Read)
            .await?;
        let (mut writer, reader) =
            std::os::unix::net::UnixStream::pair().map_err(|_| Error::Busy("pipe".into()))?;
        {
            use std::io::Write;
            writer
                .write_all(value.as_bytes())
                .map_err(|_| Error::Busy("pipe".into()))?;
        }
        drop(writer);
        record_delivery(caller.program(), &field, "read");
        Ok(OwnedFd::from(reader).into())
    }
}

/// How a secret leaves the vault.
#[derive(Clone, Copy)]
enum Delivery {
    /// The owner puts it on the clipboard.
    Copy,
    /// The caller receives it.
    Read,
}

pub(crate) struct Approvals {
    pub(crate) shared: Arc<Shared>,
}

#[zbus::interface(name = "org.kryptopass.Vault.Approvals")]
impl Approvals {
    /// Level 1.
    fn pending(&self) -> Vec<Approval> {
        let policy = self.shared.policy();
        policy
            .pending
            .values()
            .map(|pending| pending.approval.clone())
            .collect()
    }

    /// Level 0: opens the request in the owner's window. There is no
    /// `Approve`: only the owner's window answers.
    fn show(&self, id: String) -> Result<(), Error> {
        if !self.shared.policy().pending.contains_key(&id) {
            return Err(Error::NotFound("approval".into()));
        }
        self.shared.dispatch(Action::ShowApproval(id));
        Ok(())
    }

    #[zbus(signal)]
    pub(crate) async fn changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

impl Shared {
    /// Asked again after every read: one that ends once locked must not leave.
    fn still_unlocked(&self) -> Result<(), Error> {
        if self.is_locked() {
            return Err(Error::Locked("vault".into()));
        }
        Ok(())
    }

    /// Level 2: the vault is open and the program is trusted, or allowed
    /// once by the user.
    async fn allow_read(
        &self,
        connection: &zbus::Connection,
        header: &Header<'_>,
    ) -> Result<Caller, Error> {
        self.still_unlocked()?;
        let caller = Caller::of(connection, header).await?;
        if self.policy().may_read(caller.program()) {
            return Ok(caller);
        }
        match self.ask("read", &caller, "", "").await? {
            Answer::AllowReader => {
                self.policy().allow_reader(caller.program());
                self.dispatch(Action::GrantsChanged);
                Ok(caller)
            }
            _ => Err(Error::Denied("read".into())),
        }
    }

    /// Level 3: level 2, then a grant for this item or program; asks if
    /// there is none. Returns the value only to the same live caller.
    async fn reveal(
        &self,
        connection: &zbus::Connection,
        header: &Header<'_>,
        id: &str,
        field: &str,
        delivery: Delivery,
    ) -> Result<(Caller, zeroize::Zeroizing<String>), Error> {
        check_item_id(id)?;
        if !matches!(field, "password" | "username" | "totp") {
            return Err(Error::InvalidArgument("field".into()));
        }
        let caller = self.allow_read(connection, header).await?;
        let vault = self.vault.clone();
        let item_id = id.to_owned();
        let item = blocking::unblock(move || vault.get(&item_id)).await?;
        if !item.fields.iter().any(|known| known == field) {
            return Err(Error::NotFound("field".into()));
        }
        let allowed = match delivery {
            Delivery::Copy => self.policy().may_copy(caller.program(), id),
            Delivery::Read => self.policy().may_reveal(caller.program(), id),
        };
        if !allowed {
            match self.ask("secret", &caller, &item.title, field).await? {
                Answer::AllowItem => {
                    self.policy().allow_item(caller.program(), id, &item.title);
                    self.dispatch(Action::GrantsChanged);
                }
                Answer::AllowProgram => {
                    {
                        let mut policy = self.policy();
                        if !policy.allow_program(caller.program()) {
                            policy.allow_item(caller.program(), id, &item.title);
                        }
                    }
                    self.dispatch(Action::GrantsChanged);
                }
                _ => return Err(Error::Denied("secret".into())),
            }
        }
        self.still_unlocked()?;
        if !caller.still_same(connection).await {
            tracing::warn!(phase = "bus", reason = "caller_changed", "secret withheld");
            return Err(Error::Denied("caller".into()));
        }
        let vault = self.vault.clone();
        let (item_id, field_name) = (id.to_owned(), field.to_owned());
        let value = blocking::unblock(move || vault.secret(&item_id, &field_name)).await?;
        self.still_unlocked()?;
        Ok((caller, value))
    }

    /// Waits for the user's answer in the owner's window; denied after
    /// [`APPROVAL_TIMEOUT`] or when the vault locks.
    async fn ask(
        &self,
        kind: &str,
        caller: &Caller,
        item: &str,
        field: &str,
    ) -> Result<Answer, Error> {
        let (reply, answer) = async_channel::bounded(1);
        let (program_name, program_own) = match self.own_program_name(caller.program()) {
            Some(name) => (name.to_owned(), true),
            None => (
                external_program_name(caller.pid(), caller.program()).await,
                false,
            ),
        };
        let id = {
            let mut policy = self.policy();
            if policy.pending.len() >= MAX_PENDING {
                return Err(Error::Busy("approvals".into()));
            }
            let id = policy.next_id();
            let approval = Approval {
                id: id.clone(),
                kind: kind.to_owned(),
                program: caller.program().to_string_lossy().into_owned(),
                program_name,
                program_own,
                item: item.to_owned(),
                field: field.to_owned(),
                since: now(),
            };
            policy
                .pending
                .insert(id.clone(), Pending { approval, reply });
            id
        };
        tracing::info!(phase = "bus", id, kind, program = %caller.program().display(), "approval requested");
        self.approvals_changed().await;
        let answer = futures_lite::future::or(
            async { answer.recv().await.unwrap_or(Answer::Deny) },
            async {
                async_io::Timer::after(APPROVAL_TIMEOUT).await;
                Answer::Deny
            },
        )
        .await;
        // Still listed only after a timeout; the owner removes what it answers.
        let timed_out = self.policy().pending.remove(&id).is_some();
        if timed_out {
            tracing::info!(phase = "bus", id, "approval timed out");
            self.approvals_changed().await;
        }
        Ok(answer)
    }
}

/// A readable name for a program that is not one of KryptoPass's helpers:
/// its desktop entry name or another identity from `kp-process`, falling back
/// to its executable's file name.
async fn external_program_name(pid: u32, program: &std::path::Path) -> String {
    let fallback = program.to_path_buf();
    blocking::unblock(move || {
        let catalog = XdgApps::from_env();
        identify_program(&Procfs, &catalog, pid)
            .map(|identity| identity.display_name)
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| exe_basename(&fallback))
    })
    .await
}

fn check_item_id(id: &str) -> Result<(), Error> {
    let valid = id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        });
    if valid {
        Ok(())
    } else {
        Err(Error::InvalidArgument("id".into()))
    }
}
