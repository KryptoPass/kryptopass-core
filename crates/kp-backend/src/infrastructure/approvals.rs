//! Bridges `kryptopass-pinentry` to the paired phone
//! (`docs/aprobacion-desde-telefono.md`).
//!
//! No UI and no vault: the pinentry shows the local dialog itself, and this
//! forwards the prompt when a phone connects before the prompt expires. This
//! works while the vault is locked and keeps a vault unlock (which goes through
//! gpg-agent and the pinentry) from waiting on itself.

use kryptopass_i18n::Message;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use kryptopass_approval::caller::{CallerAction, CallerContext, RiskLevel, inspect_owner};
use kryptopass_approval::{Decision, Kind, Request};
use kryptopass_devices::approvals::{
    self, ApprovalAction, ApprovalAnswer, ApprovalAsk, ApprovalKind, ApprovalRisk,
};
use zeroize::Zeroizing;

/// Shorter than the pinentry's own wait, so the phone's notification is gone
/// before the pinentry gives up on it.
const PHONE_TIMEOUT: Duration = Duration::from_secs(55);
/// How often to check that the pinentry is still waiting.
const POLL: Duration = Duration::from_millis(200);
/// Random bytes in one `PINENTRY_USER_DATA` nonce.
const TOKEN_BYTES: usize = 32;
/// A token that was never used is revoked after this long.
const TOKEN_TTL: Duration = Duration::from_secs(15);
/// Concurrent operations that may still be waiting for a prompt.
const MAX_PENDING_TOKENS: usize = 4;

/// The operation a nonce was issued for. The label is derived from it, so a
/// caller cannot invent a trusted name.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Operation {
    UnlockVault,
}

impl Operation {
    fn label(self) -> Message {
        match self {
            Self::UnlockVault => kryptopass_approval::TRUSTED_UNLOCK,
        }
    }
}

/// A one-shot nonce tied to the keygrips of an operation this app started.
struct PendingToken {
    value: Zeroizing<String>,
    keygrips: Vec<String>,
    operation: Operation,
    expires: Instant,
}

static PENDING_TOKENS: OnceLock<Mutex<Vec<PendingToken>>> = OnceLock::new();

fn pending_tokens() -> &'static Mutex<Vec<PendingToken>> {
    PENDING_TOKENS.get_or_init(|| Mutex::new(Vec::new()))
}

/// Registers a nonce and returns a guard that revokes it when the operation
/// ends. The nonce is placed in the `gpg` environment as
/// `PINENTRY_USER_DATA`; gpg-agent forwards it to the pinentry.
///
/// What a nonce can and cannot do: it only changes the label shown to the
/// person ("KryptoPass wants to unlock your vault" instead of the inspected
/// process). It never approves, never supplies a passphrase and never skips
/// the phone or the local dialog. Another process of the same user can read
/// it from `/proc/<gpg pid>/environ`; with it, that process gains at most the
/// KryptoPass label, once, for the vault keygrips, within [`TOKEN_TTL`] and
/// only if it asks before the real `gpg` does. Processes of the same user are
/// outside the threat model of the label, as they are for gpg-agent itself.
pub(crate) fn begin_token(keygrips: Vec<String>, operation: Operation) -> Option<TokenGuard> {
    if keygrips.is_empty() {
        return None;
    }
    let mut bytes = [0_u8; TOKEN_BYTES];
    getrandom::fill(&mut bytes).ok()?;
    let value = Zeroizing::new(hex(&bytes));
    let now = Instant::now();
    let mut tokens = pending_tokens()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    tokens.retain(|token| token.expires > now);
    if tokens.len() >= MAX_PENDING_TOKENS {
        tokens.remove(0);
    }
    tokens.push(PendingToken {
        value: value.clone(),
        keygrips,
        operation,
        expires: now + TOKEN_TTL,
    });
    Some(TokenGuard { value })
}

/// Holds the nonce for the lifetime of one operation.
pub(crate) struct TokenGuard {
    value: Zeroizing<String>,
}

impl TokenGuard {
    pub(crate) fn value(&self) -> &str {
        &self.value
    }
}

impl Drop for TokenGuard {
    fn drop(&mut self) {
        let mut tokens = pending_tokens()
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        tokens.retain(|token| !constant_time_eq(token.value.as_bytes(), self.value.as_bytes()));
    }
}

/// The label to show when `user_data` matches an in-flight token for `key`,
/// consuming it. Returns `None` for a missing, expired, mismatched or reused
/// token, which keeps the caller as the inspected process instead.
fn take_token(user_data: Option<&str>, key: Option<&str>) -> Option<Message> {
    let user_data = user_data.filter(|value| !value.is_empty())?;
    let keygrip = key.and_then(keygrip_of)?;
    let now = Instant::now();
    let mut tokens = pending_tokens()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    tokens.retain(|token| token.expires > now);
    let index = tokens.iter().position(|token| {
        constant_time_eq(token.value.as_bytes(), user_data.as_bytes())
            && token
                .keygrips
                .iter()
                .any(|grip| grip.eq_ignore_ascii_case(keygrip))
    })?;
    Some(tokens.remove(index).operation.label())
}

/// Like [`take_token`] but does not consume the nonce, for the pinentry's
/// local-dialog identification before it sends the real approval request.
fn peek_token(user_data: Option<&str>, key: Option<&str>) -> bool {
    let Some(user_data) = user_data.filter(|value| !value.is_empty()) else {
        return false;
    };
    let Some(keygrip) = key.and_then(keygrip_of) else {
        return false;
    };
    let now = Instant::now();
    let mut tokens = pending_tokens()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    tokens.retain(|token| token.expires > now);
    tokens.iter().any(|token| {
        constant_time_eq(token.value.as_bytes(), user_data.as_bytes())
            && token
                .keygrips
                .iter()
                .any(|grip| grip.eq_ignore_ascii_case(keygrip))
    })
}

fn keygrip_of(key: &str) -> Option<&str> {
    // Only OpenPGP (`n/`) keygrips can match an unlock token; an SSH keygrip
    // (`s/`) belongs to a different approval flow and never unlocks the vault.
    let grip = key.strip_prefix("n/")?;
    (grip.len() == 40 && grip.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(grip)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in left.iter().zip(right) {
        difference |= left ^ right;
    }
    difference == 0
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(DIGITS[(byte >> 4) as usize] as char);
        text.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    text
}

/// Starts listening; the returned server stops when dropped.
pub fn start() -> Option<kryptopass_approval::Server> {
    match kryptopass_approval::start(Arc::new(handle)) {
        Ok(server) => {
            tracing::info!("Approvals: listening for kryptopass-pinentry");
            Some(server)
        }
        Err(error) => {
            tracing::warn!(%error, "Approvals: could not listen; the pinentry will use its own dialog");
            None
        }
    }
}

fn handle(request: Request, waiting: &dyn Fn() -> bool) -> Decision {
    if request.kind == Kind::Entered {
        if let Some(keygrip) = request.key.as_deref().and_then(keygrip_of) {
            crate::key_times::typed(keygrip);
        }
        return Decision::Approved;
    }
    // Inspect the caller once and reuse it for both the log line and the ask.
    let context = request.owner.as_deref().and_then(inspect_owner);
    // A verified nonce means KryptoPass itself launched this `gpg`. Identify
    // only peeks at it; a retry is answered locally and must not burn it.
    let trusted_label: Option<Message> = if request.kind == Kind::Identify {
        peek_token(request.user_data.as_deref(), request.key.as_deref())
            .then_some(kryptopass_approval::TRUSTED_UNLOCK)
    } else if request.retry {
        None
    } else {
        take_token(request.user_data.as_deref(), request.key.as_deref())
    };
    let trusted = trusted_label.is_some();
    tracing::info!(
        kind = ?request.kind,
        key = request.key.as_deref().unwrap_or("-"),
        owner = request.owner.as_deref().unwrap_or("-"),
        retry = request.retry,
        trusted,
        actor = context.as_ref().map(|c| c.actor.as_str()).unwrap_or("-"),
        action = ?context.as_ref().map(|c| c.action),
        risk = ?context.as_ref().map(|c| c.risk),
        target = context.as_ref().and_then(|c| c.target.as_deref()).unwrap_or("-"),
        "Approvals: request from the pinentry"
    );
    if request.kind == Kind::Identify {
        return if trusted {
            Decision::Approved
        } else {
            Decision::Denied
        };
    }
    if request.retry {
        tracing::info!("Approvals: a retry is always answered locally");
        return Decision::Unavailable;
    }
    // The pinentry already refuses these; whoever else connects gets the same.
    if request.kind == Kind::Passphrase && !request.key.as_deref().is_some_and(is_keygrip) {
        tracing::info!("Approvals: a passphrase without a keygrip is never asked remotely");
        return Decision::Unavailable;
    }
    let mut ask = build_ask(&request, context, trusted_label);
    let deadline = Instant::now() + PHONE_TIMEOUT;
    let mut pending: Option<approvals::PendingApproval> = None;
    let mut peer = None;
    tracing::info!("Approvals: waiting for a phone connection or answer");
    loop {
        if !waiting() {
            tracing::info!("Approvals: answered locally first; withdrawing from the phone");
            return Decision::Unavailable;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.as_millis() == 0 {
            tracing::info!("Approvals: the phone did not answer in time");
            return Decision::Unavailable;
        }
        if pending.is_none() {
            // Reconnection gets a fresh session request with only the original
            // time remaining; a request already sent never moves to another phone.
            ask.expires = remaining;
            pending = approvals::ask(ask.clone(), peer);
            if let Some(active) = &pending {
                peer = Some(active.peer());
                tracing::info!(phone = %active.peer(), "Approvals: waiting for the phone");
            }
        }
        let Some(active) = &pending else {
            std::thread::sleep(POLL.min(remaining));
            continue;
        };
        let answer = match active.wait(POLL.min(remaining)) {
            Ok(Some(answer)) => answer,
            Ok(None) => continue,
            Err(_) => {
                pending = None;
                tracing::info!("Approvals: connection lost; waiting for the same phone");
                std::thread::sleep(POLL.min(remaining));
                continue;
            }
        };
        // The local dialog can finish while we are waiting for the phone.
        if !waiting() || Instant::now() >= deadline {
            return Decision::Unavailable;
        }
        return match answer {
            ApprovalAnswer::Approved => {
                tracing::info!("Approvals: approved on the phone");
                Decision::Approved
            }
            ApprovalAnswer::Denied => {
                tracing::info!("Approvals: denied on the phone");
                Decision::Denied
            }
            ApprovalAnswer::Passphrase(secret) => {
                tracing::info!("Approvals: passphrase from the phone");
                Decision::Passphrase(secret)
            }
            ApprovalAnswer::Unavailable => {
                tracing::info!("Approvals: the phone cannot answer");
                Decision::Unavailable
            }
        };
    }
}

/// `n/<keygrip>` or `s/<keygrip>` (SSH): 40 hex digits.
fn is_keygrip(key: &str) -> bool {
    key.strip_prefix("n/")
        .or_else(|| key.strip_prefix("s/"))
        .is_some_and(|grip| grip.len() == 40 && grip.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Caller-derived fields for an [`ApprovalAsk`].
///
/// [`CallerFields::empty`] is a request with no caller context: everything
/// blank and `Unspecified`.
struct CallerFields {
    requester: String,
    action: ApprovalAction,
    risk: ApprovalRisk,
    actor: String,
    target: String,
    process_chain: Vec<String>,
}

impl CallerFields {
    fn empty() -> Self {
        Self {
            requester: String::new(),
            action: ApprovalAction::Unspecified,
            risk: ApprovalRisk::Unspecified,
            actor: String::new(),
            target: String::new(),
            process_chain: Vec::new(),
        }
    }

    fn from_context(context: Option<CallerContext>, trusted: Option<Message>) -> Self {
        let mut fields = match context {
            Some(context) => Self {
                requester: context.message().to_string(),
                action: approval_action(context.action),
                risk: approval_risk(context.risk),
                actor: context.actor,
                target: context.target.unwrap_or_default(),
                process_chain: context.process_chain,
            },
            None => Self::empty(),
        };
        if let Some(label) = trusted {
            fields.requester = label.to_string();
            fields.actor = "KryptoPass".to_owned();
        }
        fields
    }
}

fn approval_action(action: CallerAction) -> ApprovalAction {
    // There is no dedicated wire code for these; they travel as
    // `Unspecified` (0), while `requester` still carries the human summary.
    match action {
        CallerAction::Unknown | CallerAction::GpgGenerateKey | CallerAction::GpgAddSubkey => {
            ApprovalAction::Unspecified
        }
        CallerAction::GitCommitSign => ApprovalAction::GitCommitSign,
        CallerAction::GitTagSign => ApprovalAction::GitTagSign,
        CallerAction::GpgSign => ApprovalAction::GpgSign,
        CallerAction::GpgDecrypt => ApprovalAction::GpgDecrypt,
        CallerAction::GpgEncrypt => ApprovalAction::GpgEncrypt,
        CallerAction::GpgExportSecretKey => ApprovalAction::GpgExportSecretKey,
        CallerAction::GpgDeleteSecretKey => ApprovalAction::GpgDeleteSecretKey,
        CallerAction::GpgChangePassphrase => ApprovalAction::GpgChangePassphrase,
        // The phone protocol has one SSH action; the requester text says which.
        CallerAction::SshAuth | CallerAction::GitPush | CallerAction::GitFetch => {
            ApprovalAction::SshAuth
        }
        CallerAction::RemoteRequest => ApprovalAction::RemoteRequest,
    }
}

fn approval_risk(risk: RiskLevel) -> ApprovalRisk {
    match risk {
        RiskLevel::Normal => ApprovalRisk::Normal,
        RiskLevel::Elevated => ApprovalRisk::Elevated,
        RiskLevel::Critical => ApprovalRisk::Critical,
    }
}

/// Build an `ApprovalAsk` from an already-inspected caller context.
fn build_ask(
    request: &Request,
    context: Option<CallerContext>,
    trusted: Option<Message>,
) -> ApprovalAsk {
    let CallerFields {
        requester,
        action,
        risk,
        actor,
        target,
        process_chain,
    } = CallerFields::from_context(context, trusted);

    ApprovalAsk {
        kind: match request.kind {
            Kind::Confirm => ApprovalKind::Confirm,
            Kind::Passphrase => ApprovalKind::Passphrase,
            // These never reach the phone; handled before this call.
            Kind::Identify | Kind::Entered => ApprovalKind::Confirm,
        },
        key_info: request.key.clone().unwrap_or_default(),
        description: kryptopass_approval::unescape(&request.description),
        requester,
        host_name: host_name(),
        expires: PHONE_TIMEOUT,
        action,
        risk,
        actor,
        target,
        process_chain,
    }
}

fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|name| name.trim().to_owned())
        .unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn grip(byte: char) -> String {
        byte.to_string().repeat(40)
    }

    fn key(grip: &str) -> String {
        format!("n/{grip}")
    }

    #[test]
    fn token_is_bound_to_its_keygrip_and_single_use() {
        let guard = begin_token(vec![grip('a')], Operation::UnlockVault).expect("token");
        let value = guard.value().to_owned();
        assert_eq!(
            take_token(Some(&value), Some(&key(&grip('a')))),
            Some(kryptopass_approval::TRUSTED_UNLOCK)
        );
        assert_eq!(take_token(Some(&value), Some(&key(&grip('a')))), None);
    }

    #[test]
    fn token_does_not_match_another_keygrip() {
        let guard = begin_token(vec![grip('a')], Operation::UnlockVault).expect("token");
        let value = guard.value().to_owned();
        assert_eq!(take_token(Some(&value), Some(&key(&grip('b')))), None);
        assert!(take_token(Some(&value), Some(&key(&grip('a')))).is_some());
    }

    #[test]
    fn identify_peeks_without_consuming() {
        let guard = begin_token(vec![grip('a')], Operation::UnlockVault).expect("token");
        let value = guard.value().to_owned();
        assert!(peek_token(Some(&value), Some(&key(&grip('a')))));
        assert!(peek_token(Some(&value), Some(&key(&grip('a')))));
        assert!(take_token(Some(&value), Some(&key(&grip('a')))).is_some());
    }

    #[test]
    fn token_requires_a_keygrip_and_a_value() {
        let guard = begin_token(vec![grip('a')], Operation::UnlockVault).expect("token");
        let value = guard.value().to_owned();
        assert_eq!(take_token(Some(&value), None), None);
        assert_eq!(take_token(Some(&value), Some("a-fingerprint")), None);
        assert_eq!(take_token(None, Some(&key(&grip('a')))), None);
        assert_eq!(take_token(Some(""), Some(&key(&grip('a')))), None);
        assert_eq!(
            take_token(Some("not-a-token"), Some(&key(&grip('a')))),
            None
        );
    }

    #[test]
    fn ssh_keygrips_do_not_match_an_unlock_token() {
        let guard = begin_token(vec![grip('a')], Operation::UnlockVault).expect("token");
        let value = guard.value().to_owned();
        assert_eq!(
            take_token(Some(&value), Some(&format!("s/{}", grip('a')))),
            None
        );
        assert!(take_token(Some(&value), Some(&key(&grip('a')))).is_some());
    }

    #[test]
    fn a_token_needs_at_least_one_keygrip() {
        assert!(begin_token(Vec::new(), Operation::UnlockVault).is_none());
    }

    #[test]
    fn guard_revokes_an_unused_token() {
        let guard = begin_token(vec![grip('a')], Operation::UnlockVault).expect("token");
        let value = guard.value().to_owned();
        drop(guard);
        assert_eq!(take_token(Some(&value), Some(&key(&grip('a')))), None);
    }

    #[test]
    fn a_trusted_token_replaces_the_inspected_caller() {
        let context = CallerContext {
            actor: "GnuPG".to_owned(),
            program: None,
            action: CallerAction::GpgDecrypt,
            target: Some("project".to_owned()),
            risk: RiskLevel::Elevated,
            process_chain: vec!["gpg".to_owned()],
            pid: 1,
        };
        let trusted = CallerFields::from_context(
            Some(context.clone()),
            Some(kryptopass_approval::TRUSTED_UNLOCK),
        );
        assert_eq!(trusted.requester, "KryptoPass wants to unlock your vault");
        assert_eq!(trusted.actor, "KryptoPass");
        assert_eq!(trusted.action, ApprovalAction::GpgDecrypt);
        assert_eq!(trusted.target, "project");

        let untrusted = CallerFields::from_context(Some(context), None);
        assert_eq!(untrusted.actor, "GnuPG");
        assert_ne!(untrusted.requester, "KryptoPass");
    }
}
