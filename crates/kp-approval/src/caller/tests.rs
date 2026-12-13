use super::*;
use kryptopass_process::{exe_basename, parse_start_time};
use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::path::PathBuf;

fn status(pid: u32, ppid: u32, uid: u32) -> String {
    format!("Name:\tproc{pid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nPPid:\t{ppid}\n")
}

struct FakeProc {
    hostname: String,
    uid: u32,
    home: Option<PathBuf>,
    status: HashMap<u32, String>,
    exe: HashMap<u32, PathBuf>,
    comm: HashMap<u32, String>,
    cwd: HashMap<u32, PathBuf>,
    cmdline: HashMap<u32, Vec<u8>>,
    start_times: HashMap<u32, u64>,
    reads: RefCell<Vec<&'static str>>,
}

impl FakeProc {
    fn new(hostname: &str, uid: u32) -> Self {
        Self {
            hostname: hostname.to_owned(),
            uid,
            home: None,
            status: HashMap::new(),
            exe: HashMap::new(),
            comm: HashMap::new(),
            cwd: HashMap::new(),
            cmdline: HashMap::new(),
            start_times: HashMap::new(),
            reads: RefCell::new(Vec::new()),
        }
    }

    fn home(mut self, path: &str) -> Self {
        self.home = Some(PathBuf::from(path));
        self
    }

    fn process(mut self, pid: u32, ppid: u32, exe: &str) -> Self {
        self.status.insert(pid, status(pid, ppid, self.uid));
        self.exe
            .insert(pid, PathBuf::from(format!("/usr/bin/{exe}")));
        self
    }

    fn process_owned_by(mut self, pid: u32, ppid: u32, uid: u32, exe: &str) -> Self {
        self.status.insert(pid, status(pid, ppid, uid));
        self.exe
            .insert(pid, PathBuf::from(format!("/usr/bin/{exe}")));
        self
    }

    fn comm(mut self, pid: u32, name: &str) -> Self {
        self.comm.insert(pid, name.to_owned());
        self
    }

    fn cmdline(mut self, pid: u32, args: &[&str]) -> Self {
        let mut bytes = Vec::new();
        for arg in args {
            bytes.extend_from_slice(arg.as_bytes());
            bytes.push(0);
        }
        self.cmdline.insert(pid, bytes);
        self
    }

    fn cwd(mut self, pid: u32, path: &str) -> Self {
        self.cwd.insert(pid, PathBuf::from(path));
        self
    }

    fn proc_reads(&self) -> usize {
        self.reads
            .borrow()
            .iter()
            .filter(|kind| **kind != "hostname")
            .count()
    }
}

impl ProcSource for FakeProc {
    fn read_status(&self, pid: u32) -> io::Result<String> {
        self.reads.borrow_mut().push("status");
        self.status
            .get(&pid)
            .cloned()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }

    fn read_exe(&self, pid: u32) -> io::Result<PathBuf> {
        self.reads.borrow_mut().push("exe");
        self.exe
            .get(&pid)
            .cloned()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }

    fn read_comm(&self, pid: u32) -> io::Result<String> {
        self.reads.borrow_mut().push("comm");
        self.comm
            .get(&pid)
            .cloned()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }

    fn read_cwd(&self, pid: u32) -> io::Result<PathBuf> {
        self.reads.borrow_mut().push("cwd");
        self.cwd
            .get(&pid)
            .cloned()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }

    fn read_cmdline(&self, pid: u32) -> io::Result<Vec<u8>> {
        self.reads.borrow_mut().push("cmdline");
        self.cmdline
            .get(&pid)
            .cloned()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }

    fn read_start_time(&self, pid: u32) -> io::Result<u64> {
        self.reads.borrow_mut().push("stat");
        if self.status.contains_key(&pid) {
            Ok(self
                .start_times
                .get(&pid)
                .copied()
                .unwrap_or(1000 + u64::from(pid)))
        } else {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
    }

    fn hostname(&self) -> io::Result<String> {
        self.reads.borrow_mut().push("hostname");
        Ok(self.hostname.clone())
    }

    fn current_uid(&self) -> u32 {
        self.uid
    }

    fn home_dir(&self) -> Option<PathBuf> {
        self.home.clone()
    }
}

// ── sanitize / truncate ──────────────────────────────────────

#[test]
fn sanitize_removes_control_chars() {
    assert_eq!(sanitize("hello\x01world"), "helloworld");
    assert_eq!(sanitize("a\nb\rc\td"), "abcd");
}

#[test]
fn sanitize_removes_bidi_chars() {
    assert_eq!(sanitize("hello\u{200E}world"), "helloworld");
    assert_eq!(sanitize("a\u{202E}b"), "ab");
    assert_eq!(sanitize("a\u{061C}b"), "ab");
    assert_eq!(sanitize("a\u{2066}b\u{2069}"), "ab");
}

#[test]
fn sanitize_keeps_normal_unicode() {
    assert_eq!(sanitize("café"), "café");
}

#[test]
fn truncate_respects_utf8_boundaries() {
    let text = "aé";
    assert_eq!(truncate_utf8(text, 2), "a");
    assert_eq!(truncate_utf8(text, 3), "aé");
    assert_eq!(truncate_utf8(text, 1), "a");
}

#[test]
fn sanitize_truncates_actor() {
    let long = "a".repeat(100);
    assert_eq!(sanitize_actor(&long).len(), MAX_ACTOR_BYTES);
}

#[test]
fn sanitize_truncates_target() {
    let long = "a".repeat(200);
    assert_eq!(sanitize_target(&long).len(), MAX_TARGET_BYTES);
}

#[test]
fn sanitize_truncates_chain_entry() {
    let long = "a".repeat(100);
    assert_eq!(sanitize_chain_entry(&long).len(), MAX_CHAIN_ENTRY_BYTES);
}

// ── actor_name ───────────────────────────────────────────────

#[test]
fn actor_name_known() {
    assert_eq!(actor_name("opencode"), "OpenCode");
    assert_eq!(actor_name("claude"), "Claude Code");
    assert_eq!(actor_name("code"), "VS Code");
    assert_eq!(actor_name("zed"), "Zed");
    assert_eq!(actor_name("konsole"), "Konsole");
    assert_eq!(actor_name("alacritty"), "Alacritty");
    assert_eq!(actor_name("kitty"), "Kitty");
    assert_eq!(actor_name("wezterm-gui"), "WezTerm");
    assert_eq!(actor_name("foot"), "Foot");
    assert_eq!(actor_name("ghostty"), "Ghostty");
    assert_eq!(actor_name("gnome-terminal-server"), "Terminal");
    assert_eq!(actor_name("tmux"), "tmux");
    assert_eq!(actor_name("git"), "Git");
    assert_eq!(actor_name("gpg"), "GnuPG");
    assert_eq!(actor_name("gpg2"), "GnuPG");
    assert_eq!(actor_name("ssh"), "SSH");
    assert_eq!(actor_name("sshd"), "SSH");
    assert_eq!(actor_name("python"), "Python");
    assert_eq!(actor_name("python3"), "Python");
    assert_eq!(actor_name("node"), "Node.js");
}

#[test]
fn actor_name_shell_is_terminal() {
    for shell in SHELLS {
        assert_eq!(actor_name(shell), "Terminal");
    }
}

#[test]
fn actor_name_unknown() {
    assert_eq!(actor_name("unknown-app"), "unknown-app");
}

// ── exe_basename ─────────────────────────────────────────────

#[test]
fn exe_basename_normal() {
    assert_eq!(exe_basename(Path::new("/usr/bin/git")), "git");
}

#[test]
fn exe_basename_deleted() {
    assert_eq!(exe_basename(Path::new("/usr/bin/ssh (deleted)")), "ssh");
}

#[test]
fn exe_basename_root() {
    assert_eq!(exe_basename(Path::new("/")), "");
}

// ── gpg / git / ssh parsing ──────────────────────────────────

fn parse_gpg(args: &[&str]) -> CallerAction {
    let parts: Vec<&[u8]> = args.iter().map(|arg| arg.as_bytes()).collect();
    parse_gpg_action(&parts)
}

fn parse_git(args: &[&str]) -> CallerAction {
    let parts: Vec<&[u8]> = args.iter().map(|arg| arg.as_bytes()).collect();
    parse_git_action(&parts)
}

fn parse_ssh(args: &[&str]) -> Option<String> {
    let parts: Vec<&[u8]> = args.iter().map(|arg| arg.as_bytes()).collect();
    parse_ssh_host(&parts)
}

#[test]
fn gpg_commit_signature_grouped_flags() {
    assert_eq!(
        parse_gpg(&["gpg", "-bsau", "ABCDEF"]),
        CallerAction::GpgSign
    );
}

#[test]
fn gpg_detached_sign() {
    assert_eq!(
        parse_gpg(&["gpg", "--detach-sign", "file"]),
        CallerAction::GpgSign
    );
    assert_eq!(parse_gpg(&["gpg", "-b", "file"]), CallerAction::GpgSign);
}

#[test]
fn gpg_clearsign() {
    assert_eq!(
        parse_gpg(&["gpg", "--clearsign", "file"]),
        CallerAction::GpgSign
    );
}

#[test]
fn gpg_decrypt() {
    assert_eq!(
        parse_gpg(&["gpg", "--decrypt", "file.gpg"]),
        CallerAction::GpgDecrypt
    );
    assert_eq!(
        parse_gpg(&["gpg", "-d", "file.gpg"]),
        CallerAction::GpgDecrypt
    );
}

#[test]
fn gpg_export_secret_keys() {
    assert_eq!(
        parse_gpg(&["gpg", "--export-secret-keys"]),
        CallerAction::GpgExportSecretKey
    );
    assert_eq!(
        parse_gpg(&["gpg", "--export-secret-subkeys"]),
        CallerAction::GpgExportSecretKey
    );
}

#[test]
fn gpg_delete_secret_keys() {
    assert_eq!(
        parse_gpg(&["gpg", "--delete-secret-key", "KEY"]),
        CallerAction::GpgDeleteSecretKey
    );
    assert_eq!(
        parse_gpg(&["gpg", "--delete-secret-keys", "KEY"]),
        CallerAction::GpgDeleteSecretKey
    );
}

#[test]
fn gpg_change_passphrase() {
    assert_eq!(
        parse_gpg(&["gpg", "--passwd", "KEY"]),
        CallerAction::GpgChangePassphrase
    );
}

#[test]
fn gpg_encrypt_symmetric() {
    assert_eq!(
        parse_gpg(&["gpg", "-c", "--homedir", "/foo"]),
        CallerAction::GpgEncrypt
    );
    assert_eq!(
        parse_gpg(&["gpg", "--symmetric", "file"]),
        CallerAction::GpgEncrypt
    );
    assert_eq!(
        parse_gpg(&["gpg", "-e", "--recipient", "user"]),
        CallerAction::GpgEncrypt
    );
}

#[test]
fn gpg_unknown_flags() {
    assert_eq!(parse_gpg(&["gpg", "--version"]), CallerAction::Unknown);
    assert_eq!(parse_gpg(&["gpg", "--list-keys"]), CallerAction::Unknown);
}

#[test]
fn gpg_listing_flags_are_not_actions() {
    for args in [
        &["gpg", "-k"][..],
        &["gpg", "-K"][..],
        &["gpg", "--list-keys"][..],
        &["gpg", "--list-secret-keys"][..],
        &["gpg", "--with-colons", "-K"][..],
        &["gpg", "--fingerprint"][..],
    ] {
        assert_eq!(parse_gpg(args), CallerAction::Unknown, "{args:?}");
    }
}

#[test]
fn gpg_uppercase_s_is_not_sign() {
    assert_eq!(parse_gpg(&["gpg", "-S"]), CallerAction::Unknown);
    assert_eq!(parse_gpg(&["gpg", "-s"]), CallerAction::GpgSign);
    assert_eq!(parse_gpg(&["gpg", "-b"]), CallerAction::GpgSign);
}

#[test]
fn gpg_value_does_not_leak_into_detection() {
    assert_eq!(
        parse_gpg(&[
            "gpg",
            "--local-user=signer@example.com",
            "--decrypt",
            "file"
        ]),
        CallerAction::GpgDecrypt
    );
    assert_eq!(
        parse_gpg(&["gpg", "--output=delete-me.txt", "--encrypt"]),
        CallerAction::GpgEncrypt
    );
}

#[test]
fn gpg_priority_delete_over_export() {
    assert_eq!(
        parse_gpg(&["gpg", "--export-secret-keys", "--delete-secret-key"]),
        CallerAction::GpgDeleteSecretKey
    );
}

#[test]
fn git_commit_and_tag() {
    assert_eq!(
        parse_git(&["git", "commit", "-S", "-m", "msg"]),
        CallerAction::GitCommitSign
    );
    assert_eq!(
        parse_git(&["git", "tag", "-s", "v1.0"]),
        CallerAction::GitTagSign
    );
}

#[test]
fn git_global_options_with_values() {
    assert_eq!(
        parse_git(&["git", "-C", "/other/repo", "tag", "-s", "v1.0"]),
        CallerAction::GitTagSign
    );
    assert_eq!(
        parse_git(&["git", "-c", "user.name=x", "commit", "-S"]),
        CallerAction::GitCommitSign
    );
    assert_eq!(
        parse_git(&["git", "--git-dir=/tmp/repo.git", "commit", "-S"]),
        CallerAction::GitCommitSign
    );
}

#[test]
fn git_unknown_subcommand() {
    assert_eq!(parse_git(&["git", "status"]), CallerAction::Unknown);
    assert_eq!(parse_git(&["git", "--version"]), CallerAction::Unknown);
}

#[test]
fn ssh_host_extraction() {
    assert_eq!(
        parse_ssh(&[
            "ssh",
            "-i",
            "/home/u/.ssh/id_ed25519",
            "-o",
            "StrictHostKeyChecking=no",
            "git@github.com",
        ]),
        Some("github.com".to_owned())
    );
    assert_eq!(
        parse_ssh(&["ssh", "-p", "2222", "user@host.example.com"]),
        Some("host.example.com".to_owned())
    );
    assert_eq!(
        parse_ssh(&["ssh", "host.example.com", "command"]),
        Some("host.example.com".to_owned())
    );
}

#[test]
fn ssh_host_rejects_invalid_destinations() {
    assert_eq!(parse_ssh(&["ssh", "bad host"]), None);
    assert_eq!(parse_ssh(&["ssh", "user@"]), None);
    assert_eq!(parse_ssh(&["ssh", "-o"]), None);
    assert_eq!(parse_ssh(&["ssh"]), None);
}

// ── inspect_owner with a fake /proc ──────────────────────────

fn opencode_chain() -> FakeProc {
    FakeProc::new("workstation", 1000)
        .process(500, 400, "gpg")
        .process(400, 300, "git")
        .process(300, 200, "bash")
        .process(200, 1, "opencode")
        .cmdline(500, &["gpg", "-bsau", "ABCDEF0123"])
        .cmdline(400, &["git", "commit", "-S", "-m", "message"])
        .cwd(500, "/home/user/kryptopass-core")
}

#[test]
fn inspect_owner_git_commit_chain() {
    let ctx = inspect_owner_with(&opencode_chain(), "500/1000").unwrap();
    assert_eq!(ctx.actor, "OpenCode");
    assert_eq!(ctx.action, CallerAction::GitCommitSign);
    assert_eq!(ctx.risk, RiskLevel::Normal);
    assert_eq!(ctx.target.as_deref(), Some("kryptopass-core"));
    assert_eq!(ctx.process_chain, vec!["opencode", "git", "gpg"]);
    assert_eq!(ctx.pid, 500);
}

#[test]
fn inspect_owner_git_tag_with_dash_c() {
    let fake = FakeProc::new("workstation", 1000)
        .process(500, 400, "gpg")
        .process(400, 200, "git")
        .process(200, 1, "konsole")
        .cmdline(500, &["gpg", "-bsau", "ABCDEF"])
        .cmdline(400, &["git", "-C", "/other/repo", "tag", "-s", "v1.0"])
        .cwd(500, "/other/repo");
    let ctx = inspect_owner_with(&fake, "500/1000").unwrap();
    assert_eq!(ctx.actor, "Konsole");
    assert_eq!(ctx.action, CallerAction::GitTagSign);
    assert_eq!(ctx.target.as_deref(), Some("repo"));
}

#[test]
fn inspect_owner_gpg_critical_actions() {
    for (args, expected) in [
        (
            &["gpg", "--export-secret-keys"][..],
            CallerAction::GpgExportSecretKey,
        ),
        (
            &["gpg", "--delete-secret-keys", "KEY"][..],
            CallerAction::GpgDeleteSecretKey,
        ),
        (
            &["gpg", "--passwd", "KEY"][..],
            CallerAction::GpgChangePassphrase,
        ),
    ] {
        let fake = FakeProc::new("workstation", 1000)
            .process(500, 1, "gpg")
            .cmdline(500, args)
            .cwd(500, "/home/user/project");
        let ctx = inspect_owner_with(&fake, "500/1000").unwrap();
        assert_eq!(ctx.action, expected);
        assert_eq!(ctx.risk, RiskLevel::Critical);
        assert!(ctx.summary().starts_with("Warning:"));
    }
}

#[test]
fn inspect_owner_gpg_decrypt_is_elevated() {
    let fake = FakeProc::new("workstation", 1000)
        .process(500, 1, "gpg")
        .cmdline(500, &["gpg", "-d", "secret.gpg"])
        .cwd(500, "/home/user/project");
    let ctx = inspect_owner_with(&fake, "500/1000").unwrap();
    assert_eq!(ctx.action, CallerAction::GpgDecrypt);
    assert_eq!(ctx.risk, RiskLevel::Elevated);
}

#[test]
fn inspect_owner_ssh_auth_target() {
    let fake = FakeProc::new("workstation", 1000)
        .process(500, 1, "ssh")
        .cmdline(
            500,
            &[
                "ssh",
                "-i",
                "/home/user/.ssh/id_ed25519",
                "-o",
                "StrictHostKeyChecking=no",
                "git@github.com",
            ],
        );
    let ctx = inspect_owner_with(&fake, "500/1000").unwrap();
    assert_eq!(ctx.actor, "SSH");
    assert_eq!(ctx.action, CallerAction::SshAuth);
    assert_eq!(ctx.risk, RiskLevel::Elevated);
    assert_eq!(ctx.target.as_deref(), Some("github.com"));
    assert_eq!(ctx.process_chain, vec!["ssh"]);
    assert!(!ctx.summary().contains(".ssh"));
}

#[test]
fn inspect_owner_remote_host_skips_local_proc() {
    let fake = FakeProc::new("workstation", 1000);
    let ctx = inspect_owner_with(&fake, "999/1000 other-host.example").unwrap();
    assert_eq!(ctx.action, CallerAction::RemoteRequest);
    assert_eq!(ctx.risk, RiskLevel::Elevated);
    assert!(ctx.actor.is_empty());
    assert_eq!(ctx.target.as_deref(), Some("other-host.example"));
    assert!(ctx.process_chain.is_empty());
    assert_eq!(fake.proc_reads(), 0);
}

#[test]
fn inspect_owner_local_host_proceeds() {
    let fake = FakeProc::new("workstation", 1000)
        .process(500, 1, "gpg")
        .cmdline(500, &["gpg", "--sign"])
        .cwd(500, "/home/user/project");
    let ctx = inspect_owner_with(&fake, "500/1000 workstation").unwrap();
    assert_eq!(ctx.action, CallerAction::GpgSign);
    assert_eq!(ctx.target.as_deref(), Some("project"));
}

#[test]
fn inspect_owner_home_cwd_has_no_target() {
    let fake = FakeProc::new("workstation", 1000)
        .home("/home/undead34")
        .process(500, 1, "gpg")
        .cmdline(500, &["gpg", "--sign"])
        .cwd(500, "/home/undead34");
    let ctx = inspect_owner_with(&fake, "500/1000 workstation").unwrap();
    assert_eq!(ctx.target, None);
}

#[test]
fn inspect_owner_generic_cwd_has_no_target() {
    for path in ["/", "/tmp", "/var", "/usr", "/opt"] {
        let fake = FakeProc::new("workstation", 1000)
            .process(500, 1, "gpg")
            .cmdline(500, &["gpg", "--sign"])
            .cwd(500, path);
        let ctx = inspect_owner_with(&fake, "500/1000 workstation").unwrap();
        assert_eq!(ctx.target, None, "{path}");
    }
}

#[test]
fn inspect_owner_foreign_uid_fails_closed() {
    let fake = FakeProc::new("workstation", 1000)
        .process_owned_by(500, 1, 4242, "gpg")
        .cmdline(500, &["gpg", "--sign"]);
    assert_eq!(inspect_owner_with(&fake, "500/1000"), None);
}

#[test]
fn inspect_owner_owner_uid_must_match_euid() {
    let fake = FakeProc::new("workstation", 1000)
        .process_owned_by(500, 1, 4242, "gpg")
        .cmdline(500, &["gpg", "--sign"]);
    assert_eq!(inspect_owner_with(&fake, "500/4242"), None);
}

#[test]
fn inspect_owner_ppid_cycle_terminates() {
    let fake = FakeProc::new("workstation", 1000)
        .process(500, 400, "gpg")
        .process(400, 500, "git")
        .cmdline(500, &["gpg", "--sign"]);
    let ctx = inspect_owner_with(&fake, "500/1000").unwrap();
    assert!(ctx.process_chain.len() <= 2);
}

#[test]
fn inspect_owner_missing_pid_fails_closed() {
    let fake = FakeProc::new("workstation", 1000);
    assert_eq!(inspect_owner_with(&fake, "500/1000"), None);
}

#[test]
fn inspect_owner_malformed_owner_fails_closed() {
    let fake = FakeProc::new("workstation", 1000);
    for owner in [
        "0/1000",
        "500/",
        "/1000",
        "500/1000/7",
        "abc/1000",
        "500/abc",
        "",
    ] {
        assert_eq!(inspect_owner_with(&fake, owner), None, "{owner}");
    }
}

#[test]
fn inspect_owner_sanitizes_cwd_injection() {
    let fake = FakeProc::new("workstation", 1000)
        .process(500, 1, "gpg")
        .cmdline(500, &["gpg", "--sign"])
        .cwd(500, "/home/user/repo\u{202E}evil\nname");
    let ctx = inspect_owner_with(&fake, "500/1000").unwrap();
    assert_eq!(ctx.target.as_deref(), Some("repoevilname"));
}

#[test]
fn inspect_owner_sanitizes_remote_host_injection() {
    let fake = FakeProc::new("workstation", 1000);
    let ctx = inspect_owner_with(&fake, "500/1000 evil\u{202E}host\rname").unwrap();
    assert_eq!(ctx.target.as_deref(), Some("evilhostname"));
}

#[test]
fn inspect_owner_keeps_percent_escapes_literal() {
    let fake = FakeProc::new("workstation", 1000)
        .process(500, 1, "gpg")
        .cmdline(500, &["gpg", "--sign"])
        .cwd(500, "/home/user/repo%0Aevil");
    let ctx = inspect_owner_with(&fake, "500/1000").unwrap();
    assert_eq!(ctx.target.as_deref(), Some("repo%0Aevil"));
    assert!(!ctx.summary().contains('\n'));
    assert!(!ctx.summary().contains('\r'));
}

#[test]
fn inspect_owner_comm_fallback_when_exe_fails() {
    let fake = FakeProc::new("workstation", 1000)
        .process(500, 1, "gpg")
        .comm(500, "gpg")
        .cmdline(500, &["gpg", "--sign"]);
    let mut fake = fake;
    fake.exe.remove(&500);
    let ctx = inspect_owner_with(&fake, "500/1000").unwrap();
    assert_eq!(ctx.action, CallerAction::GpgSign);
    assert_eq!(ctx.process_chain, vec!["gpg"]);
}

#[test]
fn inspect_owner_stops_at_session_roots() {
    let fake = FakeProc::new("workstation", 1000)
        .process(500, 400, "gpg")
        .process(400, 300, "git")
        .process(300, 1, "systemd")
        .cmdline(500, &["gpg", "--sign"])
        .cmdline(400, &["git", "commit", "-S"]);
    let ctx = inspect_owner_with(&fake, "500/1000").unwrap();
    assert_eq!(ctx.process_chain, vec!["git", "gpg"]);
    assert_eq!(ctx.actor, "Git");
}

#[test]
fn inspect_owner_shell_at_root_becomes_terminal() {
    let fake = FakeProc::new("workstation", 1000)
        .process(500, 400, "gpg")
        .process(400, 1, "bash")
        .cmdline(500, &["gpg", "--sign"]);
    let ctx = inspect_owner_with(&fake, "500/1000").unwrap();
    assert_eq!(ctx.actor, "Terminal");
    assert_eq!(ctx.process_chain, vec!["bash", "gpg"]);
}

#[test]
fn inspect_owner_truncates_long_chain() {
    let mut fake = FakeProc::new("workstation", 1000);
    for index in 0..10 {
        let pid = 500 - index;
        let ppid = pid - 1;
        fake = fake.process(pid, ppid, &format!("proc{index}"));
    }
    fake = fake
        .cmdline(500, &["gpg", "--sign"])
        .cwd(500, "/home/user/project");
    let ctx = inspect_owner_with(&fake, "500/1000").unwrap();
    assert!(ctx.process_chain.len() <= MAX_CHAIN_ENTRIES);
}

#[test]
fn inspect_owner_remote_host_with_spaces() {
    let fake = FakeProc::new("workstation", 1000);
    let ctx = inspect_owner_with(&fake, "1234/1000 remote host.local").unwrap();
    assert_eq!(ctx.action, CallerAction::RemoteRequest);
    assert_eq!(ctx.target.as_deref(), Some("remote host.local"));
}

// ── summary generation ───────────────────────────────────────

fn context(action: CallerAction, target: Option<&str>) -> CallerContext {
    CallerContext {
        actor: "Git".to_owned(),
        action,
        target: target.map(str::to_owned),
        risk: action.risk(),
        process_chain: Vec::new(),
        pid: 1,
    }
}

#[test]
fn summary_git_commit() {
    assert_eq!(
        context(CallerAction::GitCommitSign, Some("repo")).summary(),
        "Git wants to sign a commit in repo"
    );
    assert_eq!(
        context(CallerAction::GitCommitSign, None).summary(),
        "Git wants to sign a commit"
    );
}

#[test]
fn summary_git_tag() {
    assert_eq!(
        context(CallerAction::GitTagSign, Some("v1.0")).summary(),
        "Git wants to sign a tag in v1.0"
    );
}

#[test]
fn summary_gpg_sign() {
    assert_eq!(
        context(CallerAction::GpgSign, Some("data.txt")).summary(),
        "Git wants to sign data in data.txt"
    );
    assert_eq!(
        context(CallerAction::GpgSign, None).summary(),
        "Git wants to sign data"
    );
}

#[test]
fn summary_gpg_decrypt() {
    assert_eq!(
        context(CallerAction::GpgDecrypt, Some("secret.gpg")).summary(),
        "Git wants to decrypt data in secret.gpg"
    );
}

#[test]
fn summary_gpg_encrypt() {
    assert_eq!(
        context(CallerAction::GpgEncrypt, Some("data.txt")).summary(),
        "Git wants to encrypt data in data.txt"
    );
}

#[test]
fn summary_critical_actions() {
    assert_eq!(
        context(CallerAction::GpgExportSecretKey, None).summary(),
        "Warning: Git is trying to export your private key"
    );
    assert_eq!(
        context(CallerAction::GpgDeleteSecretKey, None).summary(),
        "Warning: Git is trying to delete your private key"
    );
    assert_eq!(
        context(CallerAction::GpgChangePassphrase, None).summary(),
        "Warning: Git is trying to change your key's passphrase"
    );
}

#[test]
fn summary_ssh_auth() {
    assert_eq!(
        context(CallerAction::SshAuth, Some("server.example.com")).summary(),
        "Git wants to authenticate over SSH to server.example.com"
    );
    assert_eq!(
        context(CallerAction::SshAuth, None).summary(),
        "Git wants to authenticate over SSH"
    );
}

#[test]
fn summary_remote_request() {
    assert_eq!(
        context(CallerAction::RemoteRequest, Some("remote-host")).summary(),
        "An application on remote-host asks to use your key"
    );
    assert_eq!(
        context(CallerAction::RemoteRequest, None).summary(),
        "A remote application asks to use your key"
    );
}

#[test]
fn summary_unknown() {
    assert_eq!(
        context(CallerAction::Unknown, Some("app")).summary(),
        "Git asks to use your key in app"
    );
    assert_eq!(
        context(CallerAction::Unknown, None).summary(),
        "Git asks to use your key"
    );
}

#[test]
fn risk_levels() {
    assert_eq!(CallerAction::Unknown.risk(), RiskLevel::Normal);
    assert_eq!(CallerAction::GitCommitSign.risk(), RiskLevel::Normal);
    assert_eq!(CallerAction::GitTagSign.risk(), RiskLevel::Normal);
    assert_eq!(CallerAction::GpgSign.risk(), RiskLevel::Normal);
    assert_eq!(CallerAction::GpgEncrypt.risk(), RiskLevel::Normal);
    assert_eq!(CallerAction::GpgDecrypt.risk(), RiskLevel::Elevated);
    assert_eq!(CallerAction::SshAuth.risk(), RiskLevel::Elevated);
    assert_eq!(CallerAction::RemoteRequest.risk(), RiskLevel::Elevated);
    assert_eq!(CallerAction::GpgExportSecretKey.risk(), RiskLevel::Critical);
    assert_eq!(CallerAction::GpgDeleteSecretKey.risk(), RiskLevel::Critical);
    assert_eq!(
        CallerAction::GpgChangePassphrase.risk(),
        RiskLevel::Critical
    );
}

/// Wraps a [`FakeProc`] and changes the reported UID of one PID after a number
/// of `status` reads, simulating PID recycling between the ownership check and
/// the post-walk re-check.
struct RecycledProc<'a> {
    inner: &'a FakeProc,
    pid: u32,
    reads: RefCell<usize>,
    flip_after: usize,
    recycled_uid: u32,
}

impl ProcSource for RecycledProc<'_> {
    fn read_status(&self, pid: u32) -> io::Result<String> {
        if pid == self.pid {
            let mut reads = self.reads.borrow_mut();
            *reads += 1;
            if *reads > self.flip_after {
                return Ok(status(pid, 1, self.recycled_uid));
            }
        }
        self.inner.read_status(pid)
    }

    fn read_exe(&self, pid: u32) -> io::Result<PathBuf> {
        self.inner.read_exe(pid)
    }

    fn read_comm(&self, pid: u32) -> io::Result<String> {
        self.inner.read_comm(pid)
    }

    fn read_cwd(&self, pid: u32) -> io::Result<PathBuf> {
        self.inner.read_cwd(pid)
    }

    fn read_cmdline(&self, pid: u32) -> io::Result<Vec<u8>> {
        self.inner.read_cmdline(pid)
    }

    fn read_start_time(&self, pid: u32) -> io::Result<u64> {
        self.inner.read_start_time(pid)
    }

    fn hostname(&self) -> io::Result<String> {
        self.inner.hostname()
    }

    fn current_uid(&self) -> u32 {
        self.inner.current_uid()
    }

    fn home_dir(&self) -> Option<PathBuf> {
        self.inner.home_dir()
    }
}

#[test]
fn inspect_owner_recycled_pid_fails_closed() {
    let fake = FakeProc::new("workstation", 1000)
        .process(500, 1, "gpg")
        .cmdline(500, &["gpg", "--sign"])
        .cwd(500, "/home/user/project");
    // Read #1 is the ownership check, #2 the tree walk, #3 the post-walk
    // re-check; flipping before #3 must make the inspector fail closed.
    let recycled = RecycledProc {
        inner: &fake,
        pid: 500,
        reads: RefCell::new(0),
        flip_after: 2,
        recycled_uid: 4242,
    };
    assert_eq!(inspect_owner_with(&recycled, "500/1000"), None);
}

// ── actor, interpreters, recycled PIDs, translation ──────────

#[test]
fn actor_is_the_application_nearest_to_the_request() {
    let fake = FakeProc::new("workstation", 1000)
        .process(500, 400, "gpg")
        .process(400, 300, "git")
        .process(300, 250, "zsh")
        .process(250, 200, "claude")
        .process(200, 150, "zsh")
        .process(150, 1, "konsole")
        .cmdline(500, &["gpg", "-bsau", "ABCDEF"])
        .cmdline(400, &["git", "commit", "-S"]);
    let ctx = inspect_owner_with(&fake, "500/1000").unwrap();
    assert_eq!(ctx.actor, "Claude Code");
    assert_eq!(ctx.action, CallerAction::GitCommitSign);
    assert_eq!(ctx.process_chain, vec!["konsole", "claude", "git", "gpg"]);
}

#[test]
fn a_terminal_is_the_actor_when_only_tools_run_inside_it() {
    let fake = FakeProc::new("workstation", 1000)
        .process(500, 400, "gpg")
        .process(400, 300, "git")
        .process(300, 200, "zsh")
        .process(200, 1, "konsole")
        .cmdline(500, &["gpg", "--sign"])
        .cmdline(400, &["git", "commit", "-S"]);
    let ctx = inspect_owner_with(&fake, "500/1000").unwrap();
    assert_eq!(ctx.actor, "Konsole");
}

#[test]
fn an_interpreter_is_named_by_its_process_title() {
    let fake = FakeProc::new("workstation", 1000)
        .process(500, 400, "gpg")
        .process(400, 200, "git")
        .process(200, 1, "node")
        .comm(200, "claude")
        .cmdline(500, &["gpg", "--sign"])
        .cmdline(400, &["git", "commit", "-S"]);
    let ctx = inspect_owner_with(&fake, "500/1000").unwrap();
    assert_eq!(ctx.actor, "Claude Code");
    assert_eq!(ctx.process_chain, vec!["claude", "git", "gpg"]);
}

#[test]
fn an_interpreter_without_a_title_keeps_its_name() {
    let fake = FakeProc::new("workstation", 1000)
        .process(500, 200, "gpg")
        .process(200, 1, "python3")
        .comm(200, "python3")
        .cmdline(500, &["gpg", "--sign"]);
    let ctx = inspect_owner_with(&fake, "500/1000").unwrap();
    assert_eq!(ctx.actor, "Python");
}

/// Reports a new start time for one PID after its first read, as when the
/// requester exits and another process of the same user gets its PID.
struct RestartedProc<'a> {
    inner: &'a FakeProc,
    pid: u32,
    reads: RefCell<usize>,
}

impl ProcSource for RestartedProc<'_> {
    fn read_status(&self, pid: u32) -> io::Result<String> {
        self.inner.read_status(pid)
    }

    fn read_exe(&self, pid: u32) -> io::Result<PathBuf> {
        self.inner.read_exe(pid)
    }

    fn read_comm(&self, pid: u32) -> io::Result<String> {
        self.inner.read_comm(pid)
    }

    fn read_cwd(&self, pid: u32) -> io::Result<PathBuf> {
        self.inner.read_cwd(pid)
    }

    fn read_cmdline(&self, pid: u32) -> io::Result<Vec<u8>> {
        self.inner.read_cmdline(pid)
    }

    fn read_start_time(&self, pid: u32) -> io::Result<u64> {
        let started = self.inner.read_start_time(pid)?;
        if pid != self.pid {
            return Ok(started);
        }
        let mut reads = self.reads.borrow_mut();
        *reads += 1;
        Ok(if *reads > 1 { started + 1 } else { started })
    }

    fn hostname(&self) -> io::Result<String> {
        self.inner.hostname()
    }

    fn current_uid(&self) -> u32 {
        self.inner.current_uid()
    }

    fn home_dir(&self) -> Option<PathBuf> {
        self.inner.home_dir()
    }
}

#[test]
fn a_pid_reused_by_the_same_user_fails_closed() {
    let fake = FakeProc::new("workstation", 1000)
        .process(500, 1, "gpg")
        .cmdline(500, &["gpg", "--sign"]);
    let restarted = RestartedProc {
        inner: &fake,
        pid: 500,
        reads: RefCell::new(0),
    };
    assert_eq!(inspect_owner_with(&restarted, "500/1000"), None);
    assert!(inspect_owner_with(&fake, "500/1000").is_some());
}

#[test]
fn start_time_is_read_after_the_command_name() {
    let stat =
        "4242 (we ird) name)) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 10";
    assert_eq!(parse_start_time(stat), Some(987_654));
    assert_eq!(parse_start_time("4242 (short) S 1"), None);
    assert_eq!(parse_start_time("no parenthesis"), None);
}

#[test]
fn summary_is_translated_before_the_arguments_are_filled() {
    let ctx = context(CallerAction::GitCommitSign, Some("100%2"));
    let translated = ctx.summary_with(|source| {
        assert_eq!(source, "%1 wants to sign a commit in %2");
        "%1 quiere firmar un commit en %2".to_owned()
    });
    assert_eq!(translated, "Git quiere firmar un commit en 100%2");
}

#[test]
fn an_empty_target_uses_the_sentence_without_target() {
    let ctx = context(CallerAction::GpgSign, Some(""));
    assert_eq!(ctx.summary(), "Git wants to sign data");
}
