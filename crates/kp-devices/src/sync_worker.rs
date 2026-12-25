//! The thread that runs one Sync session against the store, off the async loop.

use super::*;

pub(crate) enum SyncWorkerInput {
    Message(proto::MessageType, MessagePayload),
    /// One more round on the live session, asked by the person.
    RequestRound,
    Cancel,
}

pub(crate) enum SyncWorkerOutput {
    Outbound(SyncOutbound),
    Progress(SyncProgress),
    Failed(SyncSessionError),
    RoundComplete,
    Complete,
}

pub(crate) struct SyncWorker {
    pub(crate) input: SyncSender<SyncWorkerInput>,
    pub(crate) outputs: mpsc::Receiver<SyncWorkerOutput>,
    cancelled: Arc<AtomicBool>,
    /// A frame did not fit in the queue in time, so the round has a gap.
    lost_input: Arc<AtomicBool>,
}

impl SyncWorker {
    /// Tells the worker to drop this round and start another.
    pub(crate) fn report_lost_input(&self) {
        self.lost_input.store(true, Ordering::Release);
    }
}

/// Says what failed and whether the worker goes on, to try again later.
fn keep_going(
    error: SyncSessionError,
    engine: &SyncSession,
    retry: &mut SyncRetry,
    outputs: &mpsc::Sender<SyncWorkerOutput>,
) -> bool {
    if !engine.is_continuous() || matches!(error, SyncSessionError::TrustRevoked) {
        let _ = outputs.blocking_send(SyncWorkerOutput::Failed(error));
        return false;
    }
    let wait = retry.failed(std::time::Instant::now());
    tracing::warn!(error = %error, retry_in_s = wait.as_secs(), "Sync failed; it will start again");
    let progress = SyncProgress {
        state: kryptopass_sync::SyncProgressState::Failed,
        ..engine.progress()
    };
    outputs
        .blocking_send(SyncWorkerOutput::Progress(progress))
        .is_ok()
}

impl Drop for SyncWorker {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        let _ = self.input.try_send(SyncWorkerInput::Cancel);
    }
}

pub(crate) fn spawn_sync_worker(
    binding: SyncSessionBinding,
    local_device_id: DeviceId,
    expected_peer: PublicIdentity,
    continuous_rounds: bool,
) -> SyncWorker {
    let (input, input_rx) = sync_channel(SYNC_WORKER_INPUT_CAPACITY);
    let (output_tx, outputs) = mpsc::channel(SYNC_WORKER_OUTPUT_CAPACITY);
    let cancelled = Arc::new(AtomicBool::new(false));
    let worker_cancelled = Arc::clone(&cancelled);
    let lost_input = Arc::new(AtomicBool::new(false));
    let worker_lost_input = Arc::clone(&lost_input);
    tokio::task::spawn_blocking(move || {
        let continuous_rounds = continuous_rounds && binding.automatic_rounds;
        let mut engine = match SyncSession::new(
            binding.store,
            binding.trust,
            binding.key_trust,
            local_device_id,
            expected_peer,
            binding.keys,
            std::time::Instant::now(),
        ) {
            Ok(engine) => engine,
            Err(error) => {
                let _ = output_tx.blocking_send(SyncWorkerOutput::Failed(error));
                return;
            }
        };
        if continuous_rounds {
            if let Err(error) = engine.enable_continuous_rounds() {
                let _ = output_tx.blocking_send(SyncWorkerOutput::Failed(error));
                return;
            }
        }
        let mut last_progress = engine.progress();
        if cfg!(debug_assertions) {
            tracing::info!(continuous_rounds, diagnostics = %engine.diagnostics(std::time::Instant::now()), "Sync started");
        }
        let mut round_complete_reported = false;
        let mut next_local_change_check = std::time::Instant::now();
        if output_tx
            .blocking_send(SyncWorkerOutput::Progress(last_progress))
            .is_err()
        {
            return;
        }

        let mut retry = SyncRetry::default();
        loop {
            if worker_cancelled.load(Ordering::Acquire) {
                engine.cancel();
                return;
            }
            let now = std::time::Instant::now();
            if retry.is_waiting() {
                let hello = match input_rx.recv_timeout(retry.remaining(now)) {
                    // The peer started again: answer without waiting more.
                    Ok(SyncWorkerInput::Message(
                        message_type @ proto::MessageType::SyncHello,
                        payload,
                    )) if retry.hears_peer(std::time::Instant::now()) => {
                        Some((message_type, payload))
                    }
                    Ok(SyncWorkerInput::Message(..)) => continue,
                    Ok(SyncWorkerInput::RequestRound)
                    | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => None,
                    Ok(SyncWorkerInput::Cancel)
                    | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                };
                let now = std::time::Instant::now();
                worker_lost_input.store(false, Ordering::Release);
                retry.resumed();
                round_complete_reported = false;
                tracing::info!(asked_by_peer = hello.is_some(), "Sync starting again");
                let restarted = engine.restart(now).and_then(|()| match hello {
                    Some((message_type, payload)) => {
                        engine.handle_message(message_type, payload, now)
                    }
                    None => Ok(()),
                });
                if let Err(error) = restarted {
                    if !keep_going(error, &engine, &mut retry, &output_tx) {
                        return;
                    }
                }
                continue;
            }
            if worker_lost_input.swap(false, Ordering::AcqRel) {
                if !keep_going(SyncSessionError::Timeout, &engine, &mut retry, &output_tx) {
                    return;
                }
                continue;
            }
            if engine.is_complete() {
                if !continuous_rounds {
                    let _ = output_tx.blocking_send(SyncWorkerOutput::Progress(engine.progress()));
                    let _ = output_tx.blocking_send(SyncWorkerOutput::Complete);
                    return;
                }
                if !round_complete_reported {
                    retry.round_finished();
                    let progress = engine.progress();
                    if progress != last_progress {
                        last_progress = progress;
                        if output_tx
                            .blocking_send(SyncWorkerOutput::Progress(progress))
                            .is_err()
                        {
                            return;
                        }
                    }
                    if output_tx
                        .blocking_send(SyncWorkerOutput::RoundComplete)
                        .is_err()
                    {
                        return;
                    }
                    round_complete_reported = true;
                }
            }
            if continuous_rounds && now >= next_local_change_check {
                match engine.has_uncovered_local_changes() {
                    Ok(true) => {
                        if !engine.request_round() {
                            if !keep_going(
                                SyncSessionError::Protocol,
                                &engine,
                                &mut retry,
                                &output_tx,
                            ) {
                                return;
                            }
                            continue;
                        }
                    }
                    Ok(false) => {}
                    Err(error) => {
                        if !keep_going(error, &engine, &mut retry, &output_tx) {
                            return;
                        }
                        continue;
                    }
                }
                next_local_change_check = now + kryptopass_sync::SESSION_LOCAL_CHANGE_POLL;
            }
            if let Err(error) = engine.check_time(now) {
                if cfg!(debug_assertions) {
                    tracing::warn!(error = %error, diagnostics = %engine.diagnostics(now), "Sync deadline or trust check failed");
                }
                if !keep_going(error, &engine, &mut retry, &output_tx) {
                    return;
                }
                continue;
            }
            match engine.poll_output(now) {
                Ok(Some(outbound)) => {
                    if cfg!(debug_assertions) {
                        let counts = match &outbound {
                            SyncOutbound::Hello(message) => {
                                format!("hello certificates={}", message.certificates.len())
                            }
                            SyncOutbound::Trust(message) => format!(
                                "trust page={} last={} certificates={} revocations={}",
                                message.page_index,
                                message.last_page,
                                message.certificates.len(),
                                message.revocations.len()
                            ),
                            SyncOutbound::Manifest(message) => format!(
                                "manifest page={} last={} heads={}",
                                message.page_index,
                                message.last_page,
                                message.heads.len()
                            ),
                            SyncOutbound::Request(message) => {
                                format!("request wanted={}", message.wanted.len())
                            }
                            SyncOutbound::Chunk(message) => format!(
                                "chunk index={} chunks={} bytes={}",
                                message.chunk_index,
                                message.chunk_count,
                                message.data.len()
                            ),
                            SyncOutbound::Commit(_) => "commit".to_owned(),
                            SyncOutbound::Ack(message) => format!("ack status={}", message.status),
                        };
                        if !matches!(&outbound, SyncOutbound::Chunk(message) if message.chunk_index != 0 && message.chunk_index + 1 != message.chunk_count)
                        {
                            tracing::debug!(message = %counts, diagnostics = %engine.diagnostics(now), "Sync tx_queued");
                        }
                    }
                    if output_tx
                        .blocking_send(SyncWorkerOutput::Outbound(outbound))
                        .is_err()
                    {
                        return;
                    }
                    let progress = engine.progress();
                    if progress != last_progress {
                        last_progress = progress;
                        if output_tx
                            .blocking_send(SyncWorkerOutput::Progress(progress))
                            .is_err()
                        {
                            return;
                        }
                    }
                    if !engine.is_complete() {
                        round_complete_reported = false;
                    }
                    continue;
                }
                Ok(None) => {}
                Err(error) => {
                    if cfg!(debug_assertions) {
                        tracing::warn!(error = %error, diagnostics = %engine.diagnostics(now), "Sync output failed");
                    }
                    if !keep_going(error, &engine, &mut retry, &output_tx) {
                        return;
                    }
                    continue;
                }
            }
            let now = std::time::Instant::now();
            let wait = if continuous_rounds && engine.is_complete() {
                next_local_change_check.saturating_duration_since(now)
            } else {
                let timeout = engine.timeout_after(now);
                if continuous_rounds {
                    timeout.min(kryptopass_sync::SESSION_LOCAL_CHANGE_POLL)
                } else {
                    timeout
                }
            };
            let received = input_rx.recv_timeout(wait.max(Duration::from_millis(1)));
            let input = match received {
                Ok(input) => input,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    engine.cancel();
                    return;
                }
            };
            if worker_cancelled.load(Ordering::Acquire) {
                engine.cancel();
                return;
            }
            let result = match input {
                SyncWorkerInput::Message(message_type, payload) => {
                    if cfg!(debug_assertions) {
                        let counts = match &payload {
                            MessagePayload::SyncHello(message) => {
                                format!("certificates={}", message.certificates.len())
                            }
                            MessagePayload::SyncTrust(message) => format!(
                                "page={} last={} certificates={} revocations={}",
                                message.page_index,
                                message.last_page,
                                message.certificates.len(),
                                message.revocations.len()
                            ),
                            MessagePayload::SyncManifest(message) => format!(
                                "page={} last={} heads={}",
                                message.page_index,
                                message.last_page,
                                message.heads.len()
                            ),
                            MessagePayload::SyncRequest(message) => {
                                format!("wanted={}", message.wanted.len())
                            }
                            MessagePayload::SyncChunk(message) => format!(
                                "chunk={} chunks={} bytes={}",
                                message.chunk_index,
                                message.chunk_count,
                                message.data.len()
                            ),
                            MessagePayload::SyncAck(message) => {
                                format!("status={}", message.status)
                            }
                            _ => String::new(),
                        };
                        if !matches!(&payload, MessagePayload::SyncChunk(message) if message.chunk_index != 0 && message.chunk_index + 1 != message.chunk_count)
                        {
                            tracing::debug!(message_type = message_type.as_str_name(), message = %counts, diagnostics = %engine.diagnostics(std::time::Instant::now()), "Sync rx");
                        }
                    }
                    engine.handle_message(message_type, payload, std::time::Instant::now())
                }
                SyncWorkerInput::RequestRound => {
                    if engine.request_round() {
                        tracing::info!("Sync: round requested on the live session");
                    } else {
                        tracing::info!(
                            "Sync: a round was requested but this session runs a single round"
                        );
                    }
                    Ok(())
                }
                SyncWorkerInput::Cancel => {
                    engine.cancel();
                    return;
                }
            };
            if let Err(error) = result {
                if cfg!(debug_assertions) {
                    tracing::warn!(error = %error, diagnostics = %engine.diagnostics(std::time::Instant::now()), "Sync input rejected");
                }
                if !keep_going(error, &engine, &mut retry, &output_tx) {
                    return;
                }
                continue;
            }
            let progress = engine.progress();
            if progress != last_progress {
                if cfg!(debug_assertions) {
                    tracing::info!(diagnostics = %engine.diagnostics(std::time::Instant::now()), "Sync progress");
                }
                last_progress = progress;
                if output_tx
                    .blocking_send(SyncWorkerOutput::Progress(progress))
                    .is_err()
                {
                    return;
                }
            }
            if !engine.is_complete() {
                round_complete_reported = false;
            }
        }
    });
    SyncWorker {
        input,
        outputs,
        cancelled,
        lost_input,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, reason = "fixture setup in a test")]

    use super::*;
    use kryptopass_identity::DeviceIdentity;
    use kryptopass_sync::{Fingerprint, KeyTrust, SyncError, TrustSource};
    use std::os::unix::fs::PermissionsExt as _;

    struct Both([PublicIdentity; 2]);

    impl TrustSource for Both {
        fn lookup(&self, device: DeviceId) -> Result<Option<PublicIdentity>, SyncError> {
            Ok(self.0.iter().find(|peer| peer.device_id == device).copied())
        }
    }

    struct NoKeys;

    impl KeyTrust for NoKeys {
        fn verify(&self, _: &Fingerprint, _: &[u8], _: &[u8]) -> Result<bool, SyncError> {
            Ok(false)
        }

        fn is_revoked(&self, _: &Fingerprint) -> Result<bool, SyncError> {
            Ok(false)
        }

        fn is_accepted(&self, _: &Fingerprint) -> Result<bool, SyncError> {
            Ok(false)
        }
    }

    async fn next_hello(worker: &mut SyncWorker) -> proto::SyncHello {
        loop {
            match worker.outputs.recv().await.expect("the worker goes on") {
                SyncWorkerOutput::Outbound(SyncOutbound::Hello(hello)) => return hello,
                SyncWorkerOutput::Failed(error) => panic!("Sync ended: {error}"),
                _ => {}
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sync_starts_again_after_a_failure() {
        let directory = std::env::temp_dir().join(format!("kp-sync-worker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("create directory");
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
            .expect("restrict directory");
        let own = Arc::new(DeviceIdentity::from_seed_material(&[1; 32], &[2; 32]));
        let peer = DeviceIdentity::from_seed_material(&[3; 32], &[4; 32]).public_identity();
        let store =
            kryptopass_store::SqliteStore::open(directory.join("vault.sqlite"), Arc::clone(&own))
                .expect("open store");
        let binding = SyncSessionBinding::new(
            Box::new(store),
            Box::new(Both([own.public_identity(), peer])),
            Box::new(NoKeys),
            vec![Fingerprint::new(vec![0xe1; 20]).expect("fingerprint")],
        )
        .with_automatic_rounds();
        let mut worker = spawn_sync_worker(binding, own.device_id(), peer, true);
        next_hello(&mut worker).await;

        let unexpected = proto::SyncAck::default();
        worker
            .input
            .send(SyncWorkerInput::Message(
                proto::MessageType::SyncAck,
                MessagePayload::SyncAck(unexpected),
            ))
            .expect("send a message out of place");
        let failed_at = std::time::Instant::now();
        next_hello(&mut worker).await;
        assert!(
            failed_at.elapsed() >= Duration::from_secs(4),
            "it must wait"
        );

        worker.report_lost_input();
        worker
            .input
            .send(SyncWorkerInput::RequestRound)
            .expect("wake the worker");
        worker
            .input
            .send(SyncWorkerInput::RequestRound)
            .expect("ask again while it waits");
        next_hello(&mut worker).await;
        drop(worker);
        let _ = std::fs::remove_dir_all(&directory);
    }
}
