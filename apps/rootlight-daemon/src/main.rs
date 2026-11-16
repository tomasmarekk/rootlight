//! Rootlight per-user daemon process entry point.
//!
//! The binary owns process-lifetime writer arbitration and accepts bounded local
//! control connections; request semantics stay in `rootlight-daemon-core`.

#![forbid(unsafe_code)]

mod first_slice;
mod graph_projection;
mod typescript_programs;

use std::{
    env,
    io::{self, Write as _},
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
    time::{Duration, Instant},
};

use first_slice::FirstSliceDaemon;
use rootlight_daemon_core::{
    ClientConnectionAdmissions, ControlService, DaemonLifecycle, DaemonLimits, DaemonOrchestrator,
    DaemonState, DiagnosticActor, FirstSliceIpcHandler, HealthStatus, JournalActor,
    OrchestratorSenders, handle_connection_async_with_first_slice,
};
use rootlight_ipc::{AsyncLocalListener, FrameCodec};
use rootlight_observability::{
    ShutdownPhase, SpanKind, Telemetry, TelemetryOutcome, TelemetryOutput,
};
use rootlight_operations::{CatalogWriterLock, OperationJournal};
use rootlight_runtime::{
    COORDINATED_START_SIGNAL_ENV, COORDINATED_START_SIGNAL_VERSION, CoordinatedStartupSignal,
    DiscoveryRecord, RuntimePaths,
    startup_diagnostics::{self, StartupStage},
};
use rootlight_service::FirstSliceStoragePolicy;

const MAX_USER_CONFIG_BYTES: u64 = 256 * 1024;
const COMPILER_POLICY_LOAD_TIMEOUT: Duration = Duration::from_secs(60);

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            Telemetry::new(TelemetryOutput::StderrJson).record_daemon_failed();
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), DaemonError> {
    let mode = validate_arguments()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(DaemonError::AsyncRuntime)?;
    runtime.block_on(run_async(mode))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonMode {
    Normal,
    Coordinated,
    CoordinatedSupervised,
    Supervised,
}

fn validate_arguments() -> Result<DaemonMode, DaemonError> {
    let mut arguments = env::args_os().skip(1);
    match (arguments.next(), arguments.next()) {
        (None, None) => Ok(DaemonMode::Normal),
        (Some(argument), None) if argument == "--coordinated-start" => Ok(DaemonMode::Coordinated),
        (Some(argument), None) if argument == "--coordinated-stdio" => {
            Ok(DaemonMode::CoordinatedSupervised)
        }
        (Some(argument), None) if argument == "--supervised-stdio" => Ok(DaemonMode::Supervised),
        _ => Err(DaemonError::InvalidArguments),
    }
}

async fn run_async(mode: DaemonMode) -> Result<(), DaemonError> {
    let paths = runtime_paths()?;
    paths.prepare_owner()?;
    startup_diagnostics::initialize(&paths);
    let storage_policy = load_storage_policy(&paths)?;
    let compiler_policy_deadline = Instant::now()
        .checked_add(COMPILER_POLICY_LOAD_TIMEOUT)
        .ok_or(DaemonError::Configuration)?;
    let typescript_providers = typescript_programs::load(
        &paths,
        &rootlight_service::Cancellation::with_deadline(compiler_policy_deadline),
    )
    .map_err(|_| DaemonError::Configuration)?;
    let _launch = if matches!(
        mode,
        DaemonMode::Coordinated | DaemonMode::CoordinatedSupervised
    ) {
        None
    } else {
        Some(paths.acquire_launch_lock()?)
    };

    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| DaemonError::RandomUnavailable)?;
    let _writer = CatalogWriterLock::acquire(&paths.writer_lock_path(), nonce)?;
    cleanup_prior_instance(&paths)?;
    let endpoint = paths.endpoint(nonce)?;
    let catalog_path = paths.operation_journal_path();
    startup_diagnostics::record(StartupStage::JournalOpen);
    let journal = Arc::new(OperationJournal::open(&catalog_path)?);
    startup_diagnostics::record(StartupStage::JournalReady);
    let limits = DaemonLimits::default();
    let telemetry = Arc::new(Telemetry::new(TelemetryOutput::StderrJson));
    let state = Arc::new(DaemonState::starting_with_telemetry(telemetry));
    state.set_catalog_status(HealthStatus::Healthy);
    let actor = JournalActor::start_with_state(
        Arc::clone(&journal),
        limits.control_queue_limit(),
        usize::try_from(limits.operation_queue_limit()).map_err(|_| DaemonError::InvalidLimits)?,
        Arc::clone(&state),
    )?;
    let actor_handle = actor.handle();
    let startup_signal = coordinated_startup_signal_publisher(mode);
    let (first_slice, first_slice_workers) = FirstSliceDaemon::start_durable_with_policy(
        actor_handle.clone(),
        paths.state_dir(),
        storage_policy,
        Arc::clone(&state),
        startup_signal,
        typescript_providers,
    )
    .await?;
    let first_slice: Arc<dyn FirstSliceIpcHandler> = Arc::new(first_slice);
    let mut orchestrator =
        DaemonOrchestrator::new(actor_handle.clone(), Arc::clone(&state), limits)?;
    let service = ControlService::with_state(journal, nonce, Arc::clone(&state), limits)
        .with_catalog_path(catalog_path);
    let (service, diagnostic_actor): (ControlService, DiagnosticActor) =
        service.with_diagnostic_actor()?;
    let service = Arc::new(service);
    let listener = Arc::new(AsyncLocalListener::bind(endpoint.clone())?);
    startup_diagnostics::record(StartupStage::ListenerReady);
    let discovery = DiscoveryRecord::new(&paths, std::process::id(), &endpoint, nonce)?;
    state.set_endpoint_status(HealthStatus::Healthy);
    paths.publish(&discovery)?;
    startup_diagnostics::record(StartupStage::DiscoveryPublished);
    let discovery = DiscoveryGuard::new(paths, nonce);

    let connection_slots = Arc::new(tokio::sync::Semaphore::new(
        usize::try_from(limits.connection_limit()).map_err(|_| DaemonError::InvalidLimits)?,
    ));
    let client_connections = Arc::new(ClientConnectionAdmissions::new(limits));
    let mut connections = tokio::task::JoinSet::new();
    let command_capacity =
        usize::try_from(limits.operation_queue_limit()).map_err(|_| DaemonError::InvalidLimits)?;
    let (submission_tx, mut submission_rx) = tokio::sync::mpsc::channel(command_capacity);
    let command_senders = OrchestratorSenders::new(submission_tx);
    let shutdown = shutdown_signal(mode);
    tokio::pin!(shutdown);

    let run_failure = loop {
        tokio::select! {
            _ = &mut shutdown => break None,
            event = orchestrator.next_event(), if !orchestrator.is_idle() => {
                let event = match event {
                    Ok(event) => event,
                    Err(error) => {
                        state.set_journal_healthy(false);
                        break Some(error.into());
                    }
                };
                if let Err(error) = orchestrator.process_event(event).await {
                    state.set_journal_healthy(false);
                    break Some(error.into());
                }
            }
            submission = submission_rx.recv() => {
                let Some(admission) = submission else { continue; };
                if let Err(error) = orchestrator.submit(admission).await
                    && error.is_fatal_submission_failure()
                {
                    state.set_journal_healthy(false);
                    break Some(error.into());
                }
            }
            // Reap before accepting: completed handlers release connection permits
            // before JoinSet removes their retained task output.
            joined = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(_)) = joined {
                    state.telemetry().record_connection_task_failed();
                }
            }
            accepted = listener.accept() => {
                let stream = match accepted {
                    Ok(stream) => stream,
                    Err(error) => break Some(error.into()),
                };
                let permit = match Arc::clone(&connection_slots).try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        state.telemetry().record_connection_rejected();
                        continue;
                    }
                };
                state.connection_started();
                let service = Arc::clone(&service);
                let actor = actor_handle.clone();
                let commands = command_senders.clone();
                let client_connections = Arc::clone(&client_connections);
                let first_slice = Arc::clone(&first_slice);
                let state = Arc::clone(&state);
                connections.spawn(async move {
                    let _permit = permit;
                    let mut stream = stream;
                    let result = handle_connection_async_with_first_slice(
                        service,
                        actor,
                        commands,
                        client_connections,
                        first_slice,
                        FrameCodec::default(),
                        &mut stream,
                    )
                    .await;
                    state.connection_finished();
                    result
                });
            }
        }
    };

    let shutdown_deadline = tokio::time::Instant::now() + limits.shutdown_grace();
    state.set_lifecycle(DaemonLifecycle::Draining);
    diagnostic_actor.stop();
    drop(discovery);
    drop(listener);
    drop(command_senders);
    drop(first_slice);
    let drain = async {
        let mut submissions_closed = false;
        loop {
            let handlers_done = state.active_connections() == 0 && connections.is_empty();
            if handlers_done && submissions_closed {
                break;
            }
            tokio::select! {
                submission = submission_rx.recv(), if !submissions_closed => {
                    match submission {
                        Some(admission) => {
                            let _ = orchestrator.submit(admission).await;
                        }
                        None => submissions_closed = true,
                    }
                }
                joined = connections.join_next(), if !connections.is_empty() => {
                    if let Some(Err(_)) = joined {
                        state.telemetry().record_connection_task_failed();
                    }
                }
                event = orchestrator.next_event(), if !orchestrator.is_idle() => {
                    let event = event?;
                    orchestrator.process_event(event).await?;
                }
            }
        }
        orchestrator.shutdown_until(shutdown_deadline).await
    };
    let stop_workers = async {
        first_slice_workers
            .stop(shutdown_deadline)
            .await
            .map_err(DaemonError::from)
    };
    let drain_connections = async { drain.await.map_err(DaemonError::from) };
    let drain_result = tokio::time::timeout_at(shutdown_deadline, async {
        tokio::try_join!(
            observe_shutdown_phase(
                state.telemetry(),
                ShutdownPhase::ServiceWorkers,
                stop_workers
            ),
            observe_shutdown_phase(
                state.telemetry(),
                ShutdownPhase::ControlDrain,
                drain_connections
            ),
        )?;
        Ok::<(), DaemonError>(())
    })
    .await
    .map_err(|_| DaemonError::ShutdownTimedOut)
    .and_then(std::convert::identity);
    let actor_result = observe_shutdown_phase(state.telemetry(), ShutdownPhase::Journal, async {
        match actor.join_until(shutdown_deadline).await {
            Err(rootlight_daemon_core::ServiceError::RequestTimedOut) => {
                Err(DaemonError::ShutdownTimedOut)
            }
            result => result.map_err(DaemonError::from),
        }
    })
    .await;
    actor_result?;
    if let Some(error) = run_failure {
        return Err(error);
    }
    drain_result
}

async fn observe_shutdown_phase(
    telemetry: Arc<Telemetry>,
    phase: ShutdownPhase,
    work: impl std::future::Future<Output = Result<(), DaemonError>>,
) -> Result<(), DaemonError> {
    let span = telemetry.start_span(SpanKind::DaemonShutdownPhase { phase });
    let result = work.await;
    let outcome = match &result {
        Ok(()) => TelemetryOutcome::Succeeded,
        Err(
            DaemonError::ShutdownTimedOut
            | DaemonError::FirstSlice(first_slice::FirstSliceHostError::ShutdownTimedOut),
        ) => TelemetryOutcome::TimedOut,
        Err(_) => TelemetryOutcome::Failed,
    };
    span.finish(outcome, None);
    result
}

fn load_storage_policy(paths: &RuntimePaths) -> Result<FirstSliceStoragePolicy, DaemonError> {
    let contents = paths.read_user_config(MAX_USER_CONFIG_BYTES)?;
    let contents = contents
        .as_deref()
        .map(std::str::from_utf8)
        .transpose()
        .map_err(|_| DaemonError::Configuration)?;
    FirstSliceStoragePolicy::resolve_user_config(
        contents,
        first_slice::DEFAULT_GENERATION_RETENTION,
    )
    .map_err(|_| DaemonError::Configuration)
}

fn coordinated_startup_signal_publisher(
    mode: DaemonMode,
) -> Option<fn(CoordinatedStartupSignal) -> io::Result<()>> {
    let coordinated = matches!(
        mode,
        DaemonMode::Coordinated | DaemonMode::CoordinatedSupervised
    );
    let requested = env::var_os(COORDINATED_START_SIGNAL_ENV)
        .is_some_and(|value| value == COORDINATED_START_SIGNAL_VERSION);
    (coordinated && requested).then_some(publish_coordinated_startup_signal)
}

fn publish_coordinated_startup_signal(signal: CoordinatedStartupSignal) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(&[signal.to_byte()])?;
    stdout.flush()
}

async fn shutdown_signal(mode: DaemonMode) {
    if matches!(
        mode,
        DaemonMode::CoordinatedSupervised | DaemonMode::Supervised
    ) {
        supervised_shutdown().await;
        return;
    }
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    result = tokio::signal::ctrl_c() => { let _ = result; }
                    _ = terminate.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(windows)]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn supervised_shutdown() {
    // Group interrupts belong to the supervising CLI tree; retained stdin
    // remains the exact authority that lets this daemon clean up discovery.
    let mut command = Box::pin(supervised_shutdown_command());
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let Ok(mut interrupt) = signal(SignalKind::interrupt()) else {
            command.await;
            return;
        };
        loop {
            tokio::select! {
                () = &mut command => return,
                received = interrupt.recv() => {
                    if received.is_none() {
                        command.await;
                        return;
                    }
                }
            }
        }
    }
    #[cfg(windows)]
    {
        let mut ctrl_c = tokio::signal::windows::ctrl_c().ok();
        let mut ctrl_break = tokio::signal::windows::ctrl_break().ok();
        loop {
            tokio::select! {
                () = &mut command => return,
                () = receive_supervised_ctrl_c(&mut ctrl_c) => {}
                () = receive_supervised_ctrl_break(&mut ctrl_break) => {}
            }
        }
    }
}

async fn supervised_shutdown_command() {
    use tokio::io::AsyncReadExt as _;

    let mut input = tokio::io::stdin();
    let mut byte = [0_u8; 1];
    let mut command = Vec::with_capacity(16);
    loop {
        match input.read(&mut byte).await {
            Ok(0) | Err(_) => return,
            Ok(_) if byte[0] == b'\n' => {
                if command == b"shutdown" {
                    return;
                }
                command.clear();
            }
            Ok(_) if command.len() < 16 => command.push(byte[0]),
            Ok(_) => command.clear(),
        }
    }
}

#[cfg(windows)]
async fn receive_supervised_ctrl_c(signal: &mut Option<tokio::signal::windows::CtrlC>) {
    let Some(signal) = signal else {
        std::future::pending().await
    };
    if signal.recv().await.is_none() {
        std::future::pending().await
    }
}

#[cfg(windows)]
async fn receive_supervised_ctrl_break(signal: &mut Option<tokio::signal::windows::CtrlBreak>) {
    let Some(signal) = signal else {
        std::future::pending().await
    };
    if signal.recv().await.is_none() {
        std::future::pending().await
    }
}

fn cleanup_prior_instance(paths: &RuntimePaths) -> Result<(), DaemonError> {
    let record = match paths.discover() {
        Ok(record) => record,
        Err(rootlight_runtime::RuntimeError::Io(source))
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    paths.remove_stale_endpoint(record.instance_nonce())?;
    paths.remove_discovery_if_matches(record.instance_nonce())?;
    Ok(())
}

fn runtime_paths() -> Result<RuntimePaths, DaemonError> {
    match (
        env::var_os("ROOTLIGHT_STATE_DIR"),
        env::var_os("ROOTLIGHT_RUNTIME_DIR"),
    ) {
        (None, None) => RuntimePaths::resolve().map_err(DaemonError::Runtime),
        (Some(state), Some(runtime)) if !state.is_empty() && !runtime.is_empty() => {
            RuntimePaths::new(PathBuf::from(state), PathBuf::from(runtime))
                .map_err(DaemonError::Runtime)
        }
        _ => Err(DaemonError::IncompletePathOverride),
    }
}

struct DiscoveryGuard {
    paths: RuntimePaths,
    nonce: [u8; 16],
}

impl DiscoveryGuard {
    const fn new(paths: RuntimePaths, nonce: [u8; 16]) -> Self {
        Self { paths, nonce }
    }
}

impl Drop for DiscoveryGuard {
    fn drop(&mut self) {
        let _ = self.paths.remove_discovery_if_matches(self.nonce);
    }
}

#[derive(Debug, thiserror::Error)]
enum DaemonError {
    #[error("daemon arguments are invalid")]
    InvalidArguments,
    #[error("daemon path overrides must provide both state and runtime directories")]
    IncompletePathOverride,
    #[error("secure random source is unavailable")]
    RandomUnavailable,
    #[error("daemon async runtime setup failed")]
    AsyncRuntime(#[source] std::io::Error),
    #[error("daemon resource limits are invalid")]
    InvalidLimits,
    #[error("daemon configuration is invalid")]
    Configuration,
    #[error("daemon shutdown timed out")]
    ShutdownTimedOut,
    #[error("daemon orchestration failed")]
    Service(#[from] rootlight_daemon_core::ServiceError),
    #[error("daemon first-slice setup failed")]
    FirstSlice(#[from] first_slice::FirstSliceHostError),
    #[error("daemon runtime setup failed")]
    Runtime(#[from] rootlight_runtime::RuntimeError),
    #[error("operation journal setup failed")]
    Operations(#[from] rootlight_operations::OperationError),
    #[error("local transport failed")]
    Ipc(#[from] rootlight_ipc::IpcError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn daemon_arguments_select_explicit_modes() {
        assert_ne!(DaemonMode::Normal, DaemonMode::Supervised);
        assert_ne!(DaemonMode::Coordinated, DaemonMode::Supervised);
        assert_ne!(DaemonMode::Coordinated, DaemonMode::CoordinatedSupervised);
    }

    #[tokio::test]
    async fn shutdown_observation_preserves_results_and_classifies_timeouts() {
        for (result, expected) in [
            (Ok(()), TelemetryOutcome::Succeeded),
            (Err(DaemonError::Configuration), TelemetryOutcome::Failed),
            (
                Err(DaemonError::ShutdownTimedOut),
                TelemetryOutcome::TimedOut,
            ),
            (
                Err(DaemonError::FirstSlice(
                    first_slice::FirstSliceHostError::ShutdownTimedOut,
                )),
                TelemetryOutcome::TimedOut,
            ),
        ] {
            let telemetry = Arc::new(Telemetry::default());
            let original = result.as_ref().err().map(ToString::to_string);
            let observed = observe_shutdown_phase(
                Arc::clone(&telemetry),
                ShutdownPhase::ServiceWorkers,
                std::future::ready(result),
            )
            .await;
            assert_eq!(observed.as_ref().err().map(ToString::to_string), original);
            let snapshot = telemetry.snapshot();
            assert_eq!(snapshot.traces.len(), 1);
            assert_eq!(snapshot.logs.len(), 2);
            assert_eq!(snapshot.traces[0].outcome, expected);
        }
    }

    #[tokio::test]
    async fn shutdown_observation_records_a_dropped_pending_waiter() {
        let telemetry = Arc::new(Telemetry::default());
        tokio::select! {
            biased;
            _ = observe_shutdown_phase(Arc::clone(&telemetry), ShutdownPhase::Journal, std::future::pending()) => {
                panic!("pending journal wait cannot complete");
            }
            () = std::future::ready(()) => {}
        }
        let snapshot = telemetry.snapshot();
        assert_eq!(snapshot.traces.len(), 1);
        assert_eq!(snapshot.logs.len(), 2);
        assert_eq!(
            snapshot.traces[0].kind,
            SpanKind::DaemonShutdownPhase {
                phase: ShutdownPhase::Journal
            }
        );
        assert_eq!(snapshot.traces[0].outcome, TelemetryOutcome::Abandoned);
    }

    #[test]
    fn storage_policy_errors_are_source_redacted_and_loaded_after_owner_preparation() {
        let root = TempDir::new().expect("temporary root exists");
        let paths = RuntimePaths::new(root.path().join("state"), root.path().join("runtime"))
            .expect("runtime paths are valid");
        assert!(load_storage_policy(&paths).is_err());
        paths.prepare_owner().expect("owner paths prepare");
        {
            let mut output =
                rootlight_runtime::PrivateOutputFile::create(&paths.user_config_path())
                    .expect("private config fixture creates");
            output
                .write_all(b"version = \"invalid\"\n")
                .expect("invalid config fixture writes");
            output.commit().expect("private config fixture commits");
        }

        let error = load_storage_policy(&paths).expect_err("invalid config is rejected");
        assert_eq!(error.to_string(), "daemon configuration is invalid");
        assert!(
            !error
                .to_string()
                .contains(root.path().to_string_lossy().as_ref())
        );
    }
}
