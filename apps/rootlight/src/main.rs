//! Rootlight command-line entry point.
//!
//! Argument parsing and JSON rendering stay at this edge; daemon and standalone
//! modes execute the same typed control and orchestration contracts.

#![forbid(unsafe_code)]

mod web_service;

use std::{
    env, fs,
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::{Duration, Instant},
};

use rootlight_build::BuildIdentity;
use rootlight_client::{
    Client, ClientError, ConnectPolicy, DaemonLifecycle as ClientDaemonLifecycle,
    DetachedArtifactSignature, DetachedUpdateSignature, DiagnosticsQuick, DiagnosticsReport,
    FilesystemUpdateError, FilesystemUpdateOutcome, GenerationSelector as ClientGenerationSelector,
    Health, HealthStatus as ClientHealthStatus, MAX_UPDATE_ARTIFACT_BYTES,
    MAX_UPDATE_LICENSE_BUNDLE_BYTES, MAX_UPDATE_METADATA_BYTES, MAX_UPDATE_PROVENANCE_BYTES,
    MAX_UPDATE_SBOM_BYTES, OperationKind, OperationStage, OperationStatus, PackageInstallOutcome,
    PackageUninstallOutcome, ProcessCandidateHealthCheck, RecoveryClass, RepositoryIndex,
    RepositoryIndexCompletion, RepositoryIndexMode, RepositoryList, RepositoryOperationAction,
    RepositoryOperationStatus, RepositoryStatus, RequestTimeout,
    ResourcePressure as ClientResourcePressure, SupportBundle as ClientSupportBundle,
    TrustedUpdatePolicy, UPDATE_HEALTH_STATE_DIR_ENV, UpdateContext, UpdateInputPaths,
    UpdatePublicKey, UpdateRuntimeStatus, UpdateSignatures, UpdateSupportingEvidence,
    VerifiedUpdate, apply_update_package, install_package_with_policy, recover_update,
    uninstall_package, update_runtime_status, verify_update_with_evidence,
};
use rootlight_daemon_core::{
    ControlRequest, ControlResponse, ControlService, DaemonLifecycle, DaemonLimits,
    DaemonOrchestrator, DaemonState, DiagnosticOutcome as DomainDiagnosticOutcome,
    DiagnosticsQuick as DomainDiagnosticsQuick, HealthStatus as DomainHealthStatus, JournalActor,
    OperationPreparationError, PreparedOperationSubmission,
    ResourcePressure as DomainResourcePressure, ServiceError, SupportBundle as DomainSupportBundle,
};
use rootlight_error::{DetailKey, ErrorCode, NextAction, PublicError, PublicValue, SafeLabel};
use rootlight_ids::{ContentHash, GenerationId, OperationId, RepositoryId, content_hash};
use rootlight_operations::{
    CancellationAuthority, CatalogWriterLock, ClientInstanceId, GenerationRepairCandidate,
    MAX_REPAIR_CANDIDATES, OperationJournal, OperationRecord, OperationStage as JournalStage,
    OperationState as JournalState, RecoveryClass as JournalRecoveryClass, RepairAction,
    RepairPlan, plan_catalog_repair,
};
use rootlight_runtime::{PrivateOutputFile, RuntimeError, RuntimePaths, UpdateHealthProbeFailure};
#[cfg(test)]
use rootlight_service::CancellationReason;
use rootlight_service::{
    Cancellation, CodeLocateResult, FirstSliceError, FirstSliceIndexReceipt, FirstSliceService,
    FirstSliceStoragePolicy, LocateMode, QueryResponse, RUNTIME_TRACE_SCHEMA_VERSION,
    RuntimeTraceLimits, RuntimeTraceOverlay, SharedGenerationExpectation, SharedGenerationLimits,
    SourceReadQueryResult, SymbolExplainResult,
};
use serde::{Deserialize, Serialize};
use sysinfo::{ProcessesToUpdate, System};

const CLI_CONTRACT_VERSION: &str = "1.0";
// Local IPC authenticates the OS account. Short-lived operation commands then
// declare one stable CLI identity so a later invocation can cancel work from an
// earlier invocation. MCP and library clients keep their independent identities.
const CLI_CLIENT_INSTANCE_ID: [u8; 16] = *b"rootlight-cli-v1";
const FIRST_SLICE_DEMO_CONTRACT_VERSION: &str = "1.0";
const HARD_MAX_CLI_JSON_BYTES: usize = 4 * 1024 * 1024;
const SHARED_GENERATION_RECEIPT_SCHEMA: &str = "rootlight.shared-generation-receipt/1";
const RUNTIME_TRACE_RECEIPT_SCHEMA: &str = "rootlight.runtime-trace-receipt/1";
const SHARED_GENERATION_RETENTION: usize = 8;
const MAX_USER_CONFIG_BYTES: u64 = 256 * 1024;
const MAX_REPAIR_INVENTORY_BYTES: u64 = 2 * 1024 * 1024;
const DAEMON_UNINSTALL_STOP_TIMEOUT: Duration = Duration::from_secs(10);
const DAEMON_UNINSTALL_POLL_INTERVAL: Duration = Duration::from_millis(100);
const INITIAL_REPOSITORY_INDEX_POLL_MS: u32 = 250;
const MIN_REPOSITORY_INDEX_POLL_MS: u32 = 50;
const MAX_REPOSITORY_INDEX_POLL_MS: u32 = 30_000;
const REPOSITORY_INDEX_POLL_TRANSPORT_GRACE: Duration = Duration::from_millis(250);
const REPOSITORY_INDEX_STATUS_TIMEOUT_RETRIES: u8 = 2;
const REPOSITORY_INDEX_CANCEL_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_UPDATE_CONTEXT_BYTES: u64 = 64 * 1024;
const MAX_UPDATE_KEY_FILE_BYTES: u64 = 256;
const MAX_UPDATE_CHECKSUM_FILE_BYTES: u64 = 512;
const UPDATE_CATALOG_SCHEMA: u32 = 3;
const UPDATE_PROTOCOL_MAJOR: u32 = 1;
const UPDATE_PROTOCOL_MINOR: u32 = 7;
const INSTALL_VERSIONS_DIRECTORY: &str = "versions";
const FIRST_SLICE_SOURCE_BEFORE: &str = "pub fn answer() -> u32 {\n    42\n}\n";
const FIRST_SLICE_SOURCE_AFTER: &str = "pub fn answer() -> u32 {\n    43\n}\n";
const CLI_HELP: &str = "\
Rootlight

Usage:
  rootlight <command> [options]

Repository commands:
  repo index <root> [--mode auto|structural|deep|rebuild] [--attached|--detached]
  repo list [--max-results <count>] [--query <text>]
  repo status <repository-id> [--generation active|<generation-id>]
  operation status <operation-id> [--wait-ms <ms>] [--after-revision <revision>]
  operation cancel <operation-id>

  Repository indexing is detached by default. Use --attached to wait for completion.

Service commands:
  web [--no-open]
  service <install|start|status|stop|restart|uninstall>
  health [--json]
  diagnostics quick
  diagnostics full --repo <repository-id>
  diagnostics storage --repo <repository-id> [--scrub]
  diagnostics adapter <language>
  diagnostics network-audit
  support-bundle [--repo <repository-id>] --output <file>
  repair [--repo <repository-id>] --dry-run <action> [--inventory <file>]
  update <install|uninstall|apply|recover|status|verify> [options]

Discovery:
  --help [--json]
  --version [--json]
";

fn main() -> ExitCode {
    let arguments = env::args_os().skip(1).collect::<Vec<_>>();
    if is_update_health_probe(&arguments) {
        return match execute_update_health_probe() {
            Ok(result) => render_success(result),
            Err(error) => ExitCode::from(render_update_health_probe_failure(error)),
        };
    }
    if arguments.first().is_some_and(|argument| argument == "web") {
        return match execute_web(&arguments[1..]) {
            Ok(exit) => exit,
            Err(error) => render_failure(error),
        };
    }
    match discovery_output(&arguments) {
        Some(DiscoveryOutput::Human(output)) => {
            print!("{output}");
            ExitCode::SUCCESS
        }
        Some(DiscoveryOutput::Json(result)) => render_success(*result),
        None => render_execution(run(arguments)),
    }
}

fn is_update_health_probe(arguments: &[std::ffi::OsString]) -> bool {
    matches!(arguments, [argument] if argument == "--update-health-probe")
}

fn render_update_health_probe_failure(error: UpdateHealthProbeError) -> u8 {
    // Keep the existing source-free envelope; only the exact parent-owned
    // probe consumes the stage-specific status instead of public exit families.
    let _ = render_failure(error.error);
    error.failure.exit_code()
}

fn render_execution(result: Result<CommandResult, CliError>) -> ExitCode {
    match result {
        Ok(result) => render_success(result),
        Err(error) => render_failure(error),
    }
}

fn render_success(result: CommandResult) -> ExitCode {
    match render_json(&CliEnvelope::success(result)) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(()) => {
            eprintln!("rootlight: output serialization failed");
            ExitCode::from(ExitFamily::Internal.code())
        }
    }
}

fn render_failure(error: CliError) -> ExitCode {
    let exit = error.exit_family();
    let public_error = match error.public_error() {
        Ok(public_error) => public_error,
        Err(_) => {
            eprintln!("rootlight: public error construction failed");
            return ExitCode::from(ExitFamily::Internal.code());
        }
    };
    let envelope = CliEnvelope::failure(exit, public_error);
    match render_json(&envelope) {
        Ok(json) => eprintln!("{json}"),
        Err(()) => eprintln!("rootlight: output serialization failed"),
    }
    ExitCode::from(exit.code())
}

fn discovery_output(arguments: &[std::ffi::OsString]) -> Option<DiscoveryOutput> {
    let human_help = arguments.is_empty()
        || matches!(arguments, [value] if value == "--help" || value == "help");
    if human_help {
        return Some(DiscoveryOutput::Human(CLI_HELP.to_owned()));
    }
    if matches!(arguments, [value] if value == "--version") {
        return Some(DiscoveryOutput::Human(format!(
            "rootlight {}\n",
            BuildIdentity::current(env!("CARGO_PKG_VERSION")).product_version
        )));
    }
    if matches!(
        arguments,
        [first, second]
            if (first == "--help" && second == "--json")
                || (first == "--json" && second == "--help")
    ) {
        return Some(DiscoveryOutput::Json(Box::new(CommandResult::Help(
            CliHelp::current(),
        ))));
    }
    if matches!(
        arguments,
        [first, second]
            if (first == "--version" && second == "--json")
                || (first == "--json" && second == "--version")
    ) {
        return Some(DiscoveryOutput::Json(Box::new(CommandResult::Version(
            CliVersion::current(),
        ))));
    }
    None
}

enum DiscoveryOutput {
    Human(String),
    Json(Box<CommandResult>),
}

// Keep command execution separate from discovery rendering so help and version
// remain available even when daemon state is absent or damaged.
fn run(arguments: Vec<std::ffi::OsString>) -> Result<CommandResult, CliError> {
    if is_update_health_probe(&arguments) {
        return execute_update_health_probe().map_err(|error| error.error);
    }
    let mut arguments = arguments.into_iter();
    let first = arguments.next().ok_or(CliError::Usage)?;
    let (standalone, command) = if first == "--standalone" {
        (true, arguments.next().ok_or(CliError::Usage)?)
    } else {
        (false, first)
    };
    let trailing = arguments.collect::<Vec<_>>();

    if command == "first-slice-demo" {
        return execute_first_slice_demo(&trailing);
    }
    if command == "repair" {
        return execute_repair(&runtime_paths()?, &trailing);
    }
    if command == "update" {
        return execute_update(&trailing);
    }
    if command == "service" {
        return execute_web_service(&trailing);
    }
    if command == "generation-import" {
        return execute_generation_import(&trailing);
    }
    if command == "web" {
        return Err(CliError::Usage);
    }
    if (command == "generation-export" || command == "runtime-trace-import") && !standalone {
        return Err(CliError::Usage);
    }

    dispatch_after_command_preflight(standalone, &command, &trailing, |standalone| {
        let paths = runtime_paths()?;
        if standalone {
            execute_standalone(&paths, command.to_string_lossy().as_ref(), &trailing)
        } else {
            let client_instance_id = if command == "repo"
                || command == "operation"
                || command == "operation-submit"
                || command == "operation-status"
                || command == "operation-cancel"
            {
                CLI_CLIENT_INSTANCE_ID
            } else {
                let mut identity = [0_u8; 16];
                getrandom::fill(&mut identity).map_err(|_| CliError::RandomUnavailable)?;
                identity
            };
            let client = if command_observes_during_recovery(&command, &trailing) {
                Client::connect_or_start_observing_recovery(
                    &paths,
                    client_instance_id,
                    ConnectPolicy::StartIfMissing,
                )?
            } else {
                Client::connect_or_start(&paths, client_instance_id, ConnectPolicy::StartIfMissing)?
            };
            execute_client(&client, command.to_string_lossy().as_ref(), &trailing)
        }
    })
}

fn command_observes_during_recovery(
    command: &std::ffi::OsStr,
    arguments: &[std::ffi::OsString],
) -> bool {
    matches!((command, arguments), (command, []) if command == "health")
        || matches!((command, arguments), (command, [json]) if command == "health" && json == "--json")
        || matches!((command, arguments), (command, [quick]) if command == "diagnostics" && quick == "quick")
        || matches!((command, arguments), (command, [output, _]) if command == "support-bundle" && output == "--output")
        || matches!((command, arguments), (command, [repository, _, output, _]) if command == "support-bundle" && repository == "--repo" && output == "--output")
}

fn execute_web(arguments: &[std::ffi::OsString]) -> Result<ExitCode, CliError> {
    let open_browser = match arguments {
        [] => true,
        [argument] if argument == "--no-open" => false,
        _ => return Err(CliError::Usage),
    };
    let current = env::current_exe().map_err(CliError::CurrentExecutable)?;
    let executable = web_executable_for(&current)?;
    let paths = runtime_paths()?;
    web_service::start(&paths, &executable)?;
    let url = web_service::browser_entry(&paths)?;
    println!("{}", web_entry_announcement(&url, open_browser));
    if open_browser {
        web_service::open_browser(&url)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn web_entry_announcement(entry_url: &str, open_browser: bool) -> String {
    // Automatic launch hands the capability directly to the browser; only an
    // explicit --no-open request returns it to the operator through stdout.
    if open_browser {
        format!(
            "Rootlight Web UI: http://127.0.0.1:{}",
            rootlight_runtime::WEB_UI_PORT
        )
    } else {
        format!("Rootlight Web UI: {entry_url}")
    }
}

fn execute_web_service(arguments: &[std::ffi::OsString]) -> Result<CommandResult, CliError> {
    let paths = runtime_paths()?;
    let status = match arguments {
        [command] if command == "status" => web_service::status(&paths)?,
        [command] if command == "stop" => web_service::stop(&paths)?,
        [command] if command == "uninstall" => {
            let status = web_service::uninstall(&paths)?;
            stop_sibling_daemon_for_uninstall()?;
            paths.purge_owner()?;
            status
        }
        [command] if command == "install" || command == "start" || command == "restart" => {
            let current = env::current_exe().map_err(CliError::CurrentExecutable)?;
            let executable = web_executable_for(&current)?;
            match command.to_str() {
                Some("install") => web_service::install(&paths, &executable)?,
                Some("start") => web_service::start(&paths, &executable)?,
                Some("restart") => web_service::restart(&paths, &executable)?,
                _ => return Err(CliError::Usage),
            }
        }
        _ => return Err(CliError::Usage),
    };
    Ok(CommandResult::WebService(status))
}

fn web_executable_for(current: &Path) -> Result<PathBuf, CliError> {
    let parent = current.parent().ok_or(CliError::InvalidInstalledLayout)?;
    if current.file_stem().is_none_or(|stem| stem != "rootlight") {
        return Err(CliError::InvalidInstalledLayout);
    }
    Ok(parent.join(format!("rootlight-web{}", env::consts::EXE_SUFFIX)))
}

fn stop_sibling_daemon_for_uninstall() -> Result<(), CliError> {
    let current = env::current_exe().map_err(CliError::CurrentExecutable)?;
    let directory = current.parent().ok_or(CliError::InvalidInstalledLayout)?;
    let daemon = directory.join(daemon_executable_name());
    let deadline = Instant::now()
        .checked_add(DAEMON_UNINSTALL_STOP_TIMEOUT)
        .ok_or(CliError::DaemonUninstallStopTimedOut)?;
    let mut system = System::new();
    let mut termination_requested = false;
    loop {
        system.refresh_processes(ProcessesToUpdate::All, true);
        let mut running = false;
        for process in system.processes().values() {
            let matches_daemon = process
                .exe()
                .is_some_and(|executable| same_executable_path(executable, &daemon));
            if !matches_daemon {
                continue;
            }
            running = true;
            if !termination_requested && !process.kill() {
                return Err(CliError::DaemonUninstallStop(std::io::Error::other(
                    "daemon process termination was rejected",
                )));
            }
        }
        if !running {
            return Ok(());
        }
        termination_requested = true;
        if Instant::now() >= deadline {
            return Err(CliError::DaemonUninstallStopTimedOut);
        }
        std::thread::sleep(DAEMON_UNINSTALL_POLL_INTERVAL);
    }
}

fn same_executable_path(left: &Path, right: &Path) -> bool {
    match (fs::canonicalize(left), fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => {
            #[cfg(windows)]
            {
                left.to_string_lossy()
                    .eq_ignore_ascii_case(&right.to_string_lossy())
            }
            #[cfg(not(windows))]
            {
                left == right
            }
        }
    }
}

fn render_json(value: &CliEnvelope) -> Result<String, ()> {
    let mut output = BoundedJsonBuffer::new(HARD_MAX_CLI_JSON_BYTES);
    serde_json::to_writer(&mut output, value).map_err(|_| ())?;
    String::from_utf8(output.into_bytes()).map_err(|_| ())
}

struct BoundedJsonBuffer {
    bytes: Vec<u8>,
    maximum: usize,
}

impl BoundedJsonBuffer {
    const fn new(maximum: usize) -> Self {
        Self {
            bytes: Vec::new(),
            maximum,
        }
    }

    fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl std::io::Write for BoundedJsonBuffer {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let required = self
            .bytes
            .len()
            .checked_add(buffer.len())
            .ok_or_else(|| std::io::Error::other("CLI JSON output limit exceeded"))?;
        if required > self.maximum {
            return Err(std::io::Error::other("CLI JSON output limit exceeded"));
        }
        self.bytes
            .try_reserve(buffer.len())
            .map_err(|_| std::io::Error::other("CLI JSON output allocation failed"))?;
        self.bytes.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn execute_repair(
    paths: &RuntimePaths,
    arguments: &[std::ffi::OsString],
) -> Result<CommandResult, CliError> {
    let (repository, arguments) = match arguments {
        [repository_flag, repository, trailing @ ..] if repository_flag == "--repo" => {
            (Some(parse_repository(repository)?), trailing)
        }
        _ => (None, arguments),
    };
    let (action, candidates) = match arguments {
        [dry_run, action] if dry_run == "--dry-run" => (parse_repair_action(action)?, Vec::new()),
        [dry_run, action, inventory_flag, inventory_path]
            if dry_run == "--dry-run" && inventory_flag == "--inventory" =>
        {
            (
                parse_repair_action(action)?,
                read_repair_inventory(Path::new(inventory_path))?,
            )
        }
        _ => return Err(CliError::Usage),
    };
    if action == RepairAction::ReconstructCatalogFromManifests && candidates.is_empty() {
        return Err(CliError::InvalidRepairInventory);
    }
    if action != RepairAction::ReconstructCatalogFromManifests && !candidates.is_empty() {
        return Err(CliError::Usage);
    }
    if repository.is_some()
        && matches!(
            action,
            RepairAction::VerifyCatalog | RepairAction::ReconstructCatalogFromManifests
        )
    {
        // The catalog planner has no repository dimension. Keep scoped
        // requests fail-closed until candidates and proposed writes carry one.
        return Err(if candidates.is_empty() {
            CliError::Usage
        } else {
            CliError::InvalidRepairInventory
        });
    }
    let plan = plan_catalog_repair(&paths.operation_journal_path(), action, &candidates)?;
    if repository.is_some()
        && (!plan.affected_generation_ids.is_empty() || !plan.proposed_writes.is_empty())
    {
        return Err(CliError::InvalidRepairInventory);
    }
    Ok(match repository {
        Some(repository) => CommandResult::RepositoryRepairPlan { repository, plan },
        None => CommandResult::RepairPlan(plan),
    })
}

fn parse_repair_action(argument: &std::ffi::OsStr) -> Result<RepairAction, CliError> {
    match argument.to_str() {
        Some("verify-catalog") => Ok(RepairAction::VerifyCatalog),
        Some("verify-generation-headers") => Ok(RepairAction::VerifyGenerationHeaders),
        Some("full-scrub") => Ok(RepairAction::FullScrub),
        Some("select-last-good-generation") => Ok(RepairAction::SelectLastGoodGeneration),
        Some("rebuild-lexical-index") => Ok(RepairAction::RebuildLexicalIndex),
        Some("rebuild-derived-overlays") => Ok(RepairAction::RebuildDerivedOverlays),
        Some("rebuild-repository") => Ok(RepairAction::RebuildRepository),
        Some("reconstruct-catalog") => Ok(RepairAction::ReconstructCatalogFromManifests),
        Some("purge-quarantine") => Ok(RepairAction::PurgeQuarantine),
        _ => Err(CliError::Usage),
    }
}

fn read_repair_inventory(path: &Path) -> Result<Vec<GenerationRepairCandidate>, CliError> {
    let metadata = fs::symlink_metadata(path).map_err(CliError::RepairInventoryRead)?;
    if !metadata.file_type().is_file() {
        return Err(CliError::InvalidRepairInventory);
    }
    if metadata.len() > MAX_REPAIR_INVENTORY_BYTES {
        return Err(CliError::RepairInventoryTooLarge);
    }
    let mut bytes = Vec::new();
    let maximum = MAX_REPAIR_INVENTORY_BYTES
        .checked_add(1)
        .ok_or(CliError::RepairInventoryTooLarge)?;
    fs::File::open(path)
        .map_err(CliError::RepairInventoryRead)?
        .take(maximum)
        .read_to_end(&mut bytes)
        .map_err(CliError::RepairInventoryRead)?;
    if u64::try_from(bytes.len()).map_or(true, |length| length > MAX_REPAIR_INVENTORY_BYTES) {
        return Err(CliError::RepairInventoryTooLarge);
    }
    let inventory: RepairInventory =
        serde_json::from_slice(&bytes).map_err(|_| CliError::InvalidRepairInventory)?;
    if inventory.schema_version != rootlight_operations::REPAIR_SCHEMA_VERSION
        || inventory.candidates.len() > MAX_REPAIR_CANDIDATES
    {
        return Err(CliError::InvalidRepairInventory);
    }
    Ok(inventory.candidates)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RepairInventory {
    schema_version: String,
    candidates: Vec<GenerationRepairCandidate>,
}

fn execute_update(arguments: &[std::ffi::OsString]) -> Result<CommandResult, CliError> {
    match arguments {
        [
            install,
            root_flag,
            install_root,
            artifact_flag,
            artifact_path,
            checksum_flag,
            checksum_path,
            public_key_flag,
            public_key_path,
            key_id_flag,
            key_id,
            channel_flag,
            channel,
        ] if install == "install"
            && root_flag == "--root"
            && artifact_flag == "--artifact"
            && checksum_flag == "--checksum"
            && public_key_flag == "--public-key"
            && key_id_flag == "--key-id"
            && channel_flag == "--channel" =>
        {
            let artifact = PathBuf::from(artifact_path);
            let checksum = read_package_checksum(Path::new(checksum_path), artifact.as_path())?;
            let public_key =
                read_update_hex(Path::new(public_key_path), MAX_UPDATE_KEY_FILE_BYTES)?;
            let policy = TrustedUpdatePolicy::new(
                true,
                key_id
                    .to_str()
                    .ok_or(CliError::InvalidUpdateInput)?
                    .to_owned(),
                UpdatePublicKey::from_hex(&public_key)?,
                channel
                    .to_str()
                    .ok_or(CliError::InvalidUpdateInput)?
                    .to_owned(),
                UPDATE_CATALOG_SCHEMA,
                UPDATE_PROTOCOL_MAJOR,
                UPDATE_PROTOCOL_MINOR,
                0,
            )?;
            Ok(CommandResult::UpdateInstalled(install_package_with_policy(
                Path::new(install_root),
                &artifact,
                &checksum,
                &policy,
            )?))
        }
        [uninstall, root_flag, install_root]
            if uninstall == "uninstall" && root_flag == "--root" =>
        {
            ensure_installed_daemon_absent(Path::new(install_root))?;
            Ok(CommandResult::UpdateUninstalled(uninstall_package(
                Path::new(install_root),
            )?))
        }
        [status] if status == "status" => {
            let install_root = installed_root_from_current_executable()?;
            Ok(CommandResult::UpdateStatus(update_runtime_status(
                &install_root,
            )?))
        }
        [recover] if recover == "recover" => {
            let install_root = installed_root_from_current_executable()?;
            Ok(CommandResult::UpdateRecovered(recover_update(
                &install_root,
            )?))
        }
        [
            apply,
            metadata_flag,
            metadata_path,
            metadata_signature_flag,
            metadata_signature_path,
            artifact_signature_flag,
            artifact_signature_path,
            artifact_flag,
            artifact_path,
            sbom_flag,
            sbom_path,
            provenance_flag,
            provenance_path,
            license_bundle_flag,
            license_bundle_path,
        ] if apply == "apply"
            && metadata_flag == "--metadata"
            && metadata_signature_flag == "--metadata-signature"
            && artifact_signature_flag == "--artifact-signature"
            && artifact_flag == "--artifact"
            && sbom_flag == "--sbom"
            && provenance_flag == "--provenance"
            && license_bundle_flag == "--license-bundle" =>
        {
            let install_root = installed_root_from_current_executable()?;
            let inputs = UpdateInputPaths::new(
                PathBuf::from(metadata_path),
                PathBuf::from(metadata_signature_path),
                PathBuf::from(artifact_signature_path),
                PathBuf::from(artifact_path),
                PathBuf::from(sbom_path),
                PathBuf::from(provenance_path),
                PathBuf::from(license_bundle_path),
            );
            let mut health = ProcessCandidateHealthCheck;
            let paths = runtime_paths()?;
            Ok(CommandResult::UpdateApplied(apply_update_package(
                &install_root,
                paths.state_dir(),
                &inputs,
                &mut health,
            )?))
        }
        _ => execute_update_verify(arguments),
    }
}

fn read_package_checksum(path: &Path, artifact: &Path) -> Result<String, CliError> {
    let bytes = read_bounded_update_input(path, MAX_UPDATE_CHECKSUM_FILE_BYTES)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| CliError::InvalidUpdateInput)?;
    let line = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if line.contains(['\r', '\n']) {
        return Err(CliError::InvalidUpdateInput);
    }
    let (digest, file_name) = line.split_once("  ").ok_or(CliError::InvalidUpdateInput)?;
    let expected_name = artifact
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or(CliError::InvalidUpdateInput)?;
    if file_name != expected_name {
        return Err(CliError::InvalidUpdateInput);
    }
    Ok(digest.to_owned())
}

fn execute_update_verify(arguments: &[std::ffi::OsString]) -> Result<CommandResult, CliError> {
    let [
        verify,
        metadata_flag,
        metadata_path,
        metadata_signature_flag,
        metadata_signature_path,
        artifact_signature_flag,
        artifact_signature_path,
        artifact_flag,
        artifact_path,
        sbom_flag,
        sbom_path,
        provenance_flag,
        provenance_path,
        license_bundle_flag,
        license_bundle_path,
        public_key_flag,
        public_key_path,
        context_flag,
        context_path,
    ] = arguments
    else {
        return Err(CliError::Usage);
    };
    if verify != "verify"
        || metadata_flag != "--metadata"
        || metadata_signature_flag != "--metadata-signature"
        || artifact_signature_flag != "--artifact-signature"
        || artifact_flag != "--artifact"
        || sbom_flag != "--sbom"
        || provenance_flag != "--provenance"
        || license_bundle_flag != "--license-bundle"
        || public_key_flag != "--public-key"
        || context_flag != "--context"
    {
        return Err(CliError::Usage);
    }

    let metadata = read_bounded_update_input(
        Path::new(metadata_path),
        u64::try_from(MAX_UPDATE_METADATA_BYTES).map_err(|_| CliError::UpdateInputTooLarge)?,
    )?;
    let metadata_signature = read_update_hex(
        Path::new(metadata_signature_path),
        MAX_UPDATE_KEY_FILE_BYTES,
    )?;
    let artifact_signature = read_update_hex(
        Path::new(artifact_signature_path),
        MAX_UPDATE_KEY_FILE_BYTES,
    )?;
    let public_key = read_update_hex(Path::new(public_key_path), MAX_UPDATE_KEY_FILE_BYTES)?;
    let context_bytes =
        read_bounded_update_input(Path::new(context_path), MAX_UPDATE_CONTEXT_BYTES)?;
    let context: UpdateContext =
        serde_json::from_slice(&context_bytes).map_err(|_| CliError::InvalidUpdateInput)?;
    let artifact_path = Path::new(artifact_path);
    let artifact_metadata =
        fs::symlink_metadata(artifact_path).map_err(CliError::UpdateInputRead)?;
    if !artifact_metadata.file_type().is_file() {
        return Err(CliError::InvalidUpdateInput);
    }
    if artifact_metadata.len() > MAX_UPDATE_ARTIFACT_BYTES {
        return Err(CliError::UpdateInputTooLarge);
    }
    let mut artifact = fs::File::open(artifact_path).map_err(CliError::UpdateInputRead)?;
    let mut sbom = open_bounded_update_input(Path::new(sbom_path), MAX_UPDATE_SBOM_BYTES)?;
    let mut provenance =
        open_bounded_update_input(Path::new(provenance_path), MAX_UPDATE_PROVENANCE_BYTES)?;
    let mut license_bundle = open_bounded_update_input(
        Path::new(license_bundle_path),
        MAX_UPDATE_LICENSE_BUNDLE_BYTES,
    )?;
    let mut supporting =
        UpdateSupportingEvidence::new(&mut sbom, &mut provenance, &mut license_bundle);
    let verified = verify_update_with_evidence(
        &metadata,
        UpdateSignatures::new(
            DetachedUpdateSignature::from_hex(&metadata_signature)?,
            DetachedArtifactSignature::from_hex(&artifact_signature)?,
            UpdatePublicKey::from_hex(&public_key)?,
        ),
        &mut artifact,
        &mut supporting,
        &context,
    )?;
    Ok(CommandResult::UpdateVerified(verified))
}

fn installed_root_from_current_executable() -> Result<PathBuf, CliError> {
    let executable = env::current_exe().map_err(CliError::CurrentExecutable)?;
    installed_root_for_executable(&executable)
}

fn installed_root_for_executable(executable: &Path) -> Result<PathBuf, CliError> {
    let bin = executable
        .parent()
        .filter(|path| path.file_name().is_some_and(|name| name == "bin"))
        .ok_or(CliError::InvalidInstalledLayout)?;
    let version_root = bin.parent().ok_or(CliError::InvalidInstalledLayout)?;
    let version = version_root
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or(CliError::InvalidInstalledLayout)?;
    let parsed = rootlight_build::version::Version::parse(version)
        .map_err(|_| CliError::InvalidInstalledLayout)?;
    if parsed.to_string() != version {
        return Err(CliError::InvalidInstalledLayout);
    }
    let versions = version_root
        .parent()
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name == INSTALL_VERSIONS_DIRECTORY)
        })
        .ok_or(CliError::InvalidInstalledLayout)?;
    versions
        .parent()
        .map(Path::to_path_buf)
        .ok_or(CliError::InvalidInstalledLayout)
}

fn ensure_installed_daemon_absent(install_root: &Path) -> Result<(), CliError> {
    let requested_root = fs::canonicalize(install_root).map_err(CliError::UpdateInputRead)?;
    if install_owned_daemon_is_running(&requested_root) {
        return Err(CliError::DaemonActiveDuringUninstall);
    }
    let executable_is_requested_install = installed_root_from_current_executable()
        .ok()
        .and_then(|root| fs::canonicalize(root).ok())
        .is_some_and(|root| root == requested_root);
    if !executable_is_requested_install {
        return Ok(());
    }
    let paths = runtime_paths()?;
    classify_uninstall_daemon_probe(
        Client::connect_or_start(&paths, CLI_CLIENT_INSTANCE_ID, ConnectPolicy::ExistingOnly)
            .map(drop),
    )
}

fn install_owned_daemon_is_running(install_root: &Path) -> bool {
    let mut system = System::new();
    system.refresh_processes(ProcessesToUpdate::All, true);
    system.processes().values().any(|process| {
        process
            .exe()
            .is_some_and(|executable| install_owns_daemon_executable(install_root, executable))
    })
}

fn install_owns_daemon_executable(install_root: &Path, executable: &Path) -> bool {
    executable
        .file_name()
        .is_some_and(|name| name == daemon_executable_name())
        && fs::canonicalize(executable).is_ok_and(|executable| executable.starts_with(install_root))
}

#[cfg(windows)]
fn daemon_executable_name() -> &'static str {
    "rootlight-daemon.exe"
}

#[cfg(not(windows))]
fn daemon_executable_name() -> &'static str {
    "rootlight-daemon"
}

fn classify_uninstall_daemon_probe(probe: Result<(), ClientError>) -> Result<(), CliError> {
    match probe {
        Ok(()) => Err(CliError::DaemonActiveDuringUninstall),
        Err(ClientError::DaemonUnavailable) => Ok(()),
        Err(error) => Err(CliError::Client(error)),
    }
}

#[derive(Debug)]
struct UpdateHealthProbeError {
    failure: UpdateHealthProbeFailure,
    error: CliError,
}

impl UpdateHealthProbeError {
    fn preparation(error: impl Into<CliError>) -> Self {
        Self {
            failure: UpdateHealthProbeFailure::PreparationFailed,
            error: error.into(),
        }
    }

    fn daemon_start(error: ClientError) -> Self {
        let failure = match error {
            ClientError::DaemonStartTimedOut => UpdateHealthProbeFailure::DaemonStartTimedOut,
            _ => UpdateHealthProbeFailure::DaemonStartFailed,
        };
        Self {
            failure,
            error: error.into(),
        }
    }
}

fn execute_update_health_probe() -> Result<CommandResult, UpdateHealthProbeError> {
    let temporary = update_health_state_tempdir().map_err(UpdateHealthProbeError::preparation)?;
    let runtime = update_health_runtime_tempdir().map_err(UpdateHealthProbeError::preparation)?;
    let state_dir = env::var_os(UPDATE_HEALTH_STATE_DIR_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|| temporary.path().join("state"));
    if !state_dir.is_absolute() {
        return Err(UpdateHealthProbeError::preparation(
            CliError::InvalidUpdateInput,
        ));
    }
    let paths = RuntimePaths::new(state_dir, runtime.path().to_path_buf())
        .map_err(UpdateHealthProbeError::preparation)?;
    paths
        .prepare_owner()
        .map_err(UpdateHealthProbeError::preparation)?;
    let mut identity = [0_u8; 16];
    getrandom::fill(&mut identity)
        .map_err(|_| UpdateHealthProbeError::preparation(CliError::RandomUnavailable))?;
    let (client, owned) =
        Client::connect_or_start_owned(&paths, identity, ConnectPolicy::StartIfMissing)
            .map_err(UpdateHealthProbeError::daemon_start)?;
    let health = client.health().map_err(|error| UpdateHealthProbeError {
        failure: UpdateHealthProbeFailure::HealthRpcFailed,
        error: error.into(),
    })?;
    if !health.ready {
        return Err(UpdateHealthProbeError {
            failure: UpdateHealthProbeFailure::HealthNotReady,
            error: CliError::HealthProbeNotReady,
        });
    }
    let owned = owned.ok_or(UpdateHealthProbeError {
        failure: UpdateHealthProbeFailure::OwnershipMissing,
        error: CliError::HealthProbeOwnership,
    })?;
    drop(client);
    owned.shutdown().map_err(|error| UpdateHealthProbeError {
        failure: UpdateHealthProbeFailure::ShutdownFailed,
        error: error.into(),
    })?;
    Ok(CommandResult::UpdateHealthProbe { ready: true })
}

fn update_health_state_tempdir() -> Result<tempfile::TempDir, CliError> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("rootlight-update-health-");
    #[cfg(target_os = "macos")]
    {
        // macOS exposes its default temporary directory through the `/var`
        // alias, which the no-follow state boundary intentionally rejects.
        builder
            .tempdir_in(Path::new("/private/tmp"))
            .map_err(CliError::HealthProbeIo)
    }
    #[cfg(not(target_os = "macos"))]
    {
        builder.tempdir().map_err(CliError::HealthProbeIo)
    }
}

fn update_health_runtime_tempdir() -> Result<tempfile::TempDir, CliError> {
    #[cfg(unix)]
    {
        // Unix-domain socket paths have a small platform limit. A package can
        // run from an arbitrarily deep install or CI directory, so keep this
        // isolated, owner-private runtime namespace under a bounded root.
        #[cfg(target_os = "macos")]
        let root = Path::new("/private/tmp");
        #[cfg(not(target_os = "macos"))]
        let root = Path::new("/tmp");
        tempfile::Builder::new()
            .prefix("rlh-")
            .tempdir_in(root)
            .map_err(CliError::HealthProbeIo)
    }
    #[cfg(windows)]
    {
        tempfile::Builder::new()
            .prefix("rootlight-update-health-runtime-")
            .tempdir()
            .map_err(CliError::HealthProbeIo)
    }
}

fn read_update_hex(path: &Path, maximum: u64) -> Result<String, CliError> {
    let bytes = read_bounded_update_input(path, maximum)?;
    let value = std::str::from_utf8(&bytes).map_err(|_| CliError::InvalidUpdateInput)?;
    let value = value.trim_end_matches(['\r', '\n']);
    if value.is_empty() || value.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Err(CliError::InvalidUpdateInput);
    }
    Ok(value.to_owned())
}

fn read_bounded_update_input(path: &Path, maximum: u64) -> Result<Vec<u8>, CliError> {
    let metadata = fs::symlink_metadata(path).map_err(CliError::UpdateInputRead)?;
    if !metadata.file_type().is_file() {
        return Err(CliError::InvalidUpdateInput);
    }
    if metadata.len() > maximum {
        return Err(CliError::UpdateInputTooLarge);
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(CliError::UpdateInputRead)?
        .take(
            maximum
                .checked_add(1)
                .ok_or(CliError::UpdateInputTooLarge)?,
        )
        .read_to_end(&mut bytes)
        .map_err(CliError::UpdateInputRead)?;
    if u64::try_from(bytes.len()).map_or(true, |length| length > maximum) {
        return Err(CliError::UpdateInputTooLarge);
    }
    Ok(bytes)
}

fn open_bounded_update_input(path: &Path, maximum: u64) -> Result<fs::File, CliError> {
    let metadata = fs::symlink_metadata(path).map_err(CliError::UpdateInputRead)?;
    if !metadata.file_type().is_file() {
        return Err(CliError::InvalidUpdateInput);
    }
    if metadata.len() > maximum {
        return Err(CliError::UpdateInputTooLarge);
    }
    fs::File::open(path).map_err(CliError::UpdateInputRead)
}

fn dispatch_after_command_preflight<T>(
    standalone: bool,
    command: &std::ffi::OsStr,
    arguments: &[std::ffi::OsString],
    dispatch: impl FnOnce(bool) -> Result<T, CliError>,
) -> Result<T, CliError> {
    if matches!(
        arguments,
        [output, _] if command == "support-bundle" && output == "--output"
    ) || matches!(
        arguments,
        [repository, _, output, _]
            if command == "support-bundle" && repository == "--repo" && output == "--output"
    ) {
        preflight_support_output()?;
    }
    dispatch(standalone)
}

fn execute_first_slice_demo(arguments: &[std::ffi::OsString]) -> Result<CommandResult, CliError> {
    if !arguments.is_empty() {
        return Err(CliError::Usage);
    }
    let started = Instant::now();
    let fixture = first_slice_demo_tempdir()?;
    let source_directory = fixture.path().join("src");
    fs::create_dir(&source_directory).map_err(CliError::DemoIo)?;
    let source_path = source_directory.join("lib.rs");
    fs::write(&source_path, FIRST_SLICE_SOURCE_BEFORE).map_err(CliError::DemoIo)?;
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(30))
        .ok_or(CliError::Clock)?;
    let cancellation = Cancellation::with_deadline(deadline);
    let mut service = FirstSliceService::new(2)?;

    let first = service.index_rust_fixture(fixture.path(), &cancellation)?;
    let locate = service.code_locate(
        first.generation,
        "answer".to_owned(),
        LocateMode::Exact,
        8,
        0,
        &cancellation,
    )?;
    let hit = locate.data.hits.first().ok_or(CliError::DemoInvariant)?;
    let symbol = hit.symbol.ok_or(CliError::DemoInvariant)?;
    let reference = hit.source.clone().ok_or(CliError::DemoInvariant)?;
    let explain = service.symbol_explain(first.generation, symbol, &cancellation)?;
    let source = service.source_read(first.generation, vec![reference], &cancellation)?;

    fs::write(&source_path, FIRST_SLICE_SOURCE_AFTER).map_err(CliError::DemoIo)?;
    let second = service.index_rust_fixture(fixture.path(), &cancellation)?;
    let second_locate = service.code_locate(
        second.generation,
        "answer".to_owned(),
        LocateMode::Exact,
        8,
        0,
        &cancellation,
    )?;
    let pinned_first = service.code_locate(
        first.generation,
        "answer".to_owned(),
        LocateMode::Exact,
        8,
        0,
        &cancellation,
    )?;
    let second_symbol = second_locate
        .data
        .hits
        .first()
        .map(|hit| hit.symbol)
        .ok_or(CliError::DemoInvariant)?
        .ok_or(CliError::DemoInvariant)?;
    if second.parent != Some(first.generation)
        || service.active_generation() != Some(second.generation)
        || second_symbol != symbol
        || pinned_first.data != locate.data
    {
        return Err(CliError::DemoInvariant);
    }
    let measurements = FirstSliceMeasurements {
        total_wall_micros: elapsed_micros(started),
        first_index_wall_micros: first.elapsed_micros,
        second_index_wall_micros: second.elapsed_micros,
        first_oracle_allocated_bytes: first.oracle_allocated_bytes,
        second_oracle_allocated_bytes: second.oracle_allocated_bytes,
        lexical_index_bytes: None,
        lexical_index_size_status: "unavailable_in_memory_backend",
        peak_rss_bytes: None,
        peak_rss_status: "unavailable_portable_sampler",
        locate: QueryMeasurement::from_response(&locate),
        explain: QueryMeasurement::from_response(&explain),
        source: QueryMeasurement::from_response(&source),
        second_locate: QueryMeasurement::from_response(&second_locate),
        pinned_first: QueryMeasurement::from_response(&pinned_first),
    };
    Ok(CommandResult::FirstSliceDemo(Box::new(
        FirstSliceDemoResult {
            contract_version: FIRST_SLICE_DEMO_CONTRACT_VERSION,
            storage_mode: "ephemeral_sqlite_and_lexical",
            first_freshness: "active_at_query_time",
            retained_first_freshness: "retained_after_update",
            second_freshness: "active",
            first,
            locate,
            explain,
            source,
            second,
            second_locate,
            pinned_first,
            measurements,
        },
    )))
}

fn first_slice_demo_tempdir() -> Result<tempfile::TempDir, CliError> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("rootlight-first-slice-");
    #[cfg(target_os = "macos")]
    {
        // The default macOS temporary path starts with the `/var` alias. Use its
        // canonical root so the demo exercises the same no-follow policy as a repository.
        builder
            .tempdir_in(Path::new("/private/tmp"))
            .map_err(CliError::DemoIo)
    }
    #[cfg(not(target_os = "macos"))]
    {
        builder.tempdir().map_err(CliError::DemoIo)
    }
}

fn execute_client(
    client: &Client,
    command: &str,
    arguments: &[std::ffi::OsString],
) -> Result<CommandResult, CliError> {
    match (command, arguments) {
        ("repo", arguments) => {
            execute_repository_client(client, parse_repository_command(arguments)?)
        }
        ("operation", arguments) => execute_repository_operation_client(
            client,
            parse_repository_operation_command(arguments)?,
        ),
        ("health", []) => Ok(CommandResult::Health(client.health()?)),
        ("health", [json]) if json == "--json" => Ok(CommandResult::Health(client.health()?)),
        ("diagnostics", [quick]) if quick == "quick" => {
            Ok(CommandResult::DiagnosticsQuick(client.diagnostics_quick()?))
        }
        ("diagnostics", [full, repository_flag, repository])
            if full == "full" && repository_flag == "--repo" =>
        {
            Ok(CommandResult::Diagnostics(
                client.diagnostics_full(parse_repository(repository)?)?,
            ))
        }
        ("diagnostics", [storage, repository_flag, repository])
            if storage == "storage" && repository_flag == "--repo" =>
        {
            Ok(CommandResult::Diagnostics(client.diagnostics_storage(
                parse_repository(repository)?,
                false,
            )?))
        }
        ("diagnostics", [storage, repository_flag, repository, scrub])
            if storage == "storage" && repository_flag == "--repo" && scrub == "--scrub" =>
        {
            Ok(CommandResult::Diagnostics(client.diagnostics_storage(
                parse_repository(repository)?,
                true,
            )?))
        }
        ("diagnostics", [adapter, language]) if adapter == "adapter" => {
            let language = language.to_str().ok_or(CliError::Usage)?;
            Ok(CommandResult::Diagnostics(
                client.diagnostics_adapter(language)?,
            ))
        }
        ("diagnostics", [network]) if network == "network-audit" => Ok(CommandResult::Diagnostics(
            client.diagnostics_network_audit()?,
        )),
        ("support-bundle", [output, path]) if output == "--output" => {
            let path = support_output_path(path)?;
            let bundle = client.support_bundle()?;
            write_support_bundle(path, &bundle.archive)?;
            Ok(CommandResult::SupportBundle(support_receipt(&bundle)?))
        }
        ("support-bundle", [repository_flag, repository, output, path])
            if repository_flag == "--repo" && output == "--output" =>
        {
            let path = support_output_path(path)?;
            let bundle = client.support_bundle_for_repository(parse_repository(repository)?)?;
            write_support_bundle(path, &bundle.archive)?;
            Ok(CommandResult::SupportBundle(support_receipt(&bundle)?))
        }
        ("operation-submit", [operation]) => Ok(CommandResult::OperationSubmit(
            client.operation_submit(parse_operation(operation)?)?,
        )),
        ("operation-submit", [operation, flag, timeout_ms]) if flag == "--timeout-ms" => Ok(
            CommandResult::OperationSubmit(client.operation_submit_with_timeout(
                parse_operation(operation)?,
                Some(Duration::from_millis(parse_timeout_ms(timeout_ms)?)),
            )?),
        ),
        ("operation-submit", [operation, flag, deadline_unix_ms])
            if flag == "--deadline-unix-ms" =>
        {
            Ok(CommandResult::OperationSubmit(
                client.operation_submit_detached(
                    parse_operation(operation)?,
                    Some(parse_timestamp_ms(deadline_unix_ms)?),
                )?,
            ))
        }
        (
            "operation-submit",
            [
                operation,
                deadline_flag,
                deadline_unix_ms,
                lease_flag,
                lease_expires_unix_ms,
            ],
        ) if deadline_flag == "--deadline-unix-ms" && lease_flag == "--lease-expires-unix-ms" => {
            Ok(CommandResult::OperationSubmit(
                client.operation_submit_attached(
                    parse_operation(operation)?,
                    Some(parse_timestamp_ms(deadline_unix_ms)?),
                    parse_timestamp_ms(lease_expires_unix_ms)?,
                )?,
            ))
        }
        ("operation-submit", [operation, lease_flag, lease_expires_unix_ms])
            if lease_flag == "--lease-expires-unix-ms" =>
        {
            Ok(CommandResult::OperationSubmit(
                client.operation_submit_attached(
                    parse_operation(operation)?,
                    None,
                    parse_timestamp_ms(lease_expires_unix_ms)?,
                )?,
            ))
        }
        ("operation-status", [operation]) => Ok(CommandResult::OperationStatus(
            client.operation_status(parse_operation(operation)?)?,
        )),
        ("operation-cancel", [operation]) => {
            let (accepted, operation) = client.operation_cancel(parse_operation(operation)?)?;
            Ok(CommandResult::OperationCancel {
                accepted,
                operation,
            })
        }
        _ => Err(CliError::Usage),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum RepositoryCliCommand {
    Index {
        root: String,
        mode: RepositoryIndexMode,
        wait_for_completion: bool,
    },
    List {
        max_results: Option<u32>,
        query: Option<String>,
    },
    Status {
        repository: RepositoryId,
        generation: ClientGenerationSelector,
    },
}

#[derive(Debug, PartialEq, Eq)]
enum RepositoryOperationCliCommand {
    Status {
        operation: OperationId,
        wait_ms: Option<u32>,
        after_revision: Option<u64>,
    },
    Cancel {
        operation: OperationId,
    },
}

fn execute_repository_client(
    client: &Client,
    command: RepositoryCliCommand,
) -> Result<CommandResult, CliError> {
    match command {
        RepositoryCliCommand::Index {
            root,
            mode,
            wait_for_completion,
        } => {
            let operation = random_operation_id()?;
            // Foreground waiting is a client-side policy. The daemon submission stays
            // detached so its durable handle survives every bounded status exchange.
            let submission = client.repository_index_with_mode(&root, operation, true, mode)?;
            let result = if wait_for_completion {
                wait_for_repository_index(client, submission)?
            } else {
                submission
            };
            Ok(CommandResult::RepositoryIndex(result))
        }
        RepositoryCliCommand::List { max_results, query } => Ok(CommandResult::RepositoryList(
            client.repository_list(max_results, query.as_deref())?,
        )),
        RepositoryCliCommand::Status {
            repository,
            generation,
        } => Ok(CommandResult::RepositoryStatus(
            client.repository_status(repository, generation)?,
        )),
    }
}

fn execute_repository_operation_client(
    client: &Client,
    command: RepositoryOperationCliCommand,
) -> Result<CommandResult, CliError> {
    let status = match command {
        RepositoryOperationCliCommand::Status {
            operation,
            wait_ms,
            after_revision,
        } => client.repository_operation_status(
            operation,
            RepositoryOperationAction::Get,
            wait_ms,
            after_revision,
        )?,
        RepositoryOperationCliCommand::Cancel { operation } => client.repository_operation_status(
            operation,
            RepositoryOperationAction::Cancel,
            None,
            None,
        )?,
    };
    Ok(CommandResult::RepositoryOperationStatus(Box::new(status)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RepositoryIndexPoll {
    wait_ms: u32,
    after_revision: u64,
}

impl RepositoryIndexPoll {
    const fn initial(after_revision: u64) -> Self {
        Self {
            wait_ms: INITIAL_REPOSITORY_INDEX_POLL_MS,
            after_revision,
        }
    }

    fn after(status: &RepositoryOperationStatus) -> Self {
        let fallback_ms = match status.index_stage.as_str() {
            "discovery" | "snapshot" => 250,
            "analysis" | "merge" => 750,
            "persistence" | "search" => 250,
            "complete" => MIN_REPOSITORY_INDEX_POLL_MS,
            _ => INITIAL_REPOSITORY_INDEX_POLL_MS,
        };
        Self {
            wait_ms: status
                .retry_after_ms
                .unwrap_or(fallback_ms)
                .clamp(MIN_REPOSITORY_INDEX_POLL_MS, MAX_REPOSITORY_INDEX_POLL_MS),
            after_revision: status.operation.revision,
        }
    }

    fn timeout(self) -> Result<RequestTimeout, ClientError> {
        let wait = Duration::from_millis(u64::from(self.wait_ms));
        let timeout = wait
            .checked_add(REPOSITORY_INDEX_POLL_TRANSPORT_GRACE)
            .ok_or(ClientError::InvalidRequestTimeout)?;
        RequestTimeout::new(timeout)
    }

    fn next_request_at(
        self,
        started: tokio::time::Instant,
    ) -> Result<tokio::time::Instant, ClientError> {
        started
            .checked_add(Duration::from_millis(u64::from(self.wait_ms)))
            .ok_or(ClientError::InvalidRequestTimeout)
    }

    fn retryable_busy_delay(error: &ClientError, operation: OperationId) -> Option<Duration> {
        let public = error.as_public_error()?;
        if public.code() != ErrorCode::Busy
            || !public.retryable()
            || public.operation().is_some_and(|other| other != operation)
        {
            return None;
        }
        let delay = public
            .retry_after_ms()
            .unwrap_or(u64::from(INITIAL_REPOSITORY_INDEX_POLL_MS))
            .clamp(
                u64::from(MIN_REPOSITORY_INDEX_POLL_MS),
                u64::from(MAX_REPOSITORY_INDEX_POLL_MS),
            );
        Some(Duration::from_millis(delay))
    }
}

fn wait_for_repository_index(
    client: &Client,
    submission: RepositoryIndex,
) -> Result<RepositoryIndex, CliError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(CliError::AsyncRuntime)?;
    runtime.block_on(wait_for_repository_index_async(client, submission))
}

async fn wait_for_repository_index_async(
    client: &Client,
    submission: RepositoryIndex,
) -> Result<RepositoryIndex, CliError> {
    wait_for_repository_index_with_interrupt(client, submission, tokio::signal::ctrl_c()).await
}

async fn wait_for_repository_index_with_interrupt(
    client: &Client,
    mut submission: RepositoryIndex,
    interrupted: impl std::future::Future<Output = std::io::Result<()>>,
) -> Result<RepositoryIndex, CliError> {
    let operation = submission.operation;
    let mut poll = RepositoryIndexPoll::initial(submission.revision);
    let mut next_request_at = None;
    tokio::pin!(interrupted);

    loop {
        let (started, status, index_completion) = tokio::select! {
            status = async {
                if let Some(deadline) = next_request_at {
                    // A newer revision can end a long poll immediately; its wait
                    // limit alone does not enforce the advertised request cadence.
                    tokio::time::sleep_until(deadline).await;
                }
                poll_repository_index_status(client, operation, submission.repository, poll).await
            } => status?,
            signal = &mut interrupted => {
                signal.map_err(CliError::WaitSignal)?;
                client.repository_operation_status_async(
                    operation,
                    RepositoryOperationAction::Cancel,
                    None,
                    None,
                    RequestTimeout::new(REPOSITORY_INDEX_CANCEL_TIMEOUT)?,
                ).await?;
                return Err(CliError::RepositoryIndexWaitInterrupted(operation));
            }
        };
        match status.operation.state {
            rootlight_client::OperationState::Queued
            | rootlight_client::OperationState::Running
            | rootlight_client::OperationState::Cancelling => {
                poll = RepositoryIndexPoll::after(&status);
                next_request_at = Some(poll.next_request_at(started)?);
            }
            rootlight_client::OperationState::Succeeded => {
                apply_repository_index_completion(&mut submission, status, index_completion)?;
                return Ok(submission);
            }
            rootlight_client::OperationState::Failed
            | rootlight_client::OperationState::Interrupted
            | rootlight_client::OperationState::Cancelled => {
                return Err(status
                    .operation
                    .error
                    .map(|error| CliError::Public(Box::new(error)))
                    .unwrap_or(CliError::UnexpectedResponse));
            }
        }
    }
}

async fn poll_repository_index_status(
    client: &Client,
    operation: OperationId,
    repository: RepositoryId,
    poll: RepositoryIndexPoll,
) -> Result<
    (
        tokio::time::Instant,
        RepositoryOperationStatus,
        Option<RepositoryIndexCompletion>,
    ),
    CliError,
> {
    let mut timeout_retries = REPOSITORY_INDEX_STATUS_TIMEOUT_RETRIES;
    loop {
        let started = tokio::time::Instant::now();
        match client
            .repository_index_operation_status_async(
                operation,
                repository,
                Some(poll.wait_ms),
                Some(poll.after_revision),
                poll.timeout()?,
            )
            .await
        {
            Ok((status, completion)) => return Ok((started, status, completion)),
            Err(ClientError::RequestTimedOut) if timeout_retries > 0 => {
                // The status deadline can expire before the daemon's retryable
                // reply arrives. The admitted index continues independently.
                timeout_retries -= 1;
                tokio::time::sleep(Duration::from_millis(u64::from(
                    INITIAL_REPOSITORY_INDEX_POLL_MS,
                )))
                .await;
            }
            Err(error) => {
                // Publication can briefly reject status reads while the submitted
                // operation remains durable; retry the same revision and handle.
                let Some(delay) = RepositoryIndexPoll::retryable_busy_delay(&error, operation)
                else {
                    return Err(error.into());
                };
                tokio::time::sleep(delay).await;
            }
        }
    }
}

fn apply_repository_index_completion(
    submission: &mut RepositoryIndex,
    completion: RepositoryOperationStatus,
    index_completion: Option<RepositoryIndexCompletion>,
) -> Result<(), CliError> {
    if completion.operation.operation != submission.operation
        || completion.operation.state != rootlight_client::OperationState::Succeeded
        || completion.published_generation.is_none()
    {
        return Err(CliError::UnexpectedResponse);
    }
    submission.state = completion.operation.state;
    submission.revision = completion.operation.revision;
    submission.published_generation = completion.published_generation;
    submission.semantic_operation = completion.semantic_operation;
    if let Some(receipt) = index_completion {
        submission.discovered_inputs = receipt.discovered_inputs;
        submission.indexed_files = receipt.indexed_files;
        submission.extracted_files = receipt.extracted_files;
        submission.entities = receipt.entities;
        submission.elapsed_micros = receipt.elapsed_micros;
        submission.diagnostics = receipt.diagnostics;
    } else if let Some(evidence) = completion.evidence {
        let indexed_files = evidence
            .reused_files
            .checked_add(evidence.rebuilt_files)
            .ok_or(CliError::UnexpectedResponse)?;
        submission.indexed_files = indexed_files;
        submission.discovered_inputs = submission.discovered_inputs.max(indexed_files);
    }
    Ok(())
}

fn parse_repository_command(
    arguments: &[std::ffi::OsString],
) -> Result<RepositoryCliCommand, CliError> {
    let Some((command, arguments)) = arguments.split_first() else {
        return Err(CliError::Usage);
    };
    match command.to_str() {
        Some("index") => parse_repository_index_arguments(arguments),
        Some("list") => parse_repository_list_arguments(arguments),
        Some("status") => parse_repository_status_arguments(arguments),
        _ => Err(CliError::Usage),
    }
}

fn parse_repository_index_arguments(
    arguments: &[std::ffi::OsString],
) -> Result<RepositoryCliCommand, CliError> {
    let Some((root, flags)) = arguments.split_first() else {
        return Err(CliError::Usage);
    };
    let root = root
        .to_str()
        .filter(|root| !root.is_empty() && !root.starts_with("--"))
        .ok_or(CliError::InvalidRepositoryRoot)?
        .to_owned();
    let mut mode = RepositoryIndexMode::Auto;
    let mut mode_seen = false;
    let mut wait_for_completion = false;
    let mut attachment_seen = false;
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        match flag.to_str() {
            Some("--mode") if !mode_seen => {
                mode = parse_repository_index_mode(flags.next().ok_or(CliError::Usage)?)?;
                mode_seen = true;
            }
            Some("--detached") if !attachment_seen => {
                wait_for_completion = false;
                attachment_seen = true;
            }
            Some("--attached") if !attachment_seen => {
                wait_for_completion = true;
                attachment_seen = true;
            }
            _ => return Err(CliError::Usage),
        }
    }
    Ok(RepositoryCliCommand::Index {
        root,
        mode,
        wait_for_completion,
    })
}

fn parse_repository_list_arguments(
    arguments: &[std::ffi::OsString],
) -> Result<RepositoryCliCommand, CliError> {
    let mut max_results = None;
    let mut query = None;
    let mut arguments = arguments.iter();
    while let Some(flag) = arguments.next() {
        match flag.to_str() {
            Some("--max-results") if max_results.is_none() => {
                max_results = Some(parse_u32_argument(
                    arguments.next().ok_or(CliError::Usage)?,
                )?);
            }
            Some("--query") if query.is_none() => {
                query = Some(
                    arguments
                        .next()
                        .and_then(|value| value.to_str())
                        .filter(|value| !value.is_empty())
                        .ok_or(CliError::InvalidRepositoryQuery)?
                        .to_owned(),
                );
            }
            _ => return Err(CliError::Usage),
        }
    }
    Ok(RepositoryCliCommand::List { max_results, query })
}

fn parse_repository_status_arguments(
    arguments: &[std::ffi::OsString],
) -> Result<RepositoryCliCommand, CliError> {
    let (repository, generation) = match arguments {
        [repository] => (
            parse_repository(repository)?,
            ClientGenerationSelector::Active,
        ),
        [repository, flag, generation] if flag == "--generation" => (
            parse_repository(repository)?,
            parse_generation_selector(generation)?,
        ),
        _ => return Err(CliError::Usage),
    };
    Ok(RepositoryCliCommand::Status {
        repository,
        generation,
    })
}

fn parse_repository_operation_command(
    arguments: &[std::ffi::OsString],
) -> Result<RepositoryOperationCliCommand, CliError> {
    let Some((command, arguments)) = arguments.split_first() else {
        return Err(CliError::Usage);
    };
    match command.to_str() {
        Some("status") => parse_repository_operation_status_arguments(arguments),
        Some("cancel") => match arguments {
            [operation] => Ok(RepositoryOperationCliCommand::Cancel {
                operation: parse_operation(operation)?,
            }),
            _ => Err(CliError::Usage),
        },
        _ => Err(CliError::Usage),
    }
}

fn parse_repository_operation_status_arguments(
    arguments: &[std::ffi::OsString],
) -> Result<RepositoryOperationCliCommand, CliError> {
    let Some((operation, flags)) = arguments.split_first() else {
        return Err(CliError::Usage);
    };
    let operation = parse_operation(operation)?;
    let mut wait_ms = None;
    let mut after_revision = None;
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        match flag.to_str() {
            Some("--wait-ms") if wait_ms.is_none() => {
                wait_ms = Some(parse_u32_argument(flags.next().ok_or(CliError::Usage)?)?);
            }
            Some("--after-revision") if after_revision.is_none() => {
                after_revision = Some(parse_u64_argument(flags.next().ok_or(CliError::Usage)?)?);
            }
            _ => return Err(CliError::Usage),
        }
    }
    Ok(RepositoryOperationCliCommand::Status {
        operation,
        wait_ms,
        after_revision,
    })
}

fn parse_repository_index_mode(
    argument: &std::ffi::OsStr,
) -> Result<RepositoryIndexMode, CliError> {
    match argument.to_str() {
        Some("auto") => Ok(RepositoryIndexMode::Auto),
        Some("structural") => Ok(RepositoryIndexMode::Structural),
        Some("deep") => Ok(RepositoryIndexMode::Deep),
        Some("rebuild") => Ok(RepositoryIndexMode::Rebuild),
        _ => Err(CliError::InvalidRepositoryIndexMode),
    }
}

fn parse_generation_selector(
    argument: &std::ffi::OsStr,
) -> Result<ClientGenerationSelector, CliError> {
    if argument == "active" {
        Ok(ClientGenerationSelector::Active)
    } else {
        parse_generation(argument).map(ClientGenerationSelector::Generation)
    }
}

fn parse_u32_argument(argument: &std::ffi::OsStr) -> Result<u32, CliError> {
    argument
        .to_str()
        .ok_or(CliError::InvalidNumericArgument)?
        .parse()
        .map_err(|_| CliError::InvalidNumericArgument)
}

fn parse_u64_argument(argument: &std::ffi::OsStr) -> Result<u64, CliError> {
    argument
        .to_str()
        .ok_or(CliError::InvalidNumericArgument)?
        .parse()
        .map_err(|_| CliError::InvalidNumericArgument)
}

fn random_operation_id() -> Result<OperationId, CliError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| CliError::RandomUnavailable)?;
    Ok(OperationId::from_bytes(bytes))
}

fn execute_runtime_trace_import(
    paths: &RuntimePaths,
    storage_policy: FirstSliceStoragePolicy,
    arguments: &[std::ffi::OsString],
) -> Result<CommandResult, CliError> {
    let [
        input_flag,
        input,
        repository_flag,
        repository,
        generation_flag,
        generation,
    ] = arguments
    else {
        return Err(CliError::Usage);
    };
    if input_flag != "--input"
        || repository_flag != "--repository"
        || generation_flag != "--generation"
    {
        return Err(CliError::Usage);
    }

    let repository = parse_repository(repository)?;
    let generation = parse_generation(generation)?;
    let limits = RuntimeTraceLimits::default();
    let trace = read_runtime_trace_input(Path::new(input), limits.max_input_bytes())?;
    let cancellation = generation_transfer_cancellation()?;
    let service = FirstSliceService::new_durable_with_policy(
        storage_policy,
        paths.state_dir(),
        &cancellation,
    )?;
    let overlay = service.import_runtime_trace_overlay(
        repository,
        generation,
        &trace,
        limits,
        &cancellation,
    )?;
    Ok(CommandResult::RuntimeTraceImport(RuntimeTraceReceipt::new(
        &overlay,
    )?))
}

fn execute_generation_export(
    paths: &RuntimePaths,
    storage_policy: FirstSliceStoragePolicy,
    arguments: &[std::ffi::OsString],
) -> Result<CommandResult, CliError> {
    let (repository, generation, output) = match arguments {
        [repository_flag, repository, output_flag, output]
            if repository_flag == "--repository" && output_flag == "--output" =>
        {
            (
                parse_repository(repository)?,
                None,
                generation_output_path(output)?,
            )
        }
        [
            repository_flag,
            repository,
            generation_flag,
            generation,
            output_flag,
            output,
        ] if repository_flag == "--repository"
            && generation_flag == "--generation"
            && output_flag == "--output" =>
        {
            (
                parse_repository(repository)?,
                Some(parse_generation(generation)?),
                generation_output_path(output)?,
            )
        }
        _ => return Err(CliError::Usage),
    };
    let cancellation = generation_transfer_cancellation()?;
    let service = FirstSliceService::new_durable_with_policy(
        storage_policy,
        paths.state_dir(),
        &cancellation,
    )?;
    let exported = service.export_shared_generation(
        repository,
        generation,
        SharedGenerationLimits::default(),
        &cancellation,
    )?;
    write_generation_bundle(output, exported.bundle())?;
    Ok(CommandResult::GenerationExport(
        SharedGenerationReceipt::new(
            exported.repository(),
            exported.generation(),
            exported.source_set_hash(),
            exported.bundle(),
        )?,
    ))
}

fn execute_generation_import(arguments: &[std::ffi::OsString]) -> Result<CommandResult, CliError> {
    let (input, repository, source_set_hash, generation) = match arguments {
        [
            input_flag,
            input,
            repository_flag,
            repository,
            source_flag,
            source_set_hash,
        ] if input_flag == "--input"
            && repository_flag == "--repository"
            && source_flag == "--source-set-hash" =>
        {
            (
                Path::new(input),
                parse_repository(repository)?,
                parse_content_hash(source_set_hash)?,
                None,
            )
        }
        [
            input_flag,
            input,
            repository_flag,
            repository,
            source_flag,
            source_set_hash,
            generation_flag,
            generation,
        ] if input_flag == "--input"
            && repository_flag == "--repository"
            && source_flag == "--source-set-hash"
            && generation_flag == "--generation" =>
        {
            (
                Path::new(input),
                parse_repository(repository)?,
                parse_content_hash(source_set_hash)?,
                Some(parse_generation(generation)?),
            )
        }
        _ => return Err(CliError::Usage),
    };
    let limits = SharedGenerationLimits::default();
    let encoded = read_generation_bundle(input, limits.max_bundle_bytes())?;
    let cancellation = generation_transfer_cancellation()?;
    let service = FirstSliceService::new(1)?;
    let mut expectation = SharedGenerationExpectation::new(repository, source_set_hash);
    if let Some(generation) = generation {
        expectation = expectation.with_generation(generation);
    }
    let imported =
        service.import_shared_generation(&encoded, expectation, limits, &cancellation)?;
    let metadata = imported.generation().metadata();
    Ok(CommandResult::GenerationImport(
        SharedGenerationReceipt::new(
            metadata.repository(),
            metadata.generation(),
            imported.source_set_hash(),
            &encoded,
        )?,
    ))
}

fn generation_transfer_cancellation() -> Result<Cancellation, CliError> {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(30))
        .ok_or(CliError::Clock)?;
    Ok(Cancellation::with_deadline(deadline))
}

fn parse_repository(argument: &std::ffi::OsStr) -> Result<RepositoryId, CliError> {
    argument
        .to_str()
        .ok_or(CliError::InvalidRepository)?
        .parse()
        .map_err(|_| CliError::InvalidRepository)
}

fn parse_generation(argument: &std::ffi::OsStr) -> Result<GenerationId, CliError> {
    argument
        .to_str()
        .ok_or(CliError::InvalidGenerationInput)?
        .parse()
        .map_err(|_| CliError::InvalidGenerationInput)
}

fn parse_content_hash(argument: &std::ffi::OsStr) -> Result<ContentHash, CliError> {
    argument
        .to_str()
        .ok_or(CliError::InvalidGenerationInput)?
        .parse()
        .map_err(|_| CliError::InvalidGenerationInput)
}

fn execute_standalone(
    paths: &RuntimePaths,
    command: &str,
    arguments: &[std::ffi::OsString],
) -> Result<CommandResult, CliError> {
    paths.prepare_owner()?;
    let storage_policy = load_storage_policy(paths)?;
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| CliError::RandomUnavailable)?;
    let _writer = CatalogWriterLock::acquire(&paths.writer_lock_path(), nonce)?;
    if command == "generation-export" {
        return execute_generation_export(paths, storage_policy, arguments);
    }
    if command == "runtime-trace-import" {
        return execute_runtime_trace_import(paths, storage_policy, arguments);
    }
    let catalog_path = paths.operation_journal_path();
    let journal = Arc::new(OperationJournal::open(&catalog_path)?);
    let limits = DaemonLimits::default();
    let state = Arc::new(DaemonState::starting());
    let actor = JournalActor::start(
        Arc::clone(&journal),
        limits.control_queue_limit(),
        usize::try_from(limits.operation_queue_limit()).map_err(|_| CliError::InvalidLimits)?,
    )?;
    let actor_handle = actor.handle();
    let mut orchestrator =
        DaemonOrchestrator::new(actor_handle.clone(), Arc::clone(&state), limits)?;
    let service = ControlService::with_state(journal, nonce, Arc::clone(&state), limits)
        .with_catalog_path(catalog_path);
    state.set_catalog_status(DomainHealthStatus::Healthy);
    state.set_endpoint_status(DomainHealthStatus::NotConfigured);
    state.set_lifecycle(DaemonLifecycle::Ready);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(CliError::AsyncRuntime)?;
    let result = runtime.block_on(execute_standalone_command(
        &service,
        &actor_handle,
        &mut orchestrator,
        command,
        arguments,
    ));
    let shutdown = runtime.block_on(orchestrator.shutdown());
    let joined = actor.join();
    result.and_then(|result| {
        shutdown?;
        joined?;
        Ok(result)
    })
}

fn load_storage_policy(paths: &RuntimePaths) -> Result<FirstSliceStoragePolicy, CliError> {
    let contents = paths.read_user_config(MAX_USER_CONFIG_BYTES)?;
    let contents = contents
        .as_deref()
        .map(std::str::from_utf8)
        .transpose()
        .map_err(|_| CliError::InvalidConfiguration)?;
    FirstSliceStoragePolicy::resolve_user_config(contents, SHARED_GENERATION_RETENTION)
        .map_err(|_| CliError::InvalidConfiguration)
}

async fn execute_standalone_command(
    service: &ControlService,
    actor: &rootlight_daemon_core::JournalActorHandle,
    orchestrator: &mut DaemonOrchestrator,
    command: &str,
    arguments: &[std::ffi::OsString],
) -> Result<CommandResult, CliError> {
    match (command, arguments) {
        ("health", []) => response_to_result(service.execute(ControlRequest::Health)),
        ("health", [json]) if json == "--json" => {
            response_to_result(service.execute(ControlRequest::Health))
        }
        ("diagnostics", [quick]) if quick == "quick" => {
            response_to_result(service.execute(ControlRequest::DiagnosticsQuick))
        }
        ("support-bundle", [output, path]) if output == "--output" => {
            let path = support_output_path(path)?;
            let response = control_response(service.execute(ControlRequest::SupportBundle(
                rootlight_observability::SupportBundleSchema::V2,
                None,
            )))?;
            let ControlResponse::SupportBundle(bundle) = response else {
                return Err(CliError::UnexpectedResponse);
            };
            let bundle = support_bundle_from_domain(bundle);
            write_support_bundle(path, &bundle.archive)?;
            Ok(CommandResult::SupportBundle(support_receipt(&bundle)?))
        }
        ("operation-submit", [operation]) => {
            submit_standalone(
                standalone_submission(parse_operation(operation)?, None)?,
                actor,
                orchestrator,
            )
            .await
        }
        ("operation-submit", [operation, flag, timeout_ms]) if flag == "--timeout-ms" => {
            submit_standalone(
                standalone_submission(
                    parse_operation(operation)?,
                    Some(parse_timeout_ms(timeout_ms)?),
                )?,
                actor,
                orchestrator,
            )
            .await
        }
        ("operation-submit", [operation, flag, deadline_unix_ms])
            if flag == "--deadline-unix-ms" =>
        {
            let submission = PreparedOperationSubmission::control_probe_timing(
                parse_operation(operation)?,
                ClientInstanceId::SYSTEM,
                true,
                Some(parse_timestamp_ms(deadline_unix_ms)?),
                None,
            )
            .map_err(operation_preparation_error)?;
            submit_standalone(submission, actor, orchestrator).await
        }
        (
            "operation-submit",
            [
                operation,
                deadline_flag,
                deadline_unix_ms,
                lease_flag,
                lease_expires_unix_ms,
            ],
        ) if deadline_flag == "--deadline-unix-ms" && lease_flag == "--lease-expires-unix-ms" => {
            let submission = PreparedOperationSubmission::control_probe_timing(
                parse_operation(operation)?,
                ClientInstanceId::SYSTEM,
                false,
                Some(parse_timestamp_ms(deadline_unix_ms)?),
                Some(parse_timestamp_ms(lease_expires_unix_ms)?),
            )
            .map_err(operation_preparation_error)?;
            submit_standalone(submission, actor, orchestrator).await
        }
        ("operation-submit", [operation, lease_flag, lease_expires_unix_ms])
            if lease_flag == "--lease-expires-unix-ms" =>
        {
            let submission = PreparedOperationSubmission::control_probe_timing(
                parse_operation(operation)?,
                ClientInstanceId::SYSTEM,
                false,
                None,
                Some(parse_timestamp_ms(lease_expires_unix_ms)?),
            )
            .map_err(operation_preparation_error)?;
            submit_standalone(submission, actor, orchestrator).await
        }
        ("operation-status", [operation]) => response_to_result(
            actor
                .control(ControlRequest::OperationStatus(parse_operation(operation)?))
                .await?,
        ),
        ("operation-cancel", [operation]) => response_to_result(
            actor
                .control(ControlRequest::OperationCancel {
                    operation: parse_operation(operation)?,
                    authority: CancellationAuthority::Client(ClientInstanceId::SYSTEM),
                })
                .await?,
        ),
        _ => Err(CliError::Usage),
    }
}

async fn submit_standalone(
    submission: PreparedOperationSubmission,
    actor: &rootlight_daemon_core::JournalActorHandle,
    orchestrator: &mut DaemonOrchestrator,
) -> Result<CommandResult, CliError> {
    let admission = orchestrator.schedule(submission).await?;
    let terminal = await_standalone_terminal(actor, orchestrator, admission).await?;
    Ok(CommandResult::OperationSubmit(operation_from_domain(
        terminal,
    )))
}

async fn await_standalone_terminal(
    actor: &rootlight_daemon_core::JournalActorHandle,
    orchestrator: &mut DaemonOrchestrator,
    running: OperationRecord,
) -> Result<OperationRecord, CliError> {
    if running.state.is_terminal() {
        return Ok(running);
    }
    loop {
        let event = orchestrator.next_event().await?;
        if let Some(completed) = orchestrator.process_event(event).await?
            && completed.operation == running.operation
            && completed.state.is_terminal()
        {
            return Ok(completed);
        }
        let ControlResponse::OperationStatus(status) = actor
            .control(ControlRequest::OperationStatus(running.operation))
            .await?
        else {
            return Err(CliError::UnexpectedResponse);
        };
        if status.state.is_terminal() {
            return Ok(status);
        }
    }
}

fn standalone_submission(
    operation: OperationId,
    timeout_ms: Option<u64>,
) -> Result<PreparedOperationSubmission, CliError> {
    PreparedOperationSubmission::control_probe(
        operation,
        ClientInstanceId::SYSTEM,
        timeout_ms.map(Duration::from_millis),
    )
    .map_err(operation_preparation_error)
}

fn operation_preparation_error(error: OperationPreparationError) -> CliError {
    match error {
        OperationPreparationError::InvalidTimeout => CliError::InvalidTimeout,
        OperationPreparationError::Clock => CliError::Clock,
    }
}

fn response_to_result(response: ControlResponse) -> Result<CommandResult, CliError> {
    match response {
        ControlResponse::Health(health) => Ok(CommandResult::Health(health_from_domain(health))),
        ControlResponse::DiagnosticsQuick(diagnostics) => Ok(CommandResult::DiagnosticsQuick(
            diagnostics_from_domain(diagnostics),
        )),
        ControlResponse::SupportBundle(bundle) => Ok(CommandResult::SupportBundle(
            support_receipt(&support_bundle_from_domain(bundle))?,
        )),
        ControlResponse::OperationSubmit(operation) => Ok(CommandResult::OperationSubmit(
            operation_from_domain(operation),
        )),
        ControlResponse::OperationStatus(operation)
        | ControlResponse::OperationLeaseRenew(operation) => Ok(CommandResult::OperationStatus(
            operation_from_domain(operation),
        )),
        ControlResponse::OperationCancel {
            accepted,
            operation,
        } => Ok(CommandResult::OperationCancel {
            accepted,
            operation: operation_from_domain(operation),
        }),
        ControlResponse::Error(error) => Err(CliError::Public(Box::new(error))),
    }
}

fn control_response(response: ControlResponse) -> Result<ControlResponse, CliError> {
    match response {
        ControlResponse::Error(error) => Err(CliError::Public(Box::new(error))),
        response => Ok(response),
    }
}

fn health_from_domain(health: rootlight_daemon_core::Health) -> Health {
    Health {
        ready: health.ready,
        active_operations: health.active_operations,
        admitted_operations: health.admitted_operations,
        protocol_version: health.protocol_version.to_owned(),
        lifecycle: match health.lifecycle {
            DaemonLifecycle::Starting => ClientDaemonLifecycle::Starting,
            DaemonLifecycle::Ready => ClientDaemonLifecycle::Ready,
            DaemonLifecycle::Draining => ClientDaemonLifecycle::Draining,
            DaemonLifecycle::Faulted => ClientDaemonLifecycle::Faulted,
            DaemonLifecycle::Stopped => ClientDaemonLifecycle::Stopped,
        },
        accepting_operations: health.accepting_operations,
        active_connections: health.active_connections,
        connection_limit: health.connection_limit,
        queued_operations: health.queued_operations,
        running_operations: health.running_operations,
        operation_queue_limit: health.operation_queue_limit,
        journal_healthy: health.journal_healthy,
        catalog_status: health_status_from_domain(health.catalog_status),
        catalog_schema_version: health.catalog_schema_version,
        generation_status: health_status_from_domain(health.generation_status),
        adapter_status: health_status_from_domain(health.adapter_status),
        watcher_status: health_status_from_domain(health.watcher_status),
        resource_pressure: match health.resource_pressure {
            DomainResourcePressure::Normal => ClientResourcePressure::Normal,
            DomainResourcePressure::Elevated => ClientResourcePressure::Elevated,
            DomainResourcePressure::High => ClientResourcePressure::High,
            DomainResourcePressure::Critical => ClientResourcePressure::Critical,
            DomainResourcePressure::Unknown => ClientResourcePressure::Unknown,
        },
        endpoint_status: health_status_from_domain(health.endpoint_status),
        endpoint_schema_version: health.endpoint_schema_version,
    }
}

const fn health_status_from_domain(status: DomainHealthStatus) -> ClientHealthStatus {
    match status {
        DomainHealthStatus::Healthy => ClientHealthStatus::Healthy,
        DomainHealthStatus::Degraded => ClientHealthStatus::Degraded,
        DomainHealthStatus::Unavailable => ClientHealthStatus::Unavailable,
        DomainHealthStatus::NotConfigured => ClientHealthStatus::NotConfigured,
        DomainHealthStatus::Failed => ClientHealthStatus::Failed,
    }
}

fn diagnostics_from_domain(diagnostics: DomainDiagnosticsQuick) -> DiagnosticsQuick {
    DiagnosticsQuick {
        schema_version: diagnostics.schema_version,
        overall_status: health_status_from_domain(diagnostics.overall_status),
        catalog: rootlight_client::DiagnosticResult {
            outcome: match diagnostics.catalog.outcome {
                DomainDiagnosticOutcome::Passed => rootlight_client::DiagnosticOutcome::Passed,
                DomainDiagnosticOutcome::Failed => rootlight_client::DiagnosticOutcome::Failed,
                DomainDiagnosticOutcome::TimedOut => rootlight_client::DiagnosticOutcome::TimedOut,
                DomainDiagnosticOutcome::Unavailable => {
                    rootlight_client::DiagnosticOutcome::Unavailable
                }
            },
            duration_ms: diagnostics.catalog.duration_ms,
            error: diagnostics.catalog.error,
        },
    }
}

fn support_bundle_from_domain(bundle: DomainSupportBundle) -> ClientSupportBundle {
    ClientSupportBundle {
        schema_version: bundle.schema_version,
        archive: bundle.archive,
        sha256: bundle.sha256,
        archive_bytes: bundle.archive_bytes,
        contains_source: bundle.contains_source,
        telemetry: None,
        inventory: None,
        terminal_operations: Vec::new(),
    }
}

fn support_receipt(bundle: &ClientSupportBundle) -> Result<SupportBundleReceipt, CliError> {
    Ok(SupportBundleReceipt {
        schema_version: bundle.schema_version,
        archive_bytes: bundle.archive_bytes,
        sha256: hex_digest(bundle.sha256)?,
        contains_source: bundle.contains_source,
    })
}

fn hex_digest(digest: [u8; 32]) -> Result<String, CliError> {
    use std::fmt::Write as _;

    let mut encoded = String::with_capacity(64);
    for byte in digest {
        write!(&mut encoded, "{byte:02x}").map_err(|_| CliError::DigestEncoding)?;
    }
    Ok(encoded)
}

fn write_support_bundle(path: &Path, archive: &[u8]) -> Result<(), CliError> {
    write_support_bundle_with_writer(path, archive, |file, bytes| file.write_all(bytes))
}

fn write_support_bundle_with_writer(
    path: &Path,
    archive: &[u8],
    write: impl FnOnce(&mut PrivateOutputFile, &[u8]) -> std::io::Result<()>,
) -> Result<(), CliError> {
    preflight_support_output()?;
    validate_support_output_path(path)?;
    let mut output = PrivateOutputFile::create(path).map_err(map_support_output_error)?;
    if let Err(source) = write(&mut output, archive) {
        return match output.abort() {
            Ok(()) => Err(CliError::SupportWrite(source)),
            Err(cleanup) => Err(CliError::SupportCleanup(cleanup)),
        };
    }
    output.commit().map_err(map_support_output_error)
}

fn preflight_support_output() -> Result<(), CliError> {
    PrivateOutputFile::preflight().map_err(map_support_output_error)
}

fn support_output_path(argument: &std::ffi::OsStr) -> Result<&Path, CliError> {
    let path = Path::new(argument);
    validate_support_output_path(path)?;
    Ok(path)
}

fn validate_support_output_path(path: &Path) -> Result<(), CliError> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt as _;

        let final_component = path
            .as_os_str()
            .as_bytes()
            .rsplit(|byte| *byte == b'/')
            .next()
            .unwrap_or_default();
        if final_component.is_empty() || final_component == b"." || final_component == b".." {
            return Err(CliError::InvalidSupportPath);
        }
    }

    let parent = match path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        Some(parent) => parent,
        None => Path::new("."),
    };
    if !parent.is_dir() || path.file_name().is_none() {
        return Err(CliError::InvalidSupportPath);
    }
    Ok(())
}

fn map_support_output_error(error: RuntimeError) -> CliError {
    match error {
        RuntimeError::Io(source) if source.kind() == std::io::ErrorKind::AlreadyExists => {
            CliError::SupportOutputExists
        }
        RuntimeError::Io(source) => CliError::SupportWrite(source),
        error @ RuntimeError::PrivateOutputCleanup(_) => CliError::SupportCleanup(error),
        error => CliError::Runtime(error),
    }
}

fn generation_output_path(argument: &std::ffi::OsStr) -> Result<&Path, CliError> {
    let path = Path::new(argument);
    validate_support_output_path(path).map_err(|_| CliError::InvalidGenerationPath)?;
    Ok(path)
}

fn write_generation_bundle(path: &Path, bundle: &[u8]) -> Result<(), CliError> {
    PrivateOutputFile::preflight().map_err(map_generation_output_error)?;
    validate_support_output_path(path).map_err(|_| CliError::InvalidGenerationPath)?;
    let mut output = PrivateOutputFile::create(path).map_err(map_generation_output_error)?;
    if let Err(source) = output.write_all(bundle) {
        return match output.abort() {
            Ok(()) => Err(CliError::GenerationWrite(source)),
            Err(cleanup) => Err(CliError::GenerationCleanup(cleanup)),
        };
    }
    output.commit().map_err(map_generation_output_error)
}

fn map_generation_output_error(error: RuntimeError) -> CliError {
    match error {
        RuntimeError::Io(source) if source.kind() == std::io::ErrorKind::AlreadyExists => {
            CliError::GenerationOutputExists
        }
        RuntimeError::Io(source) => CliError::GenerationWrite(source),
        error @ RuntimeError::PrivateOutputCleanup(_) => CliError::GenerationCleanup(error),
        error => CliError::Runtime(error),
    }
}

fn read_generation_bundle(path: &Path, maximum: usize) -> Result<Vec<u8>, CliError> {
    let metadata = fs::symlink_metadata(path).map_err(CliError::GenerationRead)?;
    if !metadata.file_type().is_file() {
        return Err(CliError::InvalidGenerationInput);
    }
    let maximum_u64 = u64::try_from(maximum).map_err(|_| CliError::GenerationInputTooLarge)?;
    if metadata.len() > maximum_u64 {
        return Err(CliError::GenerationInputTooLarge);
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(CliError::GenerationRead)?
        .take(
            maximum_u64
                .checked_add(1)
                .ok_or(CliError::GenerationInputTooLarge)?,
        )
        .read_to_end(&mut bytes)
        .map_err(CliError::GenerationRead)?;
    if bytes.len() > maximum {
        return Err(CliError::GenerationInputTooLarge);
    }
    Ok(bytes)
}

fn read_runtime_trace_input(path: &Path, maximum: usize) -> Result<Vec<u8>, CliError> {
    let metadata = fs::symlink_metadata(path).map_err(CliError::RuntimeTraceRead)?;
    if !metadata.file_type().is_file() {
        return Err(CliError::InvalidRuntimeTraceInput);
    }
    let maximum_u64 = u64::try_from(maximum).map_err(|_| CliError::RuntimeTraceInputTooLarge)?;
    if metadata.len() > maximum_u64 {
        return Err(CliError::RuntimeTraceInputTooLarge);
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(CliError::RuntimeTraceRead)?
        .take(
            maximum_u64
                .checked_add(1)
                .ok_or(CliError::RuntimeTraceInputTooLarge)?,
        )
        .read_to_end(&mut bytes)
        .map_err(CliError::RuntimeTraceRead)?;
    if bytes.len() > maximum {
        return Err(CliError::RuntimeTraceInputTooLarge);
    }
    Ok(bytes)
}

fn operation_from_domain(operation: OperationRecord) -> OperationStatus {
    OperationStatus {
        operation: operation.operation,
        state: match operation.state {
            JournalState::Queued => rootlight_client::OperationState::Queued,
            JournalState::Running => rootlight_client::OperationState::Running,
            JournalState::Cancelling => rootlight_client::OperationState::Cancelling,
            JournalState::Succeeded => rootlight_client::OperationState::Succeeded,
            JournalState::Failed => rootlight_client::OperationState::Failed,
            JournalState::Cancelled => rootlight_client::OperationState::Cancelled,
            JournalState::Interrupted => rootlight_client::OperationState::Interrupted,
        },
        revision: operation.revision,
        completed_units: operation.progress.completed,
        total_units: operation.progress.total,
        error: operation.error,
        kind: match operation.kind {
            rootlight_operations::OperationKind::ControlProbe => OperationKind::ControlProbe,
            rootlight_operations::OperationKind::RepositoryIndex => OperationKind::RepositoryIndex,
            rootlight_operations::OperationKind::Recovery => OperationKind::Recovery,
        },
        stage: match operation.stage {
            JournalStage::Accepted => OperationStage::Accepted,
            JournalStage::Executing => OperationStage::Executing,
            JournalStage::Cleanup => OperationStage::Cleanup,
        },
        plan_hash: operation.plan_hash.as_bytes(),
        detached: operation.detached,
        cancellation_requested: operation.cancellation_requested,
        deadline_unix_ms: operation.deadline_unix_ms,
        lease_expires_unix_ms: operation.lease_expires_unix_ms,
        recovery_class: match operation.recovery_class {
            JournalRecoveryClass::NotApplicable => RecoveryClass::NotApplicable,
            JournalRecoveryClass::InterruptedByRestart => RecoveryClass::InterruptedByRestart,
            JournalRecoveryClass::DeadlineElapsed => RecoveryClass::DeadlineElapsed,
            JournalRecoveryClass::LeaseExpired => RecoveryClass::LeaseExpired,
        },
    }
}

fn parse_operation(value: &std::ffi::OsString) -> Result<OperationId, CliError> {
    value
        .to_str()
        .ok_or(CliError::InvalidOperation)?
        .parse()
        .map_err(|_| CliError::InvalidOperation)
}

fn parse_timeout_ms(value: &std::ffi::OsString) -> Result<u64, CliError> {
    let milliseconds = parse_timestamp_ms(value)?;
    if u32::try_from(milliseconds).is_err() {
        return Err(CliError::InvalidTimeout);
    }
    Ok(milliseconds)
}

fn parse_timestamp_ms(value: &std::ffi::OsString) -> Result<u64, CliError> {
    let milliseconds = value
        .to_str()
        .ok_or(CliError::InvalidTimeout)?
        .parse::<u64>()
        .map_err(|_| CliError::InvalidTimeout)?;
    if milliseconds == 0 {
        return Err(CliError::InvalidTimeout);
    }
    Ok(milliseconds)
}

fn elapsed_micros(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn runtime_paths() -> Result<RuntimePaths, CliError> {
    match (
        env::var_os("ROOTLIGHT_STATE_DIR"),
        env::var_os("ROOTLIGHT_RUNTIME_DIR"),
    ) {
        (None, None) => RuntimePaths::resolve().map_err(CliError::Runtime),
        (Some(state), Some(runtime)) if !state.is_empty() && !runtime.is_empty() => {
            RuntimePaths::new(PathBuf::from(state), PathBuf::from(runtime))
                .map_err(CliError::Runtime)
        }
        _ => Err(CliError::IncompletePathOverride),
    }
}

#[derive(Debug, Serialize)]
struct CliEnvelope {
    contract_version: &'static str,
    ok: bool,
    exit_family: ExitFamily,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<CommandResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<PublicError>,
}

impl CliEnvelope {
    fn success(result: CommandResult) -> Self {
        Self {
            contract_version: CLI_CONTRACT_VERSION,
            ok: true,
            exit_family: ExitFamily::Success,
            result: Some(result),
            error: None,
        }
    }

    fn failure(exit_family: ExitFamily, error: PublicError) -> Self {
        Self {
            contract_version: CLI_CONTRACT_VERSION,
            ok: false,
            exit_family,
            result: None,
            error: Some(error),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct CliHelp {
    usage: &'static str,
    repository_commands: [&'static str; 5],
    service_commands: [&'static str; 11],
}

impl CliHelp {
    const fn current() -> Self {
        Self {
            usage: "rootlight <command> [options]",
            repository_commands: [
                "repo index <root> [--mode auto|structural|deep|rebuild] [--attached|--detached]",
                "repo list [--max-results <count>] [--query <text>]",
                "repo status <repository-id> [--generation active|<generation-id>]",
                "operation status <operation-id> [--wait-ms <ms>] [--after-revision <revision>]",
                "operation cancel <operation-id>",
            ],
            service_commands: [
                "web [--no-open]",
                "service <install|start|status|stop|restart|uninstall>",
                "health [--json]",
                "diagnostics quick",
                "diagnostics full --repo <repository-id>",
                "diagnostics storage --repo <repository-id> [--scrub]",
                "diagnostics adapter <language>",
                "diagnostics network-audit",
                "support-bundle [--repo <repository-id>] --output <file>",
                "repair [--repo <repository-id>] --dry-run <action> [--inventory <file>]",
                "update <install|uninstall|apply|recover|status|verify> [options]",
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct CliVersion {
    name: &'static str,
    version: &'static str,
    component_version: &'static str,
    source_revision: Option<&'static str>,
}

impl CliVersion {
    const fn current() -> Self {
        let identity = BuildIdentity::current(env!("CARGO_PKG_VERSION"));
        Self {
            name: "rootlight",
            version: identity.product_version,
            component_version: identity.component_version,
            source_revision: identity.source_revision,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
enum CommandResult {
    Help(CliHelp),
    Version(CliVersion),
    WebService(web_service::WebServiceStatus),
    Health(Health),
    DiagnosticsQuick(DiagnosticsQuick),
    Diagnostics(DiagnosticsReport),
    SupportBundle(SupportBundleReceipt),
    RepositoryIndex(RepositoryIndex),
    RepositoryList(RepositoryList),
    RepositoryStatus(RepositoryStatus),
    RepositoryOperationStatus(Box<RepositoryOperationStatus>),
    RepairPlan(RepairPlan),
    RepositoryRepairPlan {
        repository: RepositoryId,
        plan: RepairPlan,
    },
    UpdateVerified(VerifiedUpdate),
    UpdateInstalled(PackageInstallOutcome),
    UpdateUninstalled(PackageUninstallOutcome),
    UpdateApplied(FilesystemUpdateOutcome),
    UpdateRecovered(UpdateRuntimeStatus),
    UpdateStatus(UpdateRuntimeStatus),
    UpdateHealthProbe {
        ready: bool,
    },
    OperationSubmit(OperationStatus),
    OperationStatus(OperationStatus),
    OperationCancel {
        accepted: bool,
        operation: OperationStatus,
    },
    GenerationExport(SharedGenerationReceipt),
    GenerationImport(SharedGenerationReceipt),
    RuntimeTraceImport(RuntimeTraceReceipt),
    FirstSliceDemo(Box<FirstSliceDemoResult>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct SharedGenerationReceipt {
    schema_version: &'static str,
    repository: RepositoryId,
    generation: GenerationId,
    source_set_hash: ContentHash,
    bundle_hash: ContentHash,
    bundle_bytes: u64,
    read_only: bool,
    activated: bool,
}

impl SharedGenerationReceipt {
    fn new(
        repository: RepositoryId,
        generation: GenerationId,
        source_set_hash: ContentHash,
        bundle: &[u8],
    ) -> Result<Self, CliError> {
        Ok(Self {
            schema_version: SHARED_GENERATION_RECEIPT_SCHEMA,
            repository,
            generation,
            source_set_hash,
            bundle_hash: content_hash(bundle),
            bundle_bytes: u64::try_from(bundle.len())
                .map_err(|_| CliError::GenerationInputTooLarge)?,
            read_only: true,
            activated: false,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct RuntimeTraceReceipt {
    schema_version: &'static str,
    trace_schema_version: &'static str,
    repository: RepositoryId,
    generation: GenerationId,
    trace_hash: ContentHash,
    relation_records: u64,
    total_observations: u64,
    producer_kind: &'static str,
    importer_version: &'static str,
    read_only: bool,
    persisted: bool,
    static_generation_mutated: bool,
}

impl RuntimeTraceReceipt {
    fn new(overlay: &RuntimeTraceOverlay) -> Result<Self, CliError> {
        Ok(Self {
            schema_version: RUNTIME_TRACE_RECEIPT_SCHEMA,
            trace_schema_version: RUNTIME_TRACE_SCHEMA_VERSION,
            repository: overlay.repository(),
            generation: overlay.generation(),
            trace_hash: overlay.provenance().trace_hash(),
            relation_records: u64::try_from(overlay.relations().len())
                .map_err(|_| CliError::RuntimeTraceInputTooLarge)?,
            total_observations: overlay.total_observations(),
            producer_kind: "runtime_trace",
            importer_version: overlay.provenance().importer_version(),
            read_only: true,
            persisted: false,
            static_generation_mutated: false,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
struct FirstSliceDemoResult {
    contract_version: &'static str,
    storage_mode: &'static str,
    first_freshness: &'static str,
    retained_first_freshness: &'static str,
    second_freshness: &'static str,
    first: FirstSliceIndexReceipt,
    locate: QueryResponse<CodeLocateResult>,
    explain: QueryResponse<SymbolExplainResult>,
    source: QueryResponse<SourceReadQueryResult>,
    second: FirstSliceIndexReceipt,
    second_locate: QueryResponse<CodeLocateResult>,
    pinned_first: QueryResponse<CodeLocateResult>,
    measurements: FirstSliceMeasurements,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct FirstSliceMeasurements {
    total_wall_micros: u64,
    first_index_wall_micros: u64,
    second_index_wall_micros: u64,
    first_oracle_allocated_bytes: u64,
    second_oracle_allocated_bytes: u64,
    lexical_index_bytes: Option<u64>,
    lexical_index_size_status: &'static str,
    peak_rss_bytes: Option<u64>,
    peak_rss_status: &'static str,
    locate: QueryMeasurement,
    explain: QueryMeasurement,
    source: QueryMeasurement,
    second_locate: QueryMeasurement,
    pinned_first: QueryMeasurement,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct QueryMeasurement {
    elapsed_micros: u64,
    response_json_bytes: u64,
    estimated_tokens: u64,
}

impl QueryMeasurement {
    fn from_response<T>(response: &QueryResponse<T>) -> Self {
        Self {
            elapsed_micros: response.usage.elapsed_micros,
            response_json_bytes: response.usage.json_bytes,
            estimated_tokens: response.usage.estimated_tokens,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct SupportBundleReceipt {
    schema_version: u32,
    archive_bytes: u64,
    sha256: String,
    contains_source: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ExitFamily {
    Success,
    Usage,
    Unavailable,
    Degraded,
    RepairRequired,
    SecurityPolicy,
    Internal,
}

impl ExitFamily {
    const fn code(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Usage => 2,
            Self::Unavailable => 3,
            Self::Degraded => 4,
            Self::RepairRequired => 5,
            Self::SecurityPolicy => 6,
            Self::Internal => 70,
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error(
        "usage: rootlight <web|service|repo index|repo list|repo status|operation status|operation cancel|health|diagnostics|support-bundle|repair|update> [options]"
    )]
    Usage,
    #[error("daemon path overrides must provide both state and runtime directories")]
    IncompletePathOverride,
    #[error("configuration is invalid")]
    InvalidConfiguration,
    #[error("support bundle output path is invalid")]
    InvalidSupportPath,
    #[error("support bundle output already exists")]
    SupportOutputExists,
    #[error("support bundle output failed")]
    SupportWrite(#[source] std::io::Error),
    #[error("support bundle digest encoding failed")]
    DigestEncoding,
    #[error("support bundle staging cleanup failed")]
    SupportCleanup(#[source] RuntimeError),
    #[error("runtime trace input is invalid")]
    InvalidRuntimeTraceInput,
    #[error("runtime trace input exceeds its byte limit")]
    RuntimeTraceInputTooLarge,
    #[error("runtime trace input could not be read")]
    RuntimeTraceRead(#[source] std::io::Error),
    #[error("shared generation input is invalid")]
    InvalidGenerationInput,
    #[error("shared generation input or output path is invalid")]
    InvalidGenerationPath,
    #[error("shared generation input exceeds its byte limit")]
    GenerationInputTooLarge,
    #[error("shared generation input could not be read")]
    GenerationRead(#[source] std::io::Error),
    #[error("shared generation output already exists")]
    GenerationOutputExists,
    #[error("shared generation output failed")]
    GenerationWrite(#[source] std::io::Error),
    #[error("shared generation staging cleanup failed")]
    GenerationCleanup(#[source] RuntimeError),
    #[error("repair inventory is invalid")]
    InvalidRepairInventory,
    #[error("repair inventory exceeds its byte limit")]
    RepairInventoryTooLarge,
    #[error("repair inventory could not be read")]
    RepairInventoryRead(#[source] std::io::Error),
    #[error("repair planning failed")]
    Repair(#[from] rootlight_operations::RepairError),
    #[error("update input is invalid")]
    InvalidUpdateInput,
    #[error("update input exceeds its byte limit")]
    UpdateInputTooLarge,
    #[error("update input could not be read")]
    UpdateInputRead(#[source] std::io::Error),
    #[error("update verification failed")]
    Update(#[from] rootlight_client::UpdateError),
    #[error("update installation operation failed")]
    FilesystemUpdate(#[from] FilesystemUpdateError),
    #[error("current executable is unavailable")]
    CurrentExecutable(#[source] std::io::Error),
    #[error("local Web UI service failed")]
    WebService(#[from] web_service::WebServiceError),
    #[error("current executable is outside an installed version")]
    InvalidInstalledLayout,
    #[error("stop the active Rootlight daemon before uninstalling")]
    DaemonActiveDuringUninstall,
    #[error("installed daemon shutdown failed")]
    DaemonUninstallStop(#[source] std::io::Error),
    #[error("installed daemon did not stop before the uninstall deadline")]
    DaemonUninstallStopTimedOut,
    #[error("candidate health probe filesystem setup failed")]
    HealthProbeIo(#[source] std::io::Error),
    #[error("candidate health probe did not reach ready state")]
    HealthProbeNotReady,
    #[error("candidate health probe did not own its isolated daemon")]
    HealthProbeOwnership,
    #[error("secure random source is unavailable")]
    RandomUnavailable,
    #[error("daemon runtime setup failed")]
    Runtime(#[from] rootlight_runtime::RuntimeError),
    #[error("operation identifier is invalid")]
    InvalidOperation,
    #[error("repository root is invalid")]
    InvalidRepositoryRoot,
    #[error("repository identifier is invalid")]
    InvalidRepository,
    #[error("repository indexing mode is invalid")]
    InvalidRepositoryIndexMode,
    #[error("repository query is invalid")]
    InvalidRepositoryQuery,
    #[error("numeric command argument is invalid")]
    InvalidNumericArgument,
    #[error("operation timeout is invalid")]
    InvalidTimeout,
    #[error("daemon resource limits are invalid")]
    InvalidLimits,
    #[error("standalone service returned an unexpected response")]
    UnexpectedResponse,
    #[error("system clock is before the supported epoch")]
    Clock,
    #[error("async runtime setup failed")]
    AsyncRuntime(#[source] std::io::Error),
    #[error("foreground wait signal failed")]
    WaitSignal(#[source] std::io::Error),
    #[error("repository index wait was interrupted for operation {0}")]
    RepositoryIndexWaitInterrupted(OperationId),
    #[error("daemon request failed")]
    Public(Box<rootlight_error::PublicError>),
    #[error("daemon client failed")]
    Client(#[from] ClientError),
    #[error("daemon orchestration failed")]
    Service(#[from] ServiceError),
    #[error("operation journal failed")]
    Operations(#[from] rootlight_operations::OperationError),
    #[error("first-slice demo failed")]
    FirstSlice(#[from] FirstSliceError),
    #[error("first-slice demo filesystem setup failed")]
    DemoIo(#[source] std::io::Error),
    #[error("first-slice demo invariant failed")]
    DemoInvariant,
}

impl CliError {
    fn exit_family(&self) -> ExitFamily {
        if let Some(error) = self.embedded_public_error() {
            return exit_family_for_code(error.code());
        }
        if let Self::Client(error) = self
            && error.is_daemon_unavailable()
        {
            return ExitFamily::Unavailable;
        }
        if matches!(
            self,
            Self::WebService(web_service::WebServiceError::ElevatedExecution)
                | Self::WebService(web_service::WebServiceError::Runtime(
                    rootlight_runtime::RuntimeError::WindowsSystemExecutablePolicy(_),
                ))
        ) || matches!(
            self,
            Self::WebService(error) if error.is_privilege_inspection_failure()
        ) {
            return ExitFamily::SecurityPolicy;
        }
        match self {
            Self::Usage
            | Self::IncompletePathOverride
            | Self::InvalidSupportPath
            | Self::SupportOutputExists
            | Self::InvalidRuntimeTraceInput
            | Self::RuntimeTraceInputTooLarge
            | Self::RuntimeTraceRead(_)
            | Self::InvalidGenerationInput
            | Self::InvalidGenerationPath
            | Self::GenerationInputTooLarge
            | Self::GenerationRead(_)
            | Self::GenerationOutputExists
            | Self::InvalidRepairInventory
            | Self::RepairInventoryTooLarge
            | Self::InvalidUpdateInput
            | Self::UpdateInputTooLarge
            | Self::FilesystemUpdate(
                FilesystemUpdateError::InvalidInput
                | FilesystemUpdateError::InputTooLarge
                | FilesystemUpdateError::InvalidSignature
                | FilesystemUpdateError::InstallParentMissing,
            )
            | Self::InvalidOperation
            | Self::InvalidRepositoryRoot
            | Self::InvalidRepository
            | Self::InvalidRepositoryIndexMode
            | Self::InvalidRepositoryQuery
            | Self::InvalidNumericArgument
            | Self::InvalidTimeout
            | Self::FirstSlice(FirstSliceError::Sharing | FirstSliceError::RuntimeTrace(_)) => {
                ExitFamily::Usage
            }
            Self::FilesystemUpdate(
                FilesystemUpdateError::Health(_) | FilesystemUpdateError::UnsupportedPlatform,
            )
            | Self::HealthProbeNotReady => ExitFamily::Degraded,
            Self::Runtime(rootlight_runtime::RuntimeError::InsecureDirectory)
            | Self::Runtime(rootlight_runtime::RuntimeError::InvalidDiscovery)
            | Self::Runtime(rootlight_runtime::RuntimeError::InsecureEndpointArtifact)
            | Self::Runtime(rootlight_runtime::RuntimeError::InsecureLockFile)
            | Self::Runtime(rootlight_runtime::RuntimeError::InsecureOutputFile)
            | Self::Runtime(rootlight_runtime::RuntimeError::PrivateOutputSecurityPolicy(_))
            | Self::Runtime(rootlight_runtime::RuntimeError::WindowsSecurityPolicy)
            | Self::Runtime(rootlight_runtime::RuntimeError::WindowsSystemExecutablePolicy(_))
            | Self::Runtime(rootlight_runtime::RuntimeError::InvalidEndpoint(_))
            | Self::Operations(rootlight_operations::OperationError::InsecureLockFile)
            | Self::Operations(rootlight_operations::OperationError::WindowsSecurityPolicy) => {
                ExitFamily::SecurityPolicy
            }
            Self::FilesystemUpdate(FilesystemUpdateError::Busy) => ExitFamily::Unavailable,
            Self::Update(_)
            | Self::FilesystemUpdate(_)
            | Self::InvalidInstalledLayout
            | Self::HealthProbeOwnership => ExitFamily::SecurityPolicy,
            Self::Client(ClientError::DaemonUnavailable)
            | Self::Client(ClientError::DaemonExecutableMissing)
            | Self::Client(ClientError::DaemonLaunchFailed)
            | Self::Client(ClientError::DaemonLaunchCleanupTimedOut)
            | Self::Client(ClientError::DaemonStartTimedOut)
            | Self::WebService(_)
            | Self::DaemonActiveDuringUninstall
            | Self::Operations(
                rootlight_operations::OperationError::WriterBusy
                | rootlight_operations::OperationError::Busy,
            ) => ExitFamily::Unavailable,
            Self::Client(ClientError::ProtocolMismatch)
            | Self::Client(ClientError::MissingProtocol)
            | Self::Operations(rootlight_operations::OperationError::CorruptState)
            | Self::Operations(rootlight_operations::OperationError::CorruptSchema)
            | Self::Operations(rootlight_operations::OperationError::ForeignCatalog)
            | Self::Operations(rootlight_operations::OperationError::MigrationChecksumMismatch)
            | Self::Operations(rootlight_operations::OperationError::UnsupportedLegacySchema)
            | Self::Operations(rootlight_operations::OperationError::UnsupportedSchemaVersion {
                ..
            })
            | Self::Operations(rootlight_operations::OperationError::UnsupportedSqlite {
                ..
            })
            | Self::Operations(
                rootlight_operations::OperationError::UnsupportedSqliteCompileOptions
                | rootlight_operations::OperationError::UnsupportedSqliteConfiguration,
            ) => ExitFamily::RepairRequired,
            _ => ExitFamily::Internal,
        }
    }

    fn public_error(&self) -> Result<PublicError, rootlight_error::PublicErrorBuildError> {
        if let Some(error) = self.embedded_public_error() {
            return Ok(error.clone());
        }
        if matches!(self, Self::FirstSlice(FirstSliceError::Cancelled(_))) {
            return PublicError::builder(ErrorCode::Cancelled, "operation was cancelled").build();
        }
        if let Self::RepositoryIndexWaitInterrupted(operation) = self {
            return PublicError::builder(
                ErrorCode::Cancelled,
                "repository index wait was interrupted",
            )
            .operation(*operation)
            .build();
        }
        if matches!(self, Self::DaemonActiveDuringUninstall) {
            return PublicError::builder(
                ErrorCode::Busy,
                "stop the installed daemon before retrying uninstall",
            )
            .retryable()
            .next_action(NextAction::Retry)
            .build();
        }
        if matches!(
            self,
            Self::WebService(web_service::WebServiceError::ElevatedExecution)
        ) {
            return PublicError::builder(
                ErrorCode::PermissionDenied,
                "local web service requires a non-elevated process",
            )
            .build();
        }
        if matches!(
            self,
            Self::WebService(web_service::WebServiceError::Runtime(
                rootlight_runtime::RuntimeError::WindowsSystemExecutablePolicy(_),
            ))
        ) || matches!(
            self,
            Self::WebService(error) if error.is_privilege_inspection_failure()
        ) {
            return PublicError::builder(
                ErrorCode::PermissionDenied,
                "local web service privilege policy could not be verified",
            )
            .build();
        }
        if let Self::WebService(error) = self {
            return PublicError::builder(ErrorCode::Busy, "local web service is unavailable")
                .retryable()
                .detail(
                    DetailKey::parse("service_reason")?,
                    PublicValue::Label(SafeLabel::parse(error.diagnostic_reason())?),
                )
                .next_action(NextAction::Retry)
                .build();
        }
        if matches!(
            self,
            Self::FilesystemUpdate(FilesystemUpdateError::InstallParentMissing)
        ) {
            let field = DetailKey::parse("root")?;
            return PublicError::builder(
                ErrorCode::InvalidArgument,
                "installation parent directory does not exist",
            )
            .detail(
                DetailKey::parse("precondition")?,
                PublicValue::Label(SafeLabel::parse("parent_exists")?),
            )
            .next_action(NextAction::CorrectField { field })
            .build();
        }
        let (code, message, retryable) = match self.exit_family() {
            ExitFamily::Success => (ErrorCode::Internal, "internal operation failed", false),
            ExitFamily::Usage => (
                ErrorCode::InvalidArgument,
                "command arguments are invalid",
                false,
            ),
            ExitFamily::Unavailable => (ErrorCode::Busy, "daemon is unavailable", true),
            ExitFamily::Degraded => (ErrorCode::IncompleteCoverage, "service is degraded", false),
            ExitFamily::RepairRequired => (
                ErrorCode::MigrationRequired,
                "stored state requires repair",
                false,
            ),
            ExitFamily::SecurityPolicy => (
                ErrorCode::PermissionDenied,
                "security policy denied operation",
                false,
            ),
            ExitFamily::Internal => (ErrorCode::Internal, "internal operation failed", false),
        };
        let builder = PublicError::builder(code, message);
        let builder = if retryable {
            builder.retryable().next_action(NextAction::Retry)
        } else {
            builder
        };
        builder.build()
    }

    fn embedded_public_error(&self) -> Option<&PublicError> {
        match self {
            Self::Public(error) => Some(error),
            Self::Client(error) => error.as_public_error(),
            Self::Service(ServiceError::Public(error)) => Some(error),
            _ => None,
        }
    }
}

const fn exit_family_for_code(code: ErrorCode) -> ExitFamily {
    match code {
        ErrorCode::InvalidArgument => ExitFamily::Usage,
        ErrorCode::IncompleteCoverage | ErrorCode::UnsupportedCapability => ExitFamily::Degraded,
        ErrorCode::IndexCorrupt | ErrorCode::MigrationRequired => ExitFamily::RepairRequired,
        ErrorCode::PermissionDenied => ExitFamily::SecurityPolicy,
        ErrorCode::Busy | ErrorCode::ResourceExhausted | ErrorCode::ProtocolMismatch => {
            ExitFamily::Unavailable
        }
        ErrorCode::Internal
        | ErrorCode::NotFound
        | ErrorCode::Conflict
        | ErrorCode::StaleGeneration
        | ErrorCode::BudgetExceeded
        | ErrorCode::Cancelled
        | ErrorCode::AdapterFailed => ExitFamily::Internal,
        _ => ExitFamily::Internal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_ipc::{
        AsyncLocalListener, Endpoint, FrameCodec, read_client_hello_async, read_request_async,
        wait_for_peer_close_async, write_response_async, write_server_hello_async,
    };
    use rootlight_protocol::{
        CURRENT_PROTOCOL_MINOR,
        generated::{common::v1 as common, daemon::v1 as daemon},
    };

    struct SupportTempdir {
        _owner: tempfile::TempDir,
        path: PathBuf,
    }

    impl SupportTempdir {
        fn path(&self) -> &Path {
            &self.path
        }
    }

    fn support_tempdir() -> SupportTempdir {
        let temporary = tempfile::tempdir().expect("temporary directory is available");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            std::fs::set_permissions(temporary.path(), std::fs::Permissions::from_mode(0o700))
                .expect("temporary directory becomes private");
        }
        #[cfg(target_os = "macos")]
        let path =
            std::fs::canonicalize(temporary.path()).expect("temporary directory canonicalizes");
        #[cfg(not(target_os = "macos"))]
        let path = temporary.path().to_path_buf();
        SupportTempdir {
            _owner: temporary,
            path,
        }
    }

    fn operation_status() -> OperationStatus {
        OperationStatus {
            operation: OperationId::from_bytes([7; 16]),
            state: rootlight_client::OperationState::Running,
            revision: 3,
            completed_units: 0,
            total_units: 0,
            error: None,
            kind: OperationKind::ControlProbe,
            stage: OperationStage::Executing,
            plan_hash: [0; 32],
            detached: true,
            cancellation_requested: false,
            deadline_unix_ms: None,
            lease_expires_unix_ms: None,
            recovery_class: RecoveryClass::NotApplicable,
        }
    }

    fn repository_index_submission(operation: OperationId) -> RepositoryIndex {
        RepositoryIndex {
            repository: RepositoryId::from_bytes([8; 16]),
            operation,
            semantic_operation: None,
            state: rootlight_client::OperationState::Running,
            revision: 3,
            mode: RepositoryIndexMode::Structural,
            selected_analysis_mode: None,
            parent_generation: None,
            published_generation: None,
            discovered_inputs: 0,
            indexed_files: 0,
            extracted_files: 0,
            entities: 0,
            elapsed_micros: 0,
            estimated_disk_bytes: 4096,
            diagnostics: Vec::new(),
        }
    }

    fn repository_operation_status(
        operation: OperationId,
        state: rootlight_client::OperationState,
        revision: u64,
        index_stage: &str,
        retry_after_ms: Option<u32>,
    ) -> RepositoryOperationStatus {
        RepositoryOperationStatus {
            operation: OperationStatus {
                operation,
                state,
                revision,
                completed_units: 0,
                total_units: 0,
                error: None,
                kind: OperationKind::RepositoryIndex,
                stage: OperationStage::Executing,
                plan_hash: [0; 32],
                detached: true,
                cancellation_requested: false,
                deadline_unix_ms: None,
                lease_expires_unix_ms: None,
                recovery_class: RecoveryClass::NotApplicable,
            },
            published_generation: None,
            semantic_operation: None,
            started_unix_ms: 0,
            peak_rss_bytes: 0,
            written_bytes: 0,
            files_examined: 0,
            bytes_examined: 0,
            index_stage: index_stage.to_owned(),
            retry_after_ms,
            evidence: None,
            planning: None,
        }
    }

    fn foreground_index_peer() -> (SupportTempdir, Client, AsyncLocalListener) {
        let temporary = support_tempdir();
        #[cfg(unix)]
        let path = temporary.path().join("daemon.sock");
        #[cfg(windows)]
        let path = PathBuf::from(format!(
            r"\\.\pipe\rootlight-cli-poll-{}",
            temporary.path().file_name().unwrap().to_string_lossy()
        ));
        let endpoint = Endpoint::new(path).expect("local test endpoint validates");
        let listener = AsyncLocalListener::bind(endpoint.clone()).expect("local peer binds");
        let client = Client::new(endpoint, [25; 16], CLI_CLIENT_INSTANCE_ID);
        (temporary, client, listener)
    }

    fn foreground_index_response(
        operation: OperationId,
        revision: u64,
        state: daemon::OperationState,
        retry_after_ms: Option<u32>,
    ) -> daemon::response_envelope::Response {
        let succeeded = state == daemon::OperationState::Succeeded;
        daemon::response_envelope::Response::RepositoryOperationStatus(
            daemon::RepositoryOperationStatusResponse {
                schema_version: Some(common::ContractVersion { major: 1, minor: 0 }),
                operation: Some(daemon::OperationStatus {
                    operation: Some(common::OperationId {
                        value: operation.as_bytes().to_vec(),
                    }),
                    state: state as i32,
                    revision,
                    kind: daemon::OperationKind::RepositoryIndex as i32,
                    stage: if succeeded {
                        daemon::OperationStage::Cleanup
                    } else {
                        daemon::OperationStage::Executing
                    } as i32,
                    plan_hash: vec![0; 32],
                    detached: true,
                    recovery_class: daemon::RecoveryClass::NotApplicable as i32,
                    ..Default::default()
                }),
                published_generation: succeeded.then(|| common::GenerationId {
                    value: vec![26; 20],
                }),
                index_stage: if succeeded { "complete" } else { "analysis" }.to_owned(),
                retry_after_ms,
                index_completion: succeeded.then(|| daemon::RepositoryIndexCompletion {
                    repository: Some(common::RepositoryId { value: vec![8; 16] }),
                    discovered_inputs: 1,
                    indexed_files: 1,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
    }

    async fn serve_foreground_index_response(
        listener: &AsyncLocalListener,
        response: daemon::response_envelope::Response,
    ) -> (
        tokio::time::Instant,
        daemon::RepositoryOperationStatusRequest,
    ) {
        serve_foreground_index_response_for_minor(listener, response, CURRENT_PROTOCOL_MINOR, false)
            .await
    }

    async fn serve_foreground_index_response_for_minor(
        listener: &AsyncLocalListener,
        response: daemon::response_envelope::Response,
        protocol_minor: u32,
        wait_for_client_close: bool,
    ) -> (
        tokio::time::Instant,
        daemon::RepositoryOperationStatusRequest,
    ) {
        let mut stream = listener
            .accept_timeout(Duration::from_secs(2))
            .await
            .expect("foreground client connects");
        let received = tokio::time::Instant::now();
        let hello = read_client_hello_async(FrameCodec::default(), &mut stream)
            .await
            .expect("client hello decodes");
        assert_eq!(hello.expected_instance_nonce, [25; 16]);
        write_server_hello_async(
            FrameCodec::default(),
            &mut stream,
            &daemon::ServerHello {
                selected_protocol: Some(common::ContractVersion {
                    major: 1,
                    minor: protocol_minor,
                }),
                instance_nonce: vec![25; 16],
                ..Default::default()
            },
        )
        .await
        .expect("server hello writes");
        let request = read_request_async(FrameCodec::default(), &mut stream)
            .await
            .expect("status request decodes");
        write_response_async(
            FrameCodec::default(),
            &mut stream,
            &daemon::ResponseEnvelope {
                request_id: request.request_id,
                response: Some(response),
            },
        )
        .await
        .expect("status response writes");
        if wait_for_client_close {
            // The client cannot accept the frame until this peer closes.
            wait_for_peer_close_async(&mut stream)
                .await
                .expect("timed-out client closes its connection");
        }
        let Some(daemon::request_envelope::Request::RepositoryOperationStatus(request)) =
            request.request
        else {
            panic!("foreground wait sent a different request");
        };
        (received, request)
    }

    fn arguments(values: &[&str]) -> Vec<std::ffi::OsString> {
        values.iter().map(std::ffi::OsString::from).collect()
    }

    #[test]
    fn discovery_commands_do_not_require_daemon_state() {
        assert!(matches!(
            discovery_output(&[]),
            Some(DiscoveryOutput::Human(output)) if output == CLI_HELP
        ));
        assert!(matches!(
            discovery_output(&arguments(&["--version"])),
            Some(DiscoveryOutput::Human(_))
        ));
        let Some(DiscoveryOutput::Json(result)) =
            discovery_output(&arguments(&["--help", "--json"]))
        else {
            panic!("JSON help is selected");
        };
        let CommandResult::Help(help) = *result else {
            panic!("JSON discovery returns help");
        };
        assert_eq!(help.usage, "rootlight <command> [options]");
        assert!(
            help.repository_commands
                .iter()
                .any(|command| command.starts_with("repo index"))
        );
        assert!(help.service_commands.contains(&"web [--no-open]"));
        for command in [
            "diagnostics full --repo <repository-id>",
            "diagnostics storage --repo <repository-id> [--scrub]",
            "diagnostics adapter <language>",
            "diagnostics network-audit",
            "support-bundle [--repo <repository-id>] --output <file>",
            "repair [--repo <repository-id>] --dry-run <action> [--inventory <file>]",
        ] {
            assert!(help.service_commands.contains(&command));
        }
    }

    #[test]
    fn web_command_resolves_only_the_sibling_host_process() {
        let cli = PathBuf::from("target").join(format!("rootlight{}", env::consts::EXE_SUFFIX));
        let expected =
            PathBuf::from("target").join(format!("rootlight-web{}", env::consts::EXE_SUFFIX));
        assert_eq!(
            web_executable_for(&cli).expect("canonical CLI name resolves"),
            expected
        );
        assert!(matches!(
            web_executable_for(&PathBuf::from("target").join("foreign")),
            Err(CliError::InvalidInstalledLayout)
        ));
        assert!(matches!(
            run(arguments(&["web", "--no-open"])),
            Err(CliError::Usage)
        ));
    }

    #[test]
    fn automatic_web_launch_does_not_print_its_bootstrap_capability() {
        let entry_url = "http://127.0.0.1:43127/#bootstrap=operator-only-capability";

        assert_eq!(
            web_entry_announcement(entry_url, true),
            "Rootlight Web UI: http://127.0.0.1:43127"
        );
    }

    #[test]
    fn update_health_probe_requires_the_exact_private_invocation() {
        assert!(is_update_health_probe(&arguments(&[
            "--update-health-probe"
        ])));
        for values in [
            vec![],
            vec!["health"],
            vec!["--standalone", "--update-health-probe"],
            vec!["--update-health-probe", "--json"],
            vec!["--asset-dir", "--update-health-probe"],
        ] {
            assert!(!is_update_health_probe(&arguments(&values)));
        }
    }

    #[test]
    fn update_probe_stages_survive_actual_child_exits_without_changing_public_errors() {
        for (fixture, expected, public_exit) in [
            (
                "timeout",
                UpdateHealthProbeFailure::DaemonStartTimedOut,
                ExitFamily::Unavailable,
            ),
            (
                "startup",
                UpdateHealthProbeFailure::DaemonStartFailed,
                ExitFamily::Internal,
            ),
            (
                "health",
                UpdateHealthProbeFailure::HealthRpcFailed,
                ExitFamily::Internal,
            ),
            (
                "not-ready",
                UpdateHealthProbeFailure::HealthNotReady,
                ExitFamily::Degraded,
            ),
            (
                "ownership",
                UpdateHealthProbeFailure::OwnershipMissing,
                ExitFamily::SecurityPolicy,
            ),
            (
                "shutdown",
                UpdateHealthProbeFailure::ShutdownFailed,
                ExitFamily::Internal,
            ),
            (
                "preparation",
                UpdateHealthProbeFailure::PreparationFailed,
                ExitFamily::Usage,
            ),
        ] {
            let output =
                std::process::Command::new(env::current_exe().expect("test binary resolves"))
                    .args([
                        "--exact",
                        "tests::update_health_probe_exit_fixture",
                        "--nocapture",
                    ])
                    .env("ROOTLIGHT_TEST_UPDATE_PROBE_EXIT", fixture)
                    .env(UPDATE_HEALTH_STATE_DIR_ENV, "relative-state")
                    .output()
                    .expect("update probe fixture exits");
            assert_eq!(
                output
                    .status
                    .code()
                    .and_then(UpdateHealthProbeFailure::from_exit_code),
                Some(expected),
                "{fixture} preserves its stage"
            );
            let stderr = String::from_utf8(output.stderr).expect("error envelope is UTF-8");
            let envelope: serde_json::Value = serde_json::from_str(stderr.trim())
                .expect("private failure retains its public JSON envelope");
            assert_eq!(
                envelope["exit_family"],
                serde_json::to_value(public_exit).expect("public exit family serializes"),
                "{fixture} public exit is unchanged"
            );
            assert!(!stderr.contains("private-source-and-bootstrap-capability"));
            assert!(!stderr.contains("relative-state"));
        }
    }

    #[test]
    fn update_health_probe_exit_fixture() {
        let Ok(fixture) = env::var("ROOTLIGHT_TEST_UPDATE_PROBE_EXIT") else {
            return;
        };
        let private_io = || {
            ClientError::LaunchIo(std::io::Error::other(
                "private-source-and-bootstrap-capability",
            ))
        };
        let error = match fixture.as_str() {
            "timeout" => UpdateHealthProbeError::daemon_start(ClientError::DaemonStartTimedOut),
            "startup" => UpdateHealthProbeError::daemon_start(private_io()),
            "health" => UpdateHealthProbeError {
                failure: UpdateHealthProbeFailure::HealthRpcFailed,
                error: ClientError::RequestTimedOut.into(),
            },
            "not-ready" => UpdateHealthProbeError {
                failure: UpdateHealthProbeFailure::HealthNotReady,
                error: CliError::HealthProbeNotReady,
            },
            "ownership" => UpdateHealthProbeError {
                failure: UpdateHealthProbeFailure::OwnershipMissing,
                error: CliError::HealthProbeOwnership,
            },
            "shutdown" => UpdateHealthProbeError {
                failure: UpdateHealthProbeFailure::ShutdownFailed,
                error: private_io().into(),
            },
            "preparation" => execute_update_health_probe()
                .expect_err("relative state input fails before daemon startup"),
            _ => panic!("update probe fixture is declared by its parent"),
        };
        std::process::exit(i32::from(render_update_health_probe_failure(error)));
    }

    #[test]
    fn explicit_no_open_preserves_the_operator_bootstrap_handoff() {
        let entry_url = "http://127.0.0.1:43127/#bootstrap=operator-only-capability";

        assert_eq!(
            web_entry_announcement(entry_url, false),
            format!("Rootlight Web UI: {entry_url}")
        );
    }

    #[test]
    fn repository_lifecycle_commands_preserve_all_cli_options() {
        let default_index = parse_repository_command(&arguments(&["index", "C:/source"]))
            .expect("default repository index arguments parse");
        assert_eq!(
            default_index,
            RepositoryCliCommand::Index {
                root: "C:/source".to_owned(),
                mode: RepositoryIndexMode::Auto,
                wait_for_completion: false,
            }
        );

        let attached_index =
            parse_repository_command(&arguments(&["index", "C:/source", "--attached"]))
                .expect("attached repository index arguments parse");
        assert_eq!(
            attached_index,
            RepositoryCliCommand::Index {
                root: "C:/source".to_owned(),
                mode: RepositoryIndexMode::Auto,
                wait_for_completion: true,
            }
        );

        let index = parse_repository_command(&arguments(&[
            "index",
            "C:/source",
            "--detached",
            "--mode",
            "structural",
        ]))
        .expect("repository index arguments parse");
        assert_eq!(
            index,
            RepositoryCliCommand::Index {
                root: "C:/source".to_owned(),
                mode: RepositoryIndexMode::Structural,
                wait_for_completion: false,
            }
        );
        let rebuild =
            parse_repository_command(&arguments(&["index", "C:/source", "--mode", "rebuild"]))
                .expect("clean rebuild arguments parse");
        assert_eq!(
            rebuild,
            RepositoryCliCommand::Index {
                root: "C:/source".to_owned(),
                mode: RepositoryIndexMode::Rebuild,
                wait_for_completion: false,
            }
        );

        let list = parse_repository_command(&arguments(&[
            "list",
            "--query",
            "root",
            "--max-results",
            "25",
        ]))
        .expect("repository list arguments parse");
        assert_eq!(
            list,
            RepositoryCliCommand::List {
                max_results: Some(25),
                query: Some("root".to_owned()),
            }
        );

        let repository = RepositoryId::from_bytes([3; 16]);
        let generation = GenerationId::from_bytes([4; 20]);
        let status = parse_repository_command(&arguments(&[
            "status",
            &repository.to_string(),
            "--generation",
            &generation.to_string(),
        ]))
        .expect("repository status arguments parse");
        assert_eq!(
            status,
            RepositoryCliCommand::Status {
                repository,
                generation: ClientGenerationSelector::Generation(generation),
            }
        );

        let operation = OperationId::from_bytes([5; 16]);
        let operation_status = parse_repository_operation_command(&arguments(&[
            "status",
            &operation.to_string(),
            "--after-revision",
            "7",
            "--wait-ms",
            "30000",
        ]))
        .expect("operation status arguments parse");
        assert_eq!(
            operation_status,
            RepositoryOperationCliCommand::Status {
                operation,
                wait_ms: Some(30_000),
                after_revision: Some(7),
            }
        );
        assert_eq!(
            parse_repository_operation_command(&arguments(&["cancel", &operation.to_string(),]))
                .expect("operation cancel arguments parse"),
            RepositoryOperationCliCommand::Cancel { operation }
        );
    }

    #[test]
    fn foreground_index_polling_tracks_revisions_and_server_retry_hints() {
        let operation = OperationId::from_bytes([9; 16]);
        assert_eq!(
            RepositoryIndexPoll::initial(3),
            RepositoryIndexPoll {
                wait_ms: INITIAL_REPOSITORY_INDEX_POLL_MS,
                after_revision: 3,
            }
        );

        let hinted = repository_operation_status(
            operation,
            rootlight_client::OperationState::Running,
            4,
            "analysis",
            Some(1_250),
        );
        assert_eq!(
            RepositoryIndexPoll::after(&hinted),
            RepositoryIndexPoll {
                wait_ms: 1_250,
                after_revision: 4,
            }
        );

        let mut stage_fallback = hinted;
        stage_fallback.operation.revision = 5;
        stage_fallback.retry_after_ms = None;
        assert_eq!(
            RepositoryIndexPoll::after(&stage_fallback),
            RepositoryIndexPoll {
                wait_ms: 750,
                after_revision: 5,
            }
        );

        stage_fallback.retry_after_ms = Some(0);
        assert_eq!(
            RepositoryIndexPoll::after(&stage_fallback).wait_ms,
            MIN_REPOSITORY_INDEX_POLL_MS
        );
        stage_fallback.retry_after_ms = Some(u32::MAX);
        assert_eq!(
            RepositoryIndexPoll::after(&stage_fallback).wait_ms,
            MAX_REPOSITORY_INDEX_POLL_MS
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn foreground_index_polling_paces_immediate_revision_changes() {
        let (_temporary, client, listener) = foreground_index_peer();
        let operation = OperationId::from_bytes([27; 16]);
        let started = tokio::time::Instant::now();
        let server = async {
            let mut requests = Vec::new();
            for (revision, state, hint) in [
                (4, daemon::OperationState::Running, Some(0)),
                (5, daemon::OperationState::Running, Some(80)),
                (6, daemon::OperationState::Succeeded, None),
            ] {
                requests.push(
                    serve_foreground_index_response(
                        &listener,
                        foreground_index_response(operation, revision, state, hint),
                    )
                    .await,
                );
            }
            requests
        };
        let wait = wait_for_repository_index_with_interrupt(
            &client,
            repository_index_submission(operation),
            std::future::pending(),
        );
        let (requests, result) =
            tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(server, wait) })
                .await
                .expect("foreground wait completes within its bound");
        assert_eq!(result.unwrap().revision, 6);
        // The baseline precedes the first RPC, so scheduler delays can only
        // increase these cumulative lower bounds.
        assert!(requests[1].0 >= started + Duration::from_millis(50));
        assert!(requests[2].0 >= started + Duration::from_millis(130));
        for ((_, request), revision) in requests.iter().zip([3, 4, 5]) {
            assert_eq!(request.after_revision, Some(revision));
            assert_eq!(
                request.action,
                daemon::RepositoryOperationAction::RepositoryOperationGet as i32
            );
        }
        assert_eq!(requests[1].1.wait_ms, Some(MIN_REPOSITORY_INDEX_POLL_MS));
        assert_eq!(requests[2].1.wait_ms, Some(80));
    }

    #[test]
    fn foreground_index_polling_counts_time_already_spent_in_the_request() {
        let observed = tokio::time::Instant::now();
        let started = observed - Duration::from_millis(900);
        let status = repository_operation_status(
            OperationId::from_bytes([28; 16]),
            rootlight_client::OperationState::Running,
            4,
            "analysis",
            Some(750),
        );
        let next = RepositoryIndexPoll::after(&status)
            .next_request_at(started)
            .expect("bounded interval has a deadline");
        assert_eq!(next, started + Duration::from_millis(750));
        assert!(
            next <= observed,
            "an elapsed long poll needs no extra delay"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn foreground_index_polling_paces_from_the_successful_busy_retry() {
        let (_temporary, client, listener) = foreground_index_peer();
        let operation = OperationId::from_bytes([29; 16]);
        let started = tokio::time::Instant::now();
        let server = async {
            let mut requests = Vec::new();
            for response in [
                daemon::response_envelope::Response::Error(common::PublicError {
                    code: common::ErrorCode::Busy as i32,
                    message: "repository publication is busy".to_owned(),
                    retryable: true,
                    retry_after_ms: Some(80),
                    ..Default::default()
                }),
                foreground_index_response(operation, 4, daemon::OperationState::Running, Some(100)),
                foreground_index_response(operation, 5, daemon::OperationState::Succeeded, None),
            ] {
                requests.push(serve_foreground_index_response(&listener, response).await);
            }
            requests
        };
        let wait = wait_for_repository_index_with_interrupt(
            &client,
            repository_index_submission(operation),
            std::future::pending(),
        );
        let (requests, result) =
            tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(server, wait) })
                .await
                .expect("busy foreground wait completes within its bound");
        assert_eq!(result.unwrap().revision, 5);
        assert!(requests[1].0 >= started + Duration::from_millis(80));
        assert!(requests[2].0 >= started + Duration::from_millis(180));
        assert_eq!(requests[0].1.after_revision, Some(3));
        assert_eq!(requests[1].1.after_revision, Some(3));
        assert_eq!(requests[2].1.after_revision, Some(4));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn foreground_index_polling_retries_the_same_status_after_a_transport_timeout() {
        let (_temporary, client, listener) = foreground_index_peer();
        let operation = OperationId::from_bytes([30; 16]);
        let submission = repository_index_submission(operation);
        let repository = submission.repository;
        let server = async {
            let initial = serve_foreground_index_response(
                &listener,
                foreground_index_response(operation, 4, daemon::OperationState::Running, Some(200)),
            )
            .await;
            let expired = serve_foreground_index_response_for_minor(
                &listener,
                daemon::response_envelope::Response::Error(common::PublicError {
                    code: common::ErrorCode::Busy as i32,
                    message: "daemon request timed out".to_owned(),
                    retryable: true,
                    ..Default::default()
                }),
                CURRENT_PROTOCOL_MINOR,
                true,
            )
            .await;
            let retried = serve_foreground_index_response(
                &listener,
                foreground_index_response(operation, 5, daemon::OperationState::Succeeded, None),
            )
            .await;
            (initial, expired, retried)
        };
        let wait =
            wait_for_repository_index_with_interrupt(&client, submission, std::future::pending());
        let ((initial, expired, retried), result) =
            tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(server, wait) })
                .await
                .expect("foreground wait completes after a status timeout");
        assert_eq!(initial.1.after_revision, Some(3));
        assert_eq!(expired.1.after_revision, Some(4));
        assert_eq!(expired.1.wait_ms, Some(200));
        assert_eq!(retried.1, expired.1);
        assert_eq!(retried.1.operation, initial.1.operation);
        assert_eq!(
            retried.1.action,
            daemon::RepositoryOperationAction::RepositoryOperationGet as i32
        );
        assert!(retried.0 >= expired.0 + Duration::from_millis(450));
        let result = result.expect("the original durable index reaches terminal success");
        assert_eq!(result.repository, repository);
        assert_eq!(result.operation, operation);
        assert_eq!(result.revision, 5);
        assert_eq!(result.state, rootlight_client::OperationState::Succeeded);
        assert_eq!(
            result.published_generation,
            Some(GenerationId::from_bytes([26; 20]))
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn foreground_index_polling_returns_the_status_timeout_after_bounded_retries() {
        let (_temporary, client, listener) = foreground_index_peer();
        let operation = OperationId::from_bytes([31; 16]);
        let server = async {
            let mut requests = Vec::new();
            for _ in 0..=REPOSITORY_INDEX_STATUS_TIMEOUT_RETRIES {
                let (_, request) = serve_foreground_index_response_for_minor(
                    &listener,
                    foreground_index_response(operation, 4, daemon::OperationState::Running, None),
                    CURRENT_PROTOCOL_MINOR,
                    true,
                )
                .await;
                requests.push(request);
            }
            requests
        };
        let wait = wait_for_repository_index_with_interrupt(
            &client,
            repository_index_submission(operation),
            std::future::pending(),
        );
        let (requests, result) =
            tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(server, wait) })
                .await
                .expect("status transport retries exhaust within the bound");
        assert_eq!(
            requests.len(),
            usize::from(REPOSITORY_INDEX_STATUS_TIMEOUT_RETRIES) + 1
        );
        assert!(requests.windows(2).all(|pair| pair[0] == pair[1]));
        assert_eq!(requests[0].after_revision, Some(3));
        assert!(matches!(
            result,
            Err(CliError::Client(ClientError::RequestTimedOut))
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn foreground_index_polling_interrupts_the_pacing_delay() {
        let (_temporary, client, listener) = foreground_index_peer();
        let operation = OperationId::from_bytes([30; 16]);
        let (observed, observation) = tokio::sync::oneshot::channel();
        let server = async {
            serve_foreground_index_response(
                &listener,
                foreground_index_response(
                    operation,
                    4,
                    daemon::OperationState::Running,
                    Some(30_000),
                ),
            )
            .await;
            observed
                .send(())
                .expect("wait still observes the first response");
            serve_foreground_index_response(
                &listener,
                foreground_index_response(
                    operation,
                    5,
                    daemon::OperationState::Cancelling,
                    Some(50),
                ),
            )
            .await
            .1
        };
        let interrupt = async {
            observation.await.expect("peer sends the first status");
            tokio::time::sleep(Duration::from_millis(25)).await;
            Ok(())
        };
        let wait = wait_for_repository_index_with_interrupt(
            &client,
            repository_index_submission(operation),
            interrupt,
        );
        let (request, result) =
            tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(server, wait) })
                .await
                .expect("interrupt bypasses the thirty-second pacing delay");
        assert!(
            matches!(result, Err(CliError::RepositoryIndexWaitInterrupted(actual)) if actual == operation)
        );
        assert_eq!(
            request.action,
            daemon::RepositoryOperationAction::RepositoryOperationCancel as i32
        );
        assert_eq!(request.wait_ms, None);
        assert_eq!(request.after_revision, None);
    }

    #[test]
    fn foreground_index_polling_retries_only_matching_retryable_busy_errors() {
        let operation = OperationId::from_bytes([9; 16]);
        let other_operation = OperationId::from_bytes([10; 16]);
        let busy = ClientError::Public(Box::new(
            PublicError::builder(ErrorCode::Busy, "repository index is still running")
                .retry_after(Duration::from_millis(100))
                .build()
                .expect("bounded retry hint is valid"),
        ));
        assert_eq!(
            RepositoryIndexPoll::retryable_busy_delay(&busy, operation),
            Some(Duration::from_millis(100))
        );

        let without_hint = ClientError::Public(Box::new(
            PublicError::builder(ErrorCode::Busy, "repository index is still running")
                .retryable()
                .build()
                .expect("retryable busy error is valid"),
        ));
        assert_eq!(
            RepositoryIndexPoll::retryable_busy_delay(&without_hint, operation),
            Some(Duration::from_millis(u64::from(
                INITIAL_REPOSITORY_INDEX_POLL_MS
            )))
        );

        let unrelated = ClientError::Public(Box::new(
            PublicError::builder(ErrorCode::Busy, "another operation is running")
                .retryable()
                .operation(other_operation)
                .build()
                .expect("operation-scoped busy error is valid"),
        ));
        assert_eq!(
            RepositoryIndexPoll::retryable_busy_delay(&unrelated, operation),
            None
        );

        let terminal = ClientError::Public(Box::new(
            PublicError::builder(ErrorCode::Busy, "retry is not permitted")
                .build()
                .expect("non-retryable busy error is valid"),
        ));
        assert_eq!(
            RepositoryIndexPoll::retryable_busy_delay(&terminal, operation),
            None
        );
    }

    #[test]
    fn foreground_index_completion_preserves_the_submission_contract() {
        let operation = OperationId::from_bytes([10; 16]);
        let generation = GenerationId::from_bytes([11; 20]);
        let mut submission = repository_index_submission(operation);
        let mut completion = repository_operation_status(
            operation,
            rootlight_client::OperationState::Succeeded,
            8,
            "complete",
            None,
        );
        completion.published_generation = Some(generation);
        completion.evidence = Some(rootlight_client::RepositoryOperationEvidence {
            build_strategy: rootlight_client::RepositoryBuildStrategy::DependencyDirected,
            fallback_reason: None,
            invalidated_units: 2,
            changed_inputs: 1,
            changed_files: 1,
            reused_files: 4,
            rebuilt_files: 2,
            reused_facts: 10,
            rebuilt_facts: 3,
            referenced_bytes: 128,
            newly_written_bytes: 64,
            reserved_memory_bytes: 256,
            owned_memory_bytes: 64,
            retained_durable_bytes: 192,
            invalidation_trace_json: None,
            fact_work: None,
        });

        apply_repository_index_completion(&mut submission, completion, None)
            .expect("terminal status completes the original submission");

        assert_eq!(
            submission.state,
            rootlight_client::OperationState::Succeeded
        );
        assert_eq!(submission.revision, 8);
        assert_eq!(submission.published_generation, Some(generation));
        assert_eq!(submission.indexed_files, 6);
        assert_eq!(submission.discovered_inputs, 6);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn foreground_index_completion_uses_exact_publication_counts_and_diagnostics() {
        let (_temporary, client, listener) = foreground_index_peer();
        let operation = OperationId::from_bytes([31; 16]);
        let generation = GenerationId::from_bytes([26; 20]);
        let parent = GenerationId::from_bytes([34; 20]);
        let semantic_operation = OperationId::from_bytes([32; 16]);
        let mut submission = repository_index_submission(operation);
        submission.mode = RepositoryIndexMode::Auto;
        submission.parent_generation = Some(parent);
        let mut response =
            foreground_index_response(operation, 8, daemon::OperationState::Succeeded, None);
        let daemon::response_envelope::Response::RepositoryOperationStatus(status) = &mut response
        else {
            panic!("foreground reply must be an operation status");
        };
        status.build_strategy =
            daemon::RepositoryBuildStrategy::RepositoryBuildDependencyDirected as i32;
        status.rebuilt_files = 504;
        status.semantic_operation = Some(common::OperationId {
            value: semantic_operation.as_bytes().to_vec(),
        });
        let diagnostic = daemon::RepositoryIndexDiagnostic {
            code: "project-adapter-partitioned-coverage".to_owned(),
            message: "project analysis used bounded partitions".to_owned(),
        };
        let completion = status
            .index_completion
            .as_mut()
            .expect("completion is present");
        completion.discovered_inputs = 508;
        completion.indexed_files = 509;
        completion.extracted_files = 1;
        completion.entities = 7_231;
        completion.elapsed_micros = 18_500;
        completion.diagnostics = vec![diagnostic.clone()];

        let wait =
            wait_for_repository_index_with_interrupt(&client, submission, std::future::pending());
        let server = serve_foreground_index_response(&listener, response);
        let ((_, request), result) =
            tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(server, wait) })
                .await
                .expect("foreground wait completes within its bound");

        assert_eq!(
            request.operation.unwrap().value.as_slice(),
            operation.as_bytes()
        );
        assert_eq!(
            request.action,
            daemon::RepositoryOperationAction::RepositoryOperationGet as i32
        );
        assert_eq!(request.after_revision, Some(3));
        let completed = result.expect("the exact publication completes the original operation");
        assert_eq!(completed.operation, operation);
        assert_eq!(completed.revision, 8);
        assert_eq!(completed.mode, RepositoryIndexMode::Auto);
        assert_eq!(completed.semantic_operation, Some(semantic_operation));
        assert_eq!(completed.parent_generation, Some(parent));
        assert_eq!(completed.published_generation, Some(generation));
        assert_eq!(completed.discovered_inputs, 508);
        assert_eq!(completed.indexed_files, 509);
        assert_eq!(completed.extracted_files, 1);
        assert_eq!(completed.entities, 7_231);
        assert_eq!(completed.elapsed_micros, 18_500);
        assert_eq!(completed.estimated_disk_bytes, 4096);
        let json = serde_json::to_value(completed).expect("existing CLI result serializes");
        assert_eq!(
            json["diagnostics"],
            serde_json::json!([{"code": diagnostic.code, "message": diagnostic.message}])
        );
        assert!(json.get("index_completion").is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn foreground_index_completion_requires_a_valid_receipt_after_negotiation() {
        let current = rootlight_protocol::INDEX_COMPLETION_SUMMARY_PROTOCOL_MINOR;
        let operation = OperationId::from_bytes([33; 16]);
        for (minor, case, expected_indexed) in [
            (current - 1, "absent", Some(504)),
            (current - 1, "present", None),
            (current, "retained generation", Some(1)),
            (current, "absent", None),
            (current, "foreign repository", None),
            (current, "invalid extracted count", None),
            (current, "duplicate diagnostic", None),
        ] {
            let (_temporary, client, listener) = foreground_index_peer();
            let mut response =
                foreground_index_response(operation, 8, daemon::OperationState::Succeeded, None);
            let daemon::response_envelope::Response::RepositoryOperationStatus(status) =
                &mut response
            else {
                panic!("foreground reply must be an operation status");
            };
            status.build_strategy =
                daemon::RepositoryBuildStrategy::RepositoryBuildDependencyDirected as i32;
            status.rebuilt_files = 504;
            let completion = status
                .index_completion
                .as_mut()
                .expect("completion is present");
            match case {
                "absent" => status.index_completion = None,
                "present" => {}
                "retained generation" => {
                    status.build_strategy =
                        daemon::RepositoryBuildStrategy::RepositoryBuildRetainedGeneration as i32;
                    status.rebuilt_files = 0;
                    status.reused_files = 1;
                }
                "foreign repository" => {
                    completion.repository = Some(common::RepositoryId { value: vec![9; 16] });
                }
                "invalid extracted count" => completion.extracted_files = 2,
                "duplicate diagnostic" => {
                    let diagnostic = daemon::RepositoryIndexDiagnostic {
                        code: "project-adapter-partitioned-coverage".to_owned(),
                        message: "project analysis used bounded partitions".to_owned(),
                    };
                    completion.diagnostics = vec![diagnostic; 2];
                }
                _ => unreachable!(),
            }
            let server =
                serve_foreground_index_response_for_minor(&listener, response, minor, false);
            let mut submission = repository_index_submission(operation);
            let parent =
                (case == "retained generation").then(|| GenerationId::from_bytes([26; 20]));
            submission.parent_generation = parent;
            let wait = wait_for_repository_index_with_interrupt(
                &client,
                submission,
                std::future::pending(),
            );
            let ((_, request), result) =
                tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(server, wait) })
                    .await
                    .expect("foreground wait completes within its bound");
            assert_eq!(
                request.operation.unwrap().value.as_slice(),
                operation.as_bytes()
            );
            if let Some(indexed) = expected_indexed {
                let completed = result.expect("negotiated completion keeps its result");
                assert_eq!(completed.discovered_inputs, indexed);
                assert_eq!(completed.indexed_files, indexed);
                assert_eq!(completed.parent_generation, parent);
                if parent.is_some() {
                    assert_eq!(completed.published_generation, parent);
                }
            } else {
                assert!(result.is_err(), "minor {minor} accepted {case}");
            }
        }
    }

    #[test]
    fn interrupted_foreground_wait_reports_the_durable_operation() {
        let operation = OperationId::from_bytes([12; 16]);
        let error = CliError::RepositoryIndexWaitInterrupted(operation)
            .public_error()
            .expect("interrupted wait builds a public error");

        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert_eq!(error.operation(), Some(operation));
    }

    #[test]
    fn operation_result_discriminator_does_not_collide_with_operation_kind() {
        let envelope = CliEnvelope::success(CommandResult::OperationStatus(operation_status()));
        let json = serde_json::to_value(envelope).expect("CLI envelope serializes");

        assert_eq!(json["contract_version"], "1.0");
        assert_eq!(json["result"]["type"], "operation_status");
        assert_eq!(json["result"]["data"]["kind"], "control_probe");
    }

    #[test]
    fn generation_commands_export_and_verify_a_read_only_bundle() {
        let temporary = support_tempdir();
        let paths = RuntimePaths::new(
            temporary.path().join("state"),
            temporary.path().join("runtime"),
        )
        .expect("runtime paths are valid");
        paths.prepare_owner().expect("runtime paths are private");
        let repository_root = temporary.path().join("repository");
        fs::create_dir(&repository_root).expect("repository root creates");
        fs::create_dir(repository_root.join("src")).expect("source directory creates");
        fs::write(
            repository_root.join("src/lib.rs"),
            FIRST_SLICE_SOURCE_BEFORE,
        )
        .expect("source writes");
        let cancellation = generation_transfer_cancellation().expect("deadline is representable");
        let indexed = {
            let mut service = FirstSliceService::new_durable(
                SHARED_GENERATION_RETENTION,
                paths.state_dir(),
                &cancellation,
            )
            .expect("durable service initializes");
            service
                .index_rust_fixture(&repository_root, &cancellation)
                .expect("fixture indexes")
        };

        let bundle = temporary.path().join("generation.rlshare");
        let export_arguments = [
            std::ffi::OsString::from("--repository"),
            std::ffi::OsString::from(indexed.repository.to_string()),
            std::ffi::OsString::from("--generation"),
            std::ffi::OsString::from(indexed.generation.to_string()),
            std::ffi::OsString::from("--output"),
            bundle.as_os_str().to_owned(),
        ];
        let CommandResult::GenerationExport(exported) = execute_generation_export(
            &paths,
            load_storage_policy(&paths).expect("storage policy resolves"),
            &export_arguments,
        )
        .expect("generation exports") else {
            panic!("generation export returned the wrong result");
        };
        assert!(bundle.is_file());
        assert!(exported.read_only);
        assert!(!exported.activated);

        let import_arguments = [
            std::ffi::OsString::from("--input"),
            bundle.as_os_str().to_owned(),
            std::ffi::OsString::from("--repository"),
            std::ffi::OsString::from(exported.repository.to_string()),
            std::ffi::OsString::from("--source-set-hash"),
            std::ffi::OsString::from(exported.source_set_hash.to_string()),
            std::ffi::OsString::from("--generation"),
            std::ffi::OsString::from(exported.generation.to_string()),
        ];
        let CommandResult::GenerationImport(imported) =
            execute_generation_import(&import_arguments).expect("generation imports")
        else {
            panic!("generation import returned the wrong result");
        };
        assert_eq!(imported, exported);
    }

    #[test]
    fn runtime_trace_command_imports_a_read_only_generation_overlay() {
        let temporary = support_tempdir();
        let paths = RuntimePaths::new(
            temporary.path().join("state"),
            temporary.path().join("runtime"),
        )
        .expect("runtime paths are valid");
        paths.prepare_owner().expect("runtime paths are private");
        let repository_root = temporary.path().join("repository");
        fs::create_dir(&repository_root).expect("repository root creates");
        fs::create_dir(repository_root.join("src")).expect("source directory creates");
        fs::write(
            repository_root.join("src/lib.rs"),
            FIRST_SLICE_SOURCE_BEFORE,
        )
        .expect("source writes");
        let cancellation = generation_transfer_cancellation().expect("deadline is representable");
        let (indexed, symbol) = {
            let mut service = FirstSliceService::new_durable(
                SHARED_GENERATION_RETENTION,
                paths.state_dir(),
                &cancellation,
            )
            .expect("durable service initializes");
            let indexed = service
                .index_rust_fixture(&repository_root, &cancellation)
                .expect("fixture indexes");
            let located = service
                .code_locate(
                    indexed.generation,
                    "answer".to_owned(),
                    LocateMode::Exact,
                    1,
                    0,
                    &cancellation,
                )
                .expect("fixture symbol locates");
            (indexed, located.data.hits[0].symbol)
        };
        let trace = temporary.path().join("runtime-trace.json");
        fs::write(
            &trace,
            serde_json::to_vec(&serde_json::json!({
                "schema": RUNTIME_TRACE_SCHEMA_VERSION,
                "repository": indexed.repository,
                "generation": indexed.generation,
                "producer": {
                    "name": "cli-test-tracer",
                    "version": "1.0.0",
                    "configuration_hash": content_hash(b"cli-test-tracer-config"),
                    "binary_digest": content_hash(b"cli-test-tracer-binary"),
                },
                "records": [{
                    "kind": "calls",
                    "subject": symbol,
                    "object": symbol,
                    "count": 4,
                }],
            }))
            .expect("trace JSON encodes"),
        )
        .expect("trace input writes");
        let arguments = [
            std::ffi::OsString::from("--input"),
            trace.as_os_str().to_owned(),
            std::ffi::OsString::from("--repository"),
            std::ffi::OsString::from(indexed.repository.to_string()),
            std::ffi::OsString::from("--generation"),
            std::ffi::OsString::from(indexed.generation.to_string()),
        ];

        let CommandResult::RuntimeTraceImport(receipt) = execute_runtime_trace_import(
            &paths,
            load_storage_policy(&paths).expect("storage policy resolves"),
            &arguments,
        )
        .expect("runtime trace imports") else {
            panic!("runtime trace import returned the wrong result");
        };

        assert_eq!(receipt.schema_version, RUNTIME_TRACE_RECEIPT_SCHEMA);
        assert_eq!(receipt.trace_schema_version, RUNTIME_TRACE_SCHEMA_VERSION);
        assert_eq!(receipt.repository, indexed.repository);
        assert_eq!(receipt.generation, indexed.generation);
        assert_eq!(receipt.relation_records, 1);
        assert_eq!(receipt.total_observations, 4);
        assert!(receipt.read_only);
        assert!(!receipt.persisted);
        assert!(!receipt.static_generation_mutated);
        let restored = FirstSliceService::new_durable(
            SHARED_GENERATION_RETENTION,
            paths.state_dir(),
            &cancellation,
        )
        .expect("durable state restores");
        assert_eq!(
            restored.active_generation_for(indexed.repository),
            Some(indexed.generation)
        );
    }

    #[test]
    fn update_health_runtime_supports_a_nonce_specific_endpoint() {
        let state =
            update_health_state_tempdir().expect("bounded health state directory is available");
        let runtime =
            update_health_runtime_tempdir().expect("bounded health runtime directory is available");
        let paths = RuntimePaths::new(state.path().join("state"), runtime.path().to_path_buf())
            .expect("health runtime paths are valid");
        paths
            .prepare_owner()
            .expect("health runtime paths become owner-private");

        paths
            .endpoint([7; 16])
            .expect("health runtime endpoint is representable");
    }

    #[test]
    fn live_daemon_makes_installed_uninstall_explicitly_retryable() {
        let error = classify_uninstall_daemon_probe(Ok(()))
            .expect_err("a connected daemon prevents uninstall");
        assert!(matches!(error, CliError::DaemonActiveDuringUninstall));
        assert_eq!(error.exit_family(), ExitFamily::Unavailable);
        let public = error.public_error().expect("public error builds");
        assert_eq!(public.code(), ErrorCode::Busy);
        assert_eq!(
            public.message(),
            "stop the installed daemon before retrying uninstall"
        );
        assert!(public.retryable());
        assert_eq!(public.next_actions(), &[NextAction::Retry]);

        classify_uninstall_daemon_probe(Err(ClientError::DaemonUnavailable))
            .expect("an absent daemon permits uninstall");
    }

    #[test]
    fn elevated_web_service_launch_is_a_security_policy_failure() {
        let error = CliError::WebService(web_service::WebServiceError::ElevatedExecution);

        assert_eq!(error.exit_family(), ExitFamily::SecurityPolicy);
        let public = error.public_error().expect("public error builds");
        assert_eq!(public.code(), ErrorCode::PermissionDenied);
        assert_eq!(
            public.message(),
            "local web service requires a non-elevated process"
        );
        assert!(!public.retryable());
    }

    #[test]
    fn web_service_diagnostics_retain_only_static_failure_reasons() {
        let failures = [
            (web_service::WebServiceError::EarlyExit, "early_exit"),
            (web_service::WebServiceError::StartTimedOut, "start_timeout"),
            (
                web_service::WebServiceError::Registration(std::io::Error::other(
                    "private-source-and-bootstrap-capability",
                )),
                "registration_failed",
            ),
            (
                web_service::WebServiceError::Control(std::io::Error::other(
                    "private-source-and-bootstrap-capability",
                )),
                "control_failed",
            ),
        ];
        for (failure, reason) in failures {
            let error = CliError::WebService(failure);
            let public = error.public_error().expect("public error builds");
            assert_eq!(public.code(), ErrorCode::Busy);
            assert_eq!(public.message(), "local web service is unavailable");
            assert!(public.retryable());
            let json = serde_json::to_value(public).expect("public error serializes");
            assert_eq!(json["details"]["service_reason"]["type"], "label");
            assert_eq!(json["details"]["service_reason"]["value"], reason);
            assert!(
                !json
                    .to_string()
                    .contains("private-source-and-bootstrap-capability")
            );
        }
    }

    #[test]
    fn untrusted_web_service_helper_is_a_security_policy_failure() {
        let error = CliError::WebService(web_service::WebServiceError::Runtime(
            rootlight_runtime::RuntimeError::WindowsSystemExecutablePolicy(None),
        ));

        assert_eq!(error.exit_family(), ExitFamily::SecurityPolicy);
        let public = error.public_error().expect("public error builds");
        assert_eq!(public.code(), ErrorCode::PermissionDenied);
        assert_eq!(
            public.message(),
            "local web service privilege policy could not be verified"
        );
        assert!(!public.retryable());
    }

    #[test]
    fn uninstall_process_probe_accepts_only_install_owned_daemon_executables() {
        let installation = tempfile::tempdir().expect("installation root exists");
        let version_bin = installation.path().join("versions/1.0.0/bin");
        fs::create_dir_all(&version_bin).expect("version bin exists");
        let owned_daemon = version_bin.join(daemon_executable_name());
        fs::write(&owned_daemon, b"fixture").expect("owned daemon fixture writes");
        let outside = tempfile::tempdir().expect("outside root exists");
        let outside_daemon = outside.path().join(daemon_executable_name());
        fs::write(&outside_daemon, b"fixture").expect("outside daemon fixture writes");
        let unrelated = version_bin.join("rootlight-helper");
        fs::write(&unrelated, b"fixture").expect("unrelated fixture writes");
        let canonical_root =
            fs::canonicalize(installation.path()).expect("installation root canonicalizes");

        assert!(install_owns_daemon_executable(
            &canonical_root,
            &owned_daemon
        ));
        assert!(!install_owns_daemon_executable(
            &canonical_root,
            &outside_daemon
        ));
        assert!(!install_owns_daemon_executable(&canonical_root, &unrelated));
    }

    #[cfg(windows)]
    #[test]
    fn uninstall_matches_renamed_windows_executable_paths_without_reopening_them() {
        assert!(same_executable_path(
            Path::new(r"C:\npm\@scope\rootlight\bin\rootlight-daemon.exe"),
            Path::new(r"c:\NPM\@scope\rootlight\bin\rootlight-daemon.exe"),
        ));
        assert!(!same_executable_path(
            Path::new(r"C:\npm\@scope\rootlight\bin\rootlight-daemon.exe"),
            Path::new(r"C:\npm\@scope\other\bin\rootlight-daemon.exe"),
        ));
    }

    #[test]
    fn support_command_preflight_preserves_supported_dispatch() {
        let arguments = [
            std::ffi::OsString::from("--output"),
            std::ffi::OsString::from("support.zip"),
        ];
        let mut dispatched = false;

        dispatch_after_command_preflight(
            false,
            std::ffi::OsStr::new("support-bundle"),
            &arguments,
            |_| {
                dispatched = true;
                Ok(())
            },
        )
        .expect("supported platform dispatches");

        assert!(dispatched);
    }

    #[test]
    fn only_recovery_safe_control_reads_bypass_the_readiness_barrier() {
        let empty = Vec::<std::ffi::OsString>::new();
        let health_json = vec![std::ffi::OsString::from("--json")];
        let quick = vec![std::ffi::OsString::from("quick")];
        let support = vec![
            std::ffi::OsString::from("--output"),
            std::ffi::OsString::from("support.zip"),
        ];
        let full = vec![
            std::ffi::OsString::from("full"),
            std::ffi::OsString::from("--repo"),
            std::ffi::OsString::from("repo1_fixture"),
        ];

        assert!(command_observes_during_recovery(
            std::ffi::OsStr::new("health"),
            &empty
        ));
        assert!(command_observes_during_recovery(
            std::ffi::OsStr::new("health"),
            &health_json
        ));
        assert!(command_observes_during_recovery(
            std::ffi::OsStr::new("diagnostics"),
            &quick
        ));
        assert!(command_observes_during_recovery(
            std::ffi::OsStr::new("support-bundle"),
            &support
        ));
        assert!(!command_observes_during_recovery(
            std::ffi::OsStr::new("diagnostics"),
            &full
        ));
        assert!(!command_observes_during_recovery(
            std::ffi::OsStr::new("repo"),
            &empty
        ));
    }

    #[test]
    fn support_bundle_write_is_private_and_refuses_overwrite() {
        let temporary = support_tempdir();
        let output = temporary.path().join("support.zip");
        write_support_bundle(&output, b"bundle").expect("bundle writes");
        assert_eq!(std::fs::read(&output).expect("bundle reads"), b"bundle");
        let replacement = write_support_bundle(&output, b"replacement");
        assert!(matches!(replacement, Err(CliError::SupportOutputExists)));
        assert_eq!(
            std::fs::read(&output).expect("bundle still reads"),
            b"bundle"
        );

        let raced = temporary.path().join("raced.zip");
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let writers = [
            (b"first".as_slice(), Arc::clone(&barrier)),
            (b"second".as_slice(), Arc::clone(&barrier)),
        ]
        .into_iter()
        .map(|(contents, barrier)| {
            let raced = raced.clone();
            std::thread::spawn(move || {
                barrier.wait();
                write_support_bundle(&raced, contents)
            })
        })
        .collect::<Vec<_>>();
        barrier.wait();
        let results = writers
            .into_iter()
            .map(|writer| writer.join().expect("support writer joins"))
            .collect::<Vec<_>>();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(CliError::SupportOutputExists)))
                .count(),
            1
        );
        let raced_contents = std::fs::read(&raced).expect("winning bundle reads");
        assert!(matches!(raced_contents.as_slice(), b"first" | b"second"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;

            let mode = std::fs::metadata(&output)
                .expect("bundle metadata reads")
                .mode();
            assert_eq!(mode & 0o077, 0);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn support_output_argument_rejects_raw_directory_aliases() {
        use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

        let temporary = support_tempdir();
        for suffix in [
            b"trailing/".as_slice(),
            b"current/.".as_slice(),
            b"parent/..".as_slice(),
        ] {
            let mut raw = temporary.path().as_os_str().as_bytes().to_vec();
            raw.push(b'/');
            raw.extend_from_slice(suffix);
            let argument = std::ffi::OsString::from_vec(raw);
            assert!(argument.as_os_str().as_bytes().ends_with(suffix));

            let error =
                support_output_path(&argument).expect_err("raw directory alias is rejected");
            assert!(matches!(error, CliError::InvalidSupportPath));
            let envelope = CliEnvelope::failure(
                error.exit_family(),
                error
                    .public_error()
                    .expect("closed invalid-path template is valid"),
            );
            let json = serde_json::to_value(envelope).expect("CLI envelope serializes");
            assert_eq!(json["exit_family"], "usage");
            assert_eq!(json["error"]["code"], "INVALID_ARGUMENT");
        }
    }

    #[test]
    fn support_bundle_write_failure_leaves_private_reserved_output() {
        let temporary = support_tempdir();
        let output = temporary.path().join("partial.zip");
        let error = write_support_bundle_with_writer(&output, b"complete", |file, _| {
            file.write_all(b"partial")?;
            Err(std::io::Error::other("injected support write failure"))
        })
        .expect_err("injected write fails");
        assert!(matches!(error, CliError::SupportWrite(_)));
        assert_eq!(
            std::fs::read(&output).expect("reserved output reads"),
            b"partial"
        );
        assert!(matches!(
            write_support_bundle(&output, b"replacement"),
            Err(CliError::SupportOutputExists)
        ));
    }

    #[test]
    fn public_failures_use_the_versioned_error_envelope() {
        let error = CliError::InvalidOperation;
        let envelope = CliEnvelope::failure(
            error.exit_family(),
            error
                .public_error()
                .expect("closed public error template is valid"),
        );
        let json = serde_json::to_value(envelope).expect("CLI envelope serializes");

        assert_eq!(json["contract_version"], "1.0");
        assert_eq!(json["ok"], false);
        assert_eq!(json["exit_family"], "usage");
        assert_eq!(json["error"]["code"], "INVALID_ARGUMENT");
        assert!(json.get("result").is_none());
    }

    #[test]
    fn contended_daemon_endpoint_is_retryable_and_actionable() {
        let error = CliError::Client(ClientError::Ipc(rootlight_ipc::IpcError::Transport(
            std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "fixture has no available pipe instance",
            ),
        )));
        let envelope = CliEnvelope::failure(
            error.exit_family(),
            error
                .public_error()
                .expect("closed unavailable error template is valid"),
        );
        let json = serde_json::to_value(envelope).expect("CLI envelope serializes");

        assert_eq!(json["exit_family"], "unavailable");
        assert_eq!(json["error"]["code"], "BUSY");
        assert_eq!(json["error"]["retryable"], true);
        assert_eq!(json["error"]["next_actions"][0]["action"], "retry");
    }

    #[test]
    fn missing_install_parent_reports_the_required_precondition() {
        let error = CliError::FilesystemUpdate(FilesystemUpdateError::InstallParentMissing);
        let envelope = CliEnvelope::failure(
            error.exit_family(),
            error
                .public_error()
                .expect("missing-parent public error is valid"),
        );
        let json = serde_json::to_value(envelope).expect("CLI envelope serializes");

        assert_eq!(json["exit_family"], "usage");
        assert_eq!(json["error"]["code"], "INVALID_ARGUMENT");
        assert_eq!(
            json["error"]["message"],
            "installation parent directory does not exist"
        );
        assert_eq!(
            json["error"]["details"]["precondition"]["value"],
            "parent_exists"
        );
        assert_eq!(json["error"]["next_actions"][0]["action"], "correct_field");
        assert_eq!(json["error"]["next_actions"][0]["field"], "root");
    }

    #[test]
    fn first_slice_cancellation_preserves_the_public_error_family() {
        let error = CliError::FirstSlice(FirstSliceError::Cancelled(
            CancellationReason::DeadlineExceeded,
        ));

        assert_eq!(
            error
                .public_error()
                .expect("closed cancellation template is valid")
                .code(),
            ErrorCode::Cancelled
        );
    }

    #[test]
    fn cli_json_buffer_enforces_the_complete_output_limit() {
        let mut buffer = BoundedJsonBuffer::new(3);
        buffer.write_all(b"abc").expect("exact limit fits");
        assert!(buffer.write_all(b"d").is_err());
        assert_eq!(buffer.into_bytes(), b"abc");
    }

    #[test]
    fn support_cleanup_failure_is_reported_as_a_distinct_internal_error() {
        let error = map_support_output_error(RuntimeError::PrivateOutputCleanup(
            std::io::Error::other("injected support cleanup failure"),
        ));

        assert!(matches!(error, CliError::SupportCleanup(_)));
        let envelope = CliEnvelope::failure(
            error.exit_family(),
            error
                .public_error()
                .expect("closed cleanup error template is valid"),
        );
        let json = serde_json::to_value(envelope).expect("CLI envelope serializes");
        assert_eq!(json["exit_family"], "internal");
        assert_eq!(json["error"]["code"], "INTERNAL");
    }

    #[test]
    fn repair_reconstruction_is_a_source_free_non_mutating_plan() {
        let temporary = tempfile::tempdir().expect("temporary directory is available");
        let state = temporary.path().join("state");
        let runtime = temporary.path().join("runtime");
        let paths = RuntimePaths::new(state.clone(), runtime).expect("runtime paths are valid");
        let inventory_path = temporary.path().join("inventory.json");
        let inventory = serde_json::json!({
            "schema_version": "1.0",
            "candidates": [{
                "generation_id": "generation-01",
                "manifest_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "complete": true,
                "verified": true,
                "required_bytes": 4096
            }]
        });
        fs::write(
            &inventory_path,
            serde_json::to_vec(&inventory).expect("inventory serializes"),
        )
        .expect("inventory writes");
        let arguments = [
            std::ffi::OsString::from("--dry-run"),
            std::ffi::OsString::from("reconstruct-catalog"),
            std::ffi::OsString::from("--inventory"),
            inventory_path.into_os_string(),
        ];

        let result = execute_repair(&paths, &arguments).expect("repair plan builds");
        let encoded = serde_json::to_string(&result).expect("result serializes");

        let CommandResult::RepairPlan(plan) = result else {
            panic!("repair returns its typed plan");
        };
        assert_eq!(plan.status, rootlight_operations::RepairPlanStatus::Ready);
        assert!(!state.exists());
        assert!(!encoded.contains(temporary.path().to_string_lossy().as_ref()));
    }

    #[test]
    fn repair_reconstruction_requires_an_explicit_inventory() {
        let temporary = tempfile::tempdir().expect("temporary directory is available");
        let paths = RuntimePaths::new(
            temporary.path().join("state"),
            temporary.path().join("runtime"),
        )
        .expect("runtime paths are valid");
        let arguments = [
            std::ffi::OsString::from("--dry-run"),
            std::ffi::OsString::from("reconstruct-catalog"),
        ];

        assert!(matches!(
            execute_repair(&paths, &arguments),
            Err(CliError::InvalidRepairInventory)
        ));
    }

    #[test]
    fn repair_dry_run_preserves_the_validated_repository_scope() {
        let temporary = tempfile::tempdir().expect("temporary directory is available");
        let paths = RuntimePaths::new(
            temporary.path().join("state"),
            temporary.path().join("runtime"),
        )
        .expect("runtime paths are valid");
        let repository = RepositoryId::from_bytes([31; 16]);
        let arguments = arguments(&[
            "--repo",
            &repository.to_string(),
            "--dry-run",
            "rebuild-repository",
        ]);

        let result = execute_repair(&paths, &arguments).expect("scoped repair plan builds");
        let CommandResult::RepositoryRepairPlan {
            repository: actual,
            plan,
        } = result
        else {
            panic!("scoped repair returns a repository-bound plan");
        };
        assert_eq!(actual, repository);
        assert!(plan.dry_run);
        assert_eq!(plan.status, rootlight_operations::RepairPlanStatus::Blocked);
        assert!(plan.proposed_writes.is_empty());
    }

    #[test]
    fn scoped_repair_rejects_unbound_generation_inventory() {
        let temporary = tempfile::tempdir().expect("temporary directory is available");
        let paths = RuntimePaths::new(
            temporary.path().join("state"),
            temporary.path().join("runtime"),
        )
        .expect("runtime paths are valid");
        let inventory_path = temporary.path().join("foreign-inventory.json");
        let inventory = serde_json::json!({
            "schema_version": "1.0",
            "candidates": [{
                "generation_id": "foreign-generation",
                "manifest_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "complete": true,
                "verified": true,
                "required_bytes": 4096
            }]
        });
        fs::write(
            &inventory_path,
            serde_json::to_vec(&inventory).expect("inventory serializes"),
        )
        .expect("inventory writes");
        let repository = RepositoryId::from_bytes([32; 16]);
        let arguments = [
            std::ffi::OsString::from("--repo"),
            std::ffi::OsString::from(repository.to_string()),
            std::ffi::OsString::from("--dry-run"),
            std::ffi::OsString::from("reconstruct-catalog"),
            std::ffi::OsString::from("--inventory"),
            inventory_path.into_os_string(),
        ];

        assert!(matches!(
            execute_repair(&paths, &arguments),
            Err(CliError::InvalidRepairInventory)
        ));
    }

    #[test]
    fn update_verification_rejects_unsigned_inputs_without_runtime_dispatch() {
        let temporary = tempfile::tempdir().expect("temporary directory is available");
        let metadata = temporary.path().join("update.json");
        let metadata_signature = temporary.path().join("update.sig");
        let artifact_signature = temporary.path().join("artifact.sig");
        let artifact = temporary.path().join("rootlight.zip");
        let sbom = temporary.path().join("rootlight.cdx.json");
        let provenance = temporary.path().join("rootlight.intoto.jsonl");
        let license_bundle = temporary.path().join("rootlight.licenses.zip");
        let public_key = temporary.path().join("release.pub");
        let context = temporary.path().join("context.json");
        fs::write(&metadata, b"{}").expect("metadata writes");
        fs::write(&metadata_signature, "0".repeat(128)).expect("metadata signature writes");
        fs::write(&artifact_signature, "0".repeat(128)).expect("artifact signature writes");
        fs::write(&artifact, b"untrusted artifact").expect("artifact writes");
        fs::write(&sbom, b"{}").expect("SBOM writes");
        fs::write(&provenance, b"{}").expect("provenance writes");
        fs::write(&license_bundle, b"not a zip").expect("license bundle writes");
        fs::write(&public_key, "0".repeat(64)).expect("public key writes");
        fs::write(
            &context,
            serde_json::to_vec(&serde_json::json!({
                "updates_enabled": true,
                "current_version": "1.0.0",
                "last_good_version": "1.0.0",
                "channel": "stable",
                "platform": "windows",
                "architecture": "x86_64",
                "now_unix_seconds": 2000,
                "catalog_schema": 3,
                "protocol_major": 1,
                "protocol_minor": 7,
                "available_disk_bytes": 67108864,
                "rollout_bucket": 0
            }))
            .expect("context serializes"),
        )
        .expect("context writes");
        let arguments = [
            std::ffi::OsString::from("verify"),
            std::ffi::OsString::from("--metadata"),
            metadata.into_os_string(),
            std::ffi::OsString::from("--metadata-signature"),
            metadata_signature.into_os_string(),
            std::ffi::OsString::from("--artifact-signature"),
            artifact_signature.into_os_string(),
            std::ffi::OsString::from("--artifact"),
            artifact.into_os_string(),
            std::ffi::OsString::from("--sbom"),
            sbom.into_os_string(),
            std::ffi::OsString::from("--provenance"),
            provenance.into_os_string(),
            std::ffi::OsString::from("--license-bundle"),
            license_bundle.into_os_string(),
            std::ffi::OsString::from("--public-key"),
            public_key.into_os_string(),
            std::ffi::OsString::from("--context"),
            context.into_os_string(),
        ];

        assert!(matches!(
            execute_update(&arguments),
            Err(CliError::Update(
                rootlight_client::UpdateError::InvalidSignature
            ))
        ));
    }

    #[test]
    fn installed_update_root_requires_the_versioned_payload_layout() {
        let temporary = tempfile::tempdir().expect("temporary directory is available");
        let root = temporary.path().join("install");
        let executable = root.join("versions/1.2.3/bin").join(if cfg!(windows) {
            "rootlight.exe"
        } else {
            "rootlight"
        });

        assert_eq!(
            installed_root_for_executable(&executable).expect("installed layout resolves"),
            root
        );
    }

    #[test]
    fn installed_update_root_rejects_launcher_and_noncanonical_paths() {
        let temporary = tempfile::tempdir().expect("temporary directory is available");
        let root = temporary.path().join("install");
        let launcher = root.join("current/bin/rootlight");
        let noncanonical = root.join("versions/1.2.3.0/bin/rootlight");

        assert!(matches!(
            installed_root_for_executable(&launcher),
            Err(CliError::InvalidInstalledLayout)
        ));
        assert!(matches!(
            installed_root_for_executable(&noncanonical),
            Err(CliError::InvalidInstalledLayout)
        ));
    }
}
