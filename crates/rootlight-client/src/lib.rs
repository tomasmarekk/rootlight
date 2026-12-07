//! Thin synchronous and asynchronous client for Rootlight's private daemon control protocol.
//!
//! The client validates negotiation, request identifiers, instance nonces, and
//! stable protocol errors before exposing typed control results to applications.
//! Asynchronous calls require a Tokio runtime with time and I/O enabled.

#![forbid(unsafe_code)]

mod code_occurrences;
mod graph_projection;
mod source_editorconfig;
mod source_find;
mod source_metadata_quote;
mod source_recovery;
mod source_text;
mod update;

pub use code_occurrences::{
    CodeOccurrencesResult, OccurrenceEvidence, OccurrenceFactRef, OccurrenceProducer,
    OccurrenceRole, OccurrenceTarget, SourceOccurrence, SourceOccurrencesUsage,
};
pub use graph_projection::{
    GraphEdge, GraphEvidenceClass, GraphNode, GraphNodeIdKind, GraphNodeKind, GraphOverlayRole,
    GraphProjectionBudget, GraphProjectionContinuation, GraphProjectionEffectiveBudget,
    GraphProjectionId, GraphProjectionPage, GraphProjectionRequest, GraphProjectionView,
    GraphRelationKind,
};
pub use rootlight_ids::{
    ContentHash, FactId, FileId, GenerationId, OperationId, RepositoryId, SymbolId,
};
pub use source_editorconfig::{
    EditorConfigChoice, EditorConfigDerivation, EditorConfigParseFailure, EditorConfigProperty,
    EditorConfigSettings, EditorConfigUnavailable, EditorConfigUnknown, EditorConfigValue,
    EditorConfigWitness, SourceEditorConfigOutcome, SourceEditorConfigResult,
    SourceEditorConfigUnknown,
};
pub use source_find::{
    SourceFindCursor, SourceFindFile, SourceFindOptions, SourceFindResult, SourceFindStop,
};
pub use source_metadata_quote::{
    SourceTextPrefixFixedUpper, SourceTextPrefixMetadataQuoteEntry,
    SourceTextPrefixMetadataQuoteResult,
};
pub use source_recovery::{
    AggregateCapacityResource, AggregateCapacityStage, AggregateSourceRecovery, SourceReadRecovery,
    SourceRecoveryFile, SourceTextSearchCoverage,
};
pub use source_text::{
    SourceTextChunk, SourceTextEncoding, SourceTextPrefixReadResult, SourceTextReadOptions,
    SourceTextReadResult,
};
pub use update::{
    ACTIVE_VERSION_FILE, ArtifactMetadata, CandidateHealthCheck, CandidateHealthDiagnostic,
    CandidateHealthError, DetachedArtifactSignature, DetachedUpdateSignature,
    FilesystemUpdateError, FilesystemUpdateOutcome, INSTALL_MANIFEST_FILE,
    MAX_UPDATE_ARTIFACT_BYTES, MAX_UPDATE_LICENSE_BUNDLE_BYTES, MAX_UPDATE_METADATA_BYTES,
    MAX_UPDATE_PROVENANCE_BYTES, MAX_UPDATE_SBOM_BYTES, ObservedProcessCandidateHealthCheck,
    PackageInstallOutcome, PackageUninstallOutcome, ProcessCandidateHealthCheck,
    ReproducibilityLevel, TrustedUpdatePolicy, UPDATE_HEALTH_STATE_DIR_ENV, UPDATE_LOCK_FILE,
    UPDATE_METADATA_SCHEMA_VERSION, UPDATE_POLICY_FILE, UPDATE_TRANSACTION_FILE, UpdateApplyError,
    UpdateApplyOutcome, UpdateCompatibility, UpdateContext, UpdateError, UpdateInputPaths,
    UpdateInstallError, UpdateInstaller, UpdateMetadata, UpdatePlan, UpdatePublicKey,
    UpdateRuntimeStatus, UpdateSignatures, UpdateStep, UpdateSupportingEvidence,
    UpdateTransactionPhase, VerifiedUpdate, apply_update_package, apply_update_package_with_policy,
    apply_verified_update, canonical_artifact_signature_message, canonical_update_metadata_bytes,
    install_package_with_policy, recover_update, uninstall_package, update_runtime_status,
    verify_update, verify_update_with_evidence,
};

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Cursor, Read as _, Write as _},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{self, TryRecvError},
    },
    time::{Duration, Instant},
};

use rootlight_crypto::Sha256;
use rootlight_error::{DetailKey, ErrorCode, NextAction, PublicError, PublicValue, SafeLabel};
use rootlight_ipc::{
    Endpoint, FrameCodec, IpcError, connect, connect_async, read_response, read_response_async,
    read_response_waiting, read_response_waiting_async, read_server_hello, read_server_hello_async,
    wait_for_peer_close_async, write_client_hello, write_client_hello_async, write_request,
    write_request_async,
};
use rootlight_observability::{
    CURRENT_SUPPORT_BUNDLE_SCHEMA_VERSION, ControlMethod, DURATION_BUCKET_UPPER_US,
    DiagnosticsQuickSnapshot as SupportDiagnosticsQuick, HealthSnapshot as SupportHealth,
    OperationsSummary as SupportOperations, PREVIOUS_SUPPORT_BUNDLE_SCHEMA_VERSION,
    RECENT_LOG_CAPACITY, RECENT_TRACE_CAPACITY, RedactionReport, SUPPORT_BUNDLE_SCHEMA_VERSION,
    SUPPORT_BUNDLE_SCHEMA_VERSION_V3, SUPPORT_BUNDLE_SCHEMA_VERSION_V4,
    SUPPORT_BUNDLE_SCHEMA_VERSION_V5, SUPPORT_BUNDLE_SCHEMA_VERSION_V6,
    SUPPORT_BUNDLE_SCHEMA_VERSION_V7, SUPPORT_BUNDLE_SCHEMA_VERSION_V8, SUPPORT_ENTRY_NAMES,
    SUPPORT_ENTRY_NAMES_V2, SUPPORT_ENTRY_NAMES_V3, SUPPORT_ENTRY_NAMES_V4, SUPPORT_ENTRY_NAMES_V5,
    SUPPORT_ENTRY_NAMES_V6, SUPPORT_ENTRY_NAMES_V7, SUPPORT_ENTRY_NAMES_V8, SUPPORT_ENTRY_NAMES_V9,
    SupportBundleInput, SupportBundleSchema, SupportChecksumStatus, SupportInventory,
    SupportManifest, SupportOperationKind, SupportOperationState, SupportOperationsV4,
    SupportStorageAccountingState, SupportTerminalOperation, TELEMETRY_SCHEMA_VERSION,
    TelemetrySnapshot, build_support_bundle_for_schema,
};
use rootlight_protocol::{
    CONDITIONAL_ACTIVITY_PROTOCOL_MINOR, CURRENT_PROTOCOL_MINOR,
    FIRST_SLICE_EFFECTIVE_BUDGET_SCHEMA_VERSION, MAX_CODE_DEAD_CLASSIFICATION_BYTES,
    MAX_CODE_LOCATE_LANGUAGE_BYTES, MAX_CODE_LOCATE_LANGUAGES, MAX_FIRST_SLICE_BUDGET_DEPTH,
    MAX_FIRST_SLICE_BUDGET_DURATION_MICROS, MAX_FIRST_SLICE_BUDGET_EDGES,
    MAX_FIRST_SLICE_BUDGET_ESTIMATED_TOKENS, MAX_FIRST_SLICE_BUDGET_JSON_BYTES,
    MAX_FIRST_SLICE_BUDGET_MEMORY_BYTES, MAX_FIRST_SLICE_BUDGET_PATHS,
    MAX_FIRST_SLICE_BUDGET_RESULTS, MAX_FIRST_SLICE_BUDGET_ROWS,
    MAX_FIRST_SLICE_BUDGET_SOURCE_BYTES, MINIMUM_PROTOCOL_MINOR,
    generated::{common::v1 as common, daemon::v1 as daemon},
};
use rootlight_runtime::{
    COORDINATED_START_SIGNAL_ENV, COORDINATED_START_SIGNAL_VERSION, CoordinatedStartupSignal,
    LaunchLock, RuntimePaths, STARTUP_ACTIVE_GENERATION_RESTORE_TIMEOUT,
};
use rootlight_sandbox::{ChildProcess, KillOnCloseJob, ProcessCommand, ProcessError, StdioMode};
use rootlight_unicode::canonical_case_fold;
use tokio::time::Instant as TokioInstant;
use zip::CompressionMethod;

const CLIENT_CAPABILITIES: &[&str] = &[
    "code.locate.v1",
    "diagnostics.quick",
    "health",
    "rootlight.ui.graph_projection.v1",
    "operation.cancel",
    "operation.lifecycle.v1",
    "operation.status",
    "operation.status.incremental-planning.v1",
    "operation.submit",
    "repository.index.clean-rebuild.v1",
    "repository.index.v1",
    "repository.status.logical-snapshot.v1",
    "source.find.v1",
    "code.occurrences.v1",
    rootlight_protocol::SOURCE_EDITORCONFIG_CAPABILITY,
    "source.read.v1",
    "symbol.explain.v1",
    "support.bundle.v1",
    "support.bundle.v2",
    "support.bundle.v3",
    "support.bundle.v4",
    "support.bundle.v5",
    "support.bundle.v6",
    "support.bundle.v7",
    "support.bundle.v8",
];
// Negotiation failures are emitted before a protocol minor exists, so their
// remediation set must remain decodable by the last pre-action contract.
const PRE_NEGOTIATION_PUBLIC_ERROR_MINOR: u32 = 14;
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_RELATIONSHIP_RESULTS: u16 = 50;
const DEFAULT_SYMBOL_RELATION_SAMPLE_LIMIT: u8 = 5;
const MAX_SYMBOL_RELATION_SAMPLES_PER_KIND: u8 = 25;
const MAX_SYMBOL_RELATION_SAMPLES: usize = 250;
const REQUEST_IO_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_SUPPORT_ARCHIVE_BYTES: usize = 768 * 1024;
const MAX_SUPPORT_ENTRY_BYTES: usize = 128 * 1024;
// The three-second startup SLO measures responsiveness, not whether a cold
// daemon is allowed to finish adapter identity and durable service setup.
#[cfg(any(not(debug_assertions), test))]
const COORDINATED_RELEASE_START_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(not(debug_assertions))]
const COORDINATED_INITIAL_START_TIMEOUT: Duration = COORDINATED_RELEASE_START_TIMEOUT;
#[cfg(debug_assertions)]
const COORDINATED_INITIAL_START_TIMEOUT: Duration = Duration::from_secs(30);
const COORDINATED_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);
const START_CHILD_STOP_TIMEOUT: Duration = Duration::from_secs(2);
const START_CHILD_CLEANUP_ATTEMPTS: usize = 3;
const START_POLL_INTERVAL: Duration = Duration::from_millis(25);
const START_RECOVERY_POLL_INTERVAL: Duration = Duration::from_secs(1);
const CONTROL_PROBE_PLAN_HASH: [u8; 32] = [0; 32];
const MAX_REPOSITORY_CATALOG_PAGE_SIZE: u16 = 200;
const MAX_REPOSITORY_CATALOG_QUERY_CHARS: usize = 256;
const MAX_REPOSITORY_CATALOG_QUERY_BYTES: usize = 1_024;
const MAX_REPOSITORY_CATALOG_STATES: usize = 8;
const MAX_REPOSITORY_CATALOG_LABEL_BYTES: usize = 256;
const MAX_REPOSITORY_CATALOG_ROOT_PATH_BYTES: usize = 32 * 1_024;
const MAX_REPOSITORY_CATALOG_LANGUAGES: usize = 64;
const MAX_REPOSITORY_CATALOG_LANGUAGE_BYTES: usize = 64;
const MIN_REPOSITORY_CATALOG_SORT_KEY_BYTES: usize = 18;
const MAX_REPOSITORY_CATALOG_SORT_KEY_BYTES: usize = 1_042;
const GROUPED_FACT_WORK_PROTOCOL_MINOR: u32 = 15;
const REPOSITORY_OPERATION_PLANNING_PROTOCOL_MINOR: u32 = 17;
const MAX_REPOSITORY_PLANNING_DEPENDENCY_KEYS: usize = 32;
const MAX_REPOSITORY_FACT_WORK_GROUPS: usize = 32;
const MAX_REPOSITORY_FACT_WORK_ID_SAMPLES: usize = 4;
const MAX_REPOSITORY_FACT_WORK_PROVIDER_PASSES: usize = 16;
const MAX_REPOSITORY_FACT_WORK_PROVIDER_PASS_BYTES: usize = 128;

/// Current total-order encoding used by repository catalog pages.
pub const REPOSITORY_CATALOG_SORT_VERSION: u32 = 1;

/// Source-free daemon lifecycle returned by health checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonLifecycle {
    /// Startup or journal recovery is still in progress.
    Starting,
    /// The daemon is ready for control and operation requests.
    Ready,
    /// Shutdown has begun and new operations are rejected.
    Draining,
    /// A required daemon subsystem failed.
    Faulted,
    /// The in-process host has stopped.
    Stopped,
}

/// Closed status for one daemon subsystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    /// The subsystem is operating normally.
    Healthy,
    /// The subsystem is available with a known limitation.
    Degraded,
    /// The subsystem is temporarily unavailable.
    Unavailable,
    /// The subsystem does not exist in the current product slice.
    NotConfigured,
    /// The subsystem failed validation and needs repair.
    Failed,
}

/// Closed bounded host resource-pressure classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourcePressure {
    /// Resource use is within configured bounds.
    Normal,
    /// One or more bounded resources approach policy limits.
    Elevated,
    /// Resource pressure is sustained near a configured limit.
    High,
    /// Admission must be rejected to preserve host stability.
    Critical,
    /// No bounded sampler exists for the current slice.
    Unknown,
}

/// Health data returned by the local daemon.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Health {
    /// Whether startup recovery completed.
    pub ready: bool,
    /// Durable nonterminal operations.
    pub active_operations: u32,
    /// Work currently admitted to execution.
    pub admitted_operations: u32,
    /// Selected daemon protocol version.
    pub protocol_version: String,
    /// Current daemon lifecycle phase.
    pub lifecycle: DaemonLifecycle,
    /// Whether new operations are currently accepted.
    pub accepting_operations: bool,
    /// Accepted control connections currently in flight.
    pub active_connections: u32,
    /// Configured maximum simultaneous control connections.
    pub connection_limit: u32,
    /// Operations waiting for execution capacity.
    pub queued_operations: u32,
    /// Operations currently executing.
    pub running_operations: u32,
    /// Configured durable operation queue limit.
    pub operation_queue_limit: u32,
    /// Whether the durable journal remains available.
    pub journal_healthy: bool,
    /// Cached startup or explicit catalog validation status.
    pub catalog_status: HealthStatus,
    /// Current operation catalog schema version.
    pub catalog_schema_version: u32,
    /// Generation storage status.
    pub generation_status: HealthStatus,
    /// Adapter subsystem status.
    pub adapter_status: HealthStatus,
    /// Watcher subsystem status.
    pub watcher_status: HealthStatus,
    /// Latest bounded host-pressure classification.
    pub resource_pressure: ResourcePressure,
    /// Private local endpoint ownership and publication status.
    pub endpoint_status: HealthStatus,
    /// Current discovery-record schema version.
    pub endpoint_schema_version: u32,
}

/// Closed outcome for one bounded diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticOutcome {
    /// The check passed.
    Passed,
    /// The check completed and proved a failure.
    Failed,
    /// The check exceeded its bounded request deadline.
    TimedOut,
    /// The check could not be admitted or executed.
    Unavailable,
}

/// One source-free diagnostic result.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DiagnosticResult {
    /// Closed check outcome.
    pub outcome: DiagnosticOutcome,
    /// Monotonic elapsed time rounded to milliseconds.
    pub duration_ms: u32,
    /// Stable source-redacted public failure, when applicable.
    pub error: Option<PublicError>,
}

/// Bounded quick-diagnostics response.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DiagnosticsQuick {
    /// Diagnostics schema version.
    pub schema_version: u32,
    /// Aggregate source-free status.
    pub overall_status: HealthStatus,
    /// Current catalog quick-check result.
    pub catalog: DiagnosticResult,
}

/// Closed extended diagnostic mode exposed by the CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticsMode {
    /// Repository, recovery, coverage, storage, adapter, and watcher checks.
    Full,
    /// Catalog, immutable-generation, and temporary-storage checks.
    Storage,
    /// One language adapter capability check.
    Adapter,
    /// Local endpoint ownership and outbound-network policy checks.
    NetworkAudit,
}

/// Closed extended diagnostic check identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticsCheck {
    /// Durable catalog integrity.
    Catalog,
    /// Immutable generation availability.
    Generation,
    /// Recent durable recovery outcomes.
    Recovery,
    /// Repository language coverage.
    Coverage,
    /// Incremental watcher commitment health.
    Watcher,
    /// Defensive catalog configuration.
    StoragePolicy,
    /// Immutable generation manifest checksums.
    GenerationChecksums,
    /// Classified immutable, temporary, and admission storage accounting.
    TemporaryStorage,
    /// Requested language adapter availability.
    AdapterAvailability,
    /// Requested language adapter isolation.
    AdapterIsolation,
    /// Private local endpoint ownership.
    EndpointOwnership,
    /// Default-deny outbound network policy.
    OutboundNetworkPolicy,
}

/// One bounded source-redacted extended diagnostic observation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DiagnosticsObservation {
    /// Stable check identifier.
    pub check: DiagnosticsCheck,
    /// Severity contributed to the aggregate result.
    pub status: HealthStatus,
    /// Closed execution outcome.
    pub outcome: DiagnosticOutcome,
    /// Bounded numeric evidence with hard-coded keys.
    pub measurements: BTreeMap<&'static str, u64>,
    /// Stable source-free failure from an underlying checked boundary.
    pub error: Option<PublicError>,
}

/// Bounded source-free report composed from validated daemon snapshots.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DiagnosticsReport {
    /// Extended diagnostics schema version.
    pub schema_version: u32,
    /// Executed closed diagnostic mode.
    pub mode: DiagnosticsMode,
    /// Worst status across every emitted observation.
    pub overall_status: HealthStatus,
    /// Repository scope for repository and storage modes.
    pub repository: Option<RepositoryId>,
    /// Validated normalized language scope for adapter mode.
    pub language: Option<String>,
    /// Whether storage mode required every retained checksum to be verified.
    pub scrub: bool,
    /// Always true because the emitted check set and measurements are fixed.
    pub bounded: bool,
    /// Always false because source, paths, symbols, queries, and free text are excluded.
    pub contains_source: bool,
    /// Deterministically ordered observations.
    pub observations: Vec<DiagnosticsObservation>,
}

/// Validated bounded source-free support archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupportBundle {
    /// Support-bundle schema version.
    pub schema_version: u32,
    /// Deterministic stored ZIP bytes.
    pub archive: Vec<u8>,
    /// SHA-256 of the complete archive.
    pub sha256: [u8; 32],
    /// Encoded archive byte count.
    pub archive_bytes: u64,
    /// Always false for the default support contract.
    pub contains_source: bool,
    /// Normalized bounded telemetry included by schema v2 and later.
    pub telemetry: Option<TelemetrySnapshot>,
    /// Production runtime and repository inventory included by schema v4.
    pub inventory: Option<SupportInventory>,
    /// Recent durable terminal operations included by schema v4.
    pub terminal_operations: Vec<SupportTerminalOperation>,
}

/// Client-facing operation kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    /// Deterministic infrastructure work used to prove control-plane lifecycle.
    ControlProbe,
    /// Repository indexing that may publish an immutable generation.
    RepositoryIndex,
    /// Durable restoration of repository generations into query-serving state.
    Recovery,
}

/// Monotonic stage within the current operation kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationStage {
    /// The operation is durably accepted.
    Accepted,
    /// The operation owns execution capacity.
    Executing,
    /// The operation is releasing temporary resources.
    Cleanup,
}

/// Stable restart or expiry classification for one operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryClass {
    /// Recovery classification does not apply.
    NotApplicable,
    /// Nonterminal work was interrupted by daemon restart.
    InterruptedByRestart,
    /// The durable deadline elapsed.
    DeadlineElapsed,
    /// The attached client lease expired.
    LeaseExpired,
}

/// Durable operation status returned by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct OperationStatus {
    /// Stable operation identifier.
    pub operation: OperationId,
    /// Durable lifecycle state.
    pub state: OperationState,
    /// Monotonic state or progress revision.
    pub revision: u64,
    /// Completed units.
    pub completed_units: u32,
    /// Total units, or zero while unknown.
    pub total_units: u32,
    /// Stable terminal error, when present.
    pub error: Option<PublicError>,
    /// Submitted operation kind.
    pub kind: OperationKind,
    /// Current monotonic operation stage.
    pub stage: OperationStage,
    /// Canonical operation-plan digest.
    pub plan_hash: [u8; 32],
    /// Whether the operation is detached from its submitting client.
    pub detached: bool,
    /// Whether cancellation has won the durable state race.
    pub cancellation_requested: bool,
    /// Optional wall-clock deadline used for restart classification.
    pub deadline_unix_ms: Option<u64>,
    /// Optional attached-client lease expiry.
    pub lease_expires_unix_ms: Option<u64>,
    /// Stable restart or expiry classification.
    pub recovery_class: RecoveryClass,
}

/// Client-facing operation lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    /// Accepted and queued.
    Queued,
    /// Work is running.
    Running,
    /// Cancellation is pending cleanup.
    Cancelling,
    /// Work succeeded.
    Succeeded,
    /// Work failed.
    Failed,
    /// Work was interrupted by restart or shutdown.
    Interrupted,
    /// Cooperative cancellation completed.
    Cancelled,
}

/// Selects the active or one immutable repository generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GenerationSelector {
    /// Resolve the active generation at request admission.
    Active,
    /// Query one explicit immutable generation.
    Generation(GenerationId),
}

/// Action applied to one repository-index operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryOperationAction {
    /// Read the latest durable operation state.
    Get,
    /// Request cooperative cancellation.
    Cancel,
}

/// Bounded lexical matching mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LocateMode {
    /// Match the complete identifier.
    Exact,
    /// Match an identifier prefix.
    Prefix,
    /// Match normalized lexical text.
    Text,
    /// Match a bounded safe regular expression.
    SafeRegex,
    /// Match a bounded glob.
    Glob,
}

/// Aggregate language-analysis support tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisTier {
    /// Compiler-grade or equivalent evidence.
    TierA,
    /// Build-aware structural evidence.
    TierB,
    /// Parser-backed structural evidence.
    TierC,
    /// Lexical or heuristic evidence.
    TierD,
}

/// Aggregate completeness of one query response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    /// All admitted inputs were analyzed for the reported scope.
    Complete,
    /// A declared bound excluded part of the scope.
    Bounded,
    /// The result represents a declared sample.
    Sampled,
    /// Parser recovery or unavailable evidence prevents a stronger claim.
    Unknown,
}

/// One immutable generation-bound source selection.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SourceReference {
    repository: RepositoryId,
    generation: GenerationId,
    file: FileId,
    start_byte: u64,
    end_byte: u64,
    content_hash: ContentHash,
    start_line: Option<u64>,
    end_line: Option<u64>,
}

impl SourceReference {
    /// Creates a checked half-open byte selection with an optional inclusive line hint.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidSourceReference`] for an inverted byte
    /// range, a partial line hint, line zero, or an inverted line range.
    pub fn new(
        repository: RepositoryId,
        generation: GenerationId,
        file: FileId,
        bytes: std::ops::Range<u64>,
        content_hash: ContentHash,
        lines: Option<std::ops::RangeInclusive<u64>>,
    ) -> Result<Self, ClientError> {
        let (start_line, end_line) = match lines {
            Some(lines) if *lines.start() > 0 && lines.start() <= lines.end() => {
                (Some(*lines.start()), Some(*lines.end()))
            }
            Some(_) => return Err(ClientError::InvalidSourceReference),
            None => (None, None),
        };
        if bytes.start > bytes.end {
            return Err(ClientError::InvalidSourceReference);
        }
        Ok(Self {
            repository,
            generation,
            file,
            start_byte: bytes.start,
            end_byte: bytes.end,
            content_hash,
            start_line,
            end_line,
        })
    }

    /// Returns the repository identity.
    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }

    /// Returns the immutable generation identity.
    #[must_use]
    pub const fn generation(&self) -> GenerationId {
        self.generation
    }

    /// Returns the file identity.
    #[must_use]
    pub const fn file(&self) -> FileId {
        self.file
    }

    /// Returns the half-open byte range.
    #[must_use]
    pub const fn byte_range(&self) -> std::ops::Range<u64> {
        self.start_byte..self.end_byte
    }

    /// Returns the immutable content digest.
    #[must_use]
    pub const fn content_hash(&self) -> ContentHash {
        self.content_hash
    }

    /// Returns the optional inclusive line hint.
    #[must_use]
    pub const fn line_range(&self) -> Option<std::ops::RangeInclusive<u64>> {
        match (self.start_line, self.end_line) {
            (Some(start), Some(end)) => Some(start..=end),
            _ => None,
        }
    }
}

/// Measured bounded usage for one first-slice query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct QueryUsage {
    /// Rows examined.
    pub rows: u64,
    /// Edges examined.
    pub edges: u64,
    /// Results returned.
    pub results: u64,
    /// Source bytes returned.
    pub source_bytes: u64,
    /// Encoded JSON bytes measured by the daemon.
    pub json_bytes: u64,
    /// Estimated tokenizer usage.
    pub estimated_tokens: u64,
    /// Versioned accounting profile, absent on legacy daemon responses.
    pub token_accounting: Option<TokenAccountingProfile>,
    /// Measured variable response memory, absent on legacy daemon responses.
    pub memory_bytes: Option<u64>,
    /// Monotonic query duration.
    pub elapsed_micros: u64,
}

/// Versioned method used to derive estimated tokenizer usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenAccountingProfile {
    /// Counts every serialized UTF-8 byte as one possible tokenizer token.
    Utf8ByteUpperBoundV1,
}

/// Closed freshness classification observed for one query generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryFreshness {
    /// Facts reflect the latest authoritative scan.
    Current,
    /// Facts are queryable but do not satisfy the current freshness policy.
    Stale,
    /// Facts belong to an older retained generation.
    Superseded,
}

/// One source-free reason that repository coverage is partial.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CoverageGap {
    /// Stable closed reason label.
    pub reason: String,
    /// Canonical language when the gap is language-scoped.
    pub language: Option<String>,
    /// Files affected by the gap.
    pub files: u64,
}

/// Observed coverage of retained logical sources for one language.
///
/// The containing query context binds this row to its immutable generation.
/// Embedded ranges do not add logical files, and this status does not establish
/// exhaustive semantic relationship support.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LanguageCoverage {
    /// Canonical language label, without alias normalization.
    pub language: String,
    /// Weakest observed provenance tier.
    pub tier: AnalysisTier,
    /// Weakest observed file coverage.
    pub status: CoverageStatus,
}

/// Repository, generation, coverage, and usage correlation for one query.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct QueryContext {
    /// Repository identity.
    pub repository: RepositoryId,
    /// Resolved immutable generation.
    pub generation: GenerationId,
    /// Parent immutable generation, when present.
    pub parent_generation: Option<GenerationId>,
    /// Whether the resolved generation is currently active.
    pub active_generation: bool,
    /// Structural freshness of the resolved generation.
    pub structural_freshness: QueryFreshness,
    /// Semantic freshness of the resolved generation.
    pub semantic_freshness: QueryFreshness,
    /// Weakest relevant analysis tier.
    pub tier: AnalysisTier,
    /// Aggregate result completeness.
    pub coverage_status: CoverageStatus,
    /// Inputs skipped for the relevant scope.
    pub skipped_inputs: u64,
    /// Bounded source-free reasons for partial repository coverage.
    pub coverage_gaps: Vec<CoverageGap>,
    /// Reason/language groups omitted from the bounded list.
    pub omitted_coverage_gap_groups: u64,
    /// Complete generation-wide logical-source table, when representable.
    ///
    /// `None` is unavailable, including legacy wire absence; `Some([])` is an
    /// explicitly supplied empty table. Neither changes aggregate query coverage.
    pub language_coverage: Option<Vec<LanguageCoverage>>,
    /// Measured query usage.
    pub usage: QueryUsage,
}

/// Authoritative execution state for one bounded analytical result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultCompletenessState {
    /// The producer completed the supported execution domain.
    Complete,
    /// A known resource limit stopped execution.
    Truncated,
    /// A known semantic portion of the request is unsupported.
    UnsupportedPartial,
    /// The producer could not establish what portion was evaluated.
    Indeterminate,
}

/// Stable resource family that limited a bounded result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitingResourceKind {
    /// Logical row limit.
    Rows,
    /// Traversed edge limit.
    Edges,
    /// Returned result limit.
    Results,
    /// Traversal depth limit.
    Depth,
    /// Returned path limit.
    Paths,
    /// Returned source-byte limit.
    SourceBytes,
    /// Serialized response-byte limit.
    ResponseBytes,
    /// Owned response-memory limit.
    MemoryBytes,
    /// Monotonic deadline.
    Deadline,
    /// Estimated output-token limit.
    EstimatedTokens,
    /// Cooperative cancellation.
    Cancellation,
    /// Unavailable requested capability.
    Capability,
    /// Incomplete index or semantic coverage.
    Coverage,
    /// Requested or effective page-size limit.
    PageSize,
}

/// One source-free limiting-resource observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub struct LimitingResource {
    /// Stable limiting-resource family.
    pub kind: LimitingResourceKind,
    /// Effective ceiling, when measured.
    pub limit: Option<u64>,
    /// Observed value at the stop boundary, when measured.
    pub observed: Option<u64>,
}

/// Whether an incomplete result exposes a safe continuation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContinuationAvailability {
    /// Continuation does not apply.
    NotApplicable,
    /// A checked continuation is available.
    Available,
    /// No direct continuation is available.
    Unavailable,
}

/// Typed source-free follow-up guidance for an incomplete result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContinuationGuidance {
    /// Continue with the authenticated cursor.
    UseCursor,
    /// Narrow the request scope.
    NarrowScope,
    /// Split the request.
    SplitRequest,
    /// Reduce traversal depth.
    ReduceDepth,
    /// Reduce the relation projection.
    ReduceRelations,
    /// Request source separately.
    RequestSource,
    /// Increase a caller-controlled budget within server policy.
    IncreaseBudgetWithinLimit,
    /// Refresh or expand indexed coverage.
    RefreshCoverage,
    /// The unsupported or unknown portion has no continuation.
    UnsupportedNoContinuation,
}

/// Checked completeness, limits, and continuation semantics from the daemon.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ResultCompleteness {
    /// Authoritative execution state.
    pub state: ResultCompletenessState,
    /// Deterministically ordered unique limiting resources.
    pub limiting_resources: Vec<LimitingResource>,
    /// Continuation availability at this boundary.
    pub continuation: ContinuationAvailability,
    /// Deterministically ordered unique source-free guidance.
    pub guidance: Vec<ContinuationGuidance>,
}

/// One source-free diagnostic retained by repository indexing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub struct RepositoryIndexDiagnostic {
    /// Stable source-free diagnostic code.
    pub code: String,
    /// Bounded source-free diagnostic message.
    pub message: String,
}

/// Analysis strength requested or selected for one repository generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryIndexMode {
    /// Select the strongest analysis available in the connected daemon.
    Auto,
    /// Use only audited in-process structural analyzers.
    Structural,
    /// Attempt native-isolated whole-project Tier B analysis.
    Deep,
    /// Rebuild the active analysis strength without parent artifact reuse.
    Rebuild,
}

/// Analysis strength preserved by a clean repository rebuild.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryIndexAnalysisMode {
    /// Use only audited in-process structural analyzers.
    Structural,
    /// Attempt native-isolated whole-project Tier B analysis.
    Deep,
}

/// Successful repository-index publication.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryIndex {
    /// Repository identity.
    pub repository: RepositoryId,
    /// Durable operation identity.
    pub operation: OperationId,
    /// Separately owned semantic refinement created by Auto mode.
    pub semantic_operation: Option<OperationId>,
    /// Terminal operation state.
    pub state: OperationState,
    /// Durable operation revision.
    pub revision: u64,
    /// Analysis strength selected by the daemon.
    pub mode: RepositoryIndexMode,
    /// Analysis strength preserved by a clean rebuild.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_analysis_mode: Option<RepositoryIndexAnalysisMode>,
    /// Previous generation, when present.
    pub parent_generation: Option<GenerationId>,
    /// Newly published immutable generation after successful completion.
    pub published_generation: Option<GenerationId>,
    /// Physical repository inputs admitted by discovery.
    pub discovered_inputs: u64,
    /// Total physical and extracted files retained by the generation.
    pub indexed_files: u64,
    /// Subset of indexed files extracted from immutable containers.
    pub extracted_files: u64,
    /// Indexed semantic entities.
    pub entities: u64,
    /// Monotonic indexing duration.
    pub elapsed_micros: u64,
    /// Conservative durable staging reservation, including safety margin.
    pub estimated_disk_bytes: u64,
    /// Deterministically ordered source-free indexing diagnostics.
    pub diagnostics: Vec<RepositoryIndexDiagnostic>,
}

/// Exact index statistics for the generation published by an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RepositoryIndexCompletion {
    /// Repository bound to the original operation.
    pub repository: RepositoryId,
    /// Physical repository inputs admitted by discovery.
    pub discovered_inputs: u64,
    /// Total physical and extracted files retained by the generation.
    pub indexed_files: u64,
    /// Subset of indexed files extracted from immutable containers.
    pub extracted_files: u64,
    /// Indexed semantic entities.
    pub entities: u64,
    /// Monotonic indexing duration from the committed generation receipt.
    pub elapsed_micros: u64,
    /// Deterministically ordered source-free indexing diagnostics.
    pub diagnostics: Vec<RepositoryIndexDiagnostic>,
}

/// Construction strategy retained with one successful repository operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryBuildStrategy {
    /// No committed parent generation was available.
    Initial,
    /// Declared dependencies selected bounded artifact reuse.
    DependencyDirected,
    /// Missing dependency evidence required a repository-wide rebuild.
    ConservativeRepositoryRebuild,
    /// An identical retained generation was reactivated without rebuilding it.
    RetainedGeneration,
    /// The caller requested a complete rebuild without parent reuse.
    CleanRebuild,
}

/// Source-free reason fine-grained invalidation expanded to a full rebuild.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryFallbackReason {
    /// A changed input had no declared dependent edge.
    MissingDependencyDeclaration,
    /// Fixed-point dependency traversal reached its configured work ceiling.
    ClosureWorkExceeded,
}

/// One typed source-free dependency key selected before fact construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(tag = "kind", content = "subject", rename_all = "snake_case")]
pub enum RepositoryPlanningDependencyKey {
    /// Actual bytes of one file.
    FileContent(FileId),
    /// Canonical path semantics of one file.
    FilePath(FileId),
    /// Selected parser route for one source with an ambiguous suffix.
    FileParserRoute(FileId),
    /// Exported surface of one analysis unit.
    PublicSurface(FactId),
    /// Body summary of one analysis unit.
    BodySummary(FactId),
    /// Import set of one analysis unit.
    ImportSet(FactId),
    /// Build-target membership.
    BuildTarget(FactId),
    /// Compiler and macro options.
    CompilerOptions(FactId),
    /// One dependency or lockfile resolution.
    DependencyVersion(FactId),
    /// Parser grammar identity.
    GrammarVersion(FactId),
    /// Adapter producer identity.
    AdapterVersion(FactId),
    /// Global resolver revision.
    ResolverVersion,
    /// Global analysis-configuration revision.
    ConfigurationRevision,
    /// Global search revision.
    SearchRevision,
    /// Derived plan or projection identity.
    DerivedPlan(FactId),
}

/// Bounded canonical identities for dependency keys that selected a closure.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryPlanningDependencyKeys {
    /// Exact number of selected dependency keys.
    pub total: u64,
    /// Canonical ascending identity sample.
    pub samples: Vec<RepositoryPlanningDependencyKey>,
    /// Whether the sample contains every selected key.
    pub complete: bool,
}

/// Source-free estimates selected before repository fact construction.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryOperationPlanning {
    /// Construction strategy selected by incremental planning.
    pub build_strategy: RepositoryBuildStrategy,
    /// Explicit reason dependency-directed planning was abandoned.
    pub fallback_reason: Option<RepositoryFallbackReason>,
    /// Conservative upper bound for analysis units selected by the closure.
    pub estimated_analysis_units: u64,
    /// Conservative upper bound for source files selected by the closure.
    pub estimated_files: u64,
    /// Conservative upper bound for normalized facts selected for rebuilding.
    pub estimated_facts: u64,
    /// Deterministic producer-defined upper bound for logical planning cost.
    pub estimated_cost_units: u64,
    /// Conservative upper bound for operation-owned durable bytes.
    pub estimated_durable_bytes: u64,
    /// Exact count and bounded identities for dependency keys selecting the closure.
    pub dependency_keys: RepositoryPlanningDependencyKeys,
}

/// Whether one incremental fact scope was rebuilt or reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryFactWorkDisposition {
    /// The operation constructed fresh normalized records for this scope.
    Rebuild,
    /// Verified generation-neutral records were rebound without lowering again.
    Reuse,
}

/// Source-free reason attributed to one incremental fact-work group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryFactWorkCause {
    /// No committed parent generation existed.
    InitialGeneration,
    /// The dependency closure selected this rebuild scope.
    DependencyClosure,
    /// The dependency graph proved this scope reusable.
    CompleteDependencyMatch,
    /// Missing dependency evidence required conservative rebuilding.
    ConservativeFallback,
    /// Generation ownership required fresh lowering.
    GenerationBoundLowering,
    /// Repository-wide resolution completed the records.
    Resolution,
    /// The caller explicitly requested a complete rebuild.
    UserRequestedCleanRebuild,
}

/// Logical domain selected by incremental planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryPlannedFactDomain {
    /// Parsed syntax facts.
    Syntax,
    /// Public symbol surface facts.
    PublicSurface,
    /// Function or method body facts.
    Body,
    /// Name and type resolution facts.
    Resolution,
    /// Search projection facts.
    Search,
    /// Derived graph facts.
    DerivedGraph,
    /// Test facts.
    Tests,
    /// Service and route facts.
    Services,
    /// History-derived facts.
    History,
}

/// Normalized IR record domain completed by incremental construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryNormalizedFactDomain {
    /// File records.
    Files,
    /// Entity records.
    Entities,
    /// Occurrence records.
    Occurrences,
    /// Relationship records.
    Relations,
    /// Provenance records.
    Provenance,
    /// Source-mapping records.
    SourceMappings,
    /// Diagnostic records.
    Diagnostics,
    /// Extension records.
    Extensions,
}

/// Exact count and bounded canonical sample of affected file identities.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryAffectedFileIds {
    /// Exact number of distinct affected files.
    pub total: u64,
    /// Canonical ascending identity sample.
    pub samples: Vec<FileId>,
    /// Whether the sample includes every affected file.
    pub complete: bool,
}

/// Exact count and bounded canonical sample of affected analysis units.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryAffectedAnalysisUnitIds {
    /// Exact number of distinct affected analysis units.
    pub total: u64,
    /// Canonical ascending identity sample.
    pub samples: Vec<FactId>,
    /// Whether the sample includes every affected analysis unit.
    pub complete: bool,
}

/// One source-free logical work scope selected before fact construction.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryPlannedFactWorkGroup {
    /// Whether the planner selected rebuild or reuse.
    pub disposition: RepositoryFactWorkDisposition,
    /// Logical incremental fact domain.
    pub domain: RepositoryPlannedFactDomain,
    /// Source-free provider pass.
    pub provider_pass: String,
    /// Dependency or construction cause.
    pub cause: RepositoryFactWorkCause,
    /// Exact count and bounded identities for affected files.
    pub affected_files: RepositoryAffectedFileIds,
    /// Exact count and bounded identities for affected analysis units.
    pub affected_analysis_units: RepositoryAffectedAnalysisUnitIds,
}

/// One normalized IR partition retained or rebuilt by the operation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryNormalizedFactWorkGroup {
    /// Whether normalized records were rebuilt or reused.
    pub disposition: RepositoryFactWorkDisposition,
    /// Normalized IR record domain.
    pub domain: RepositoryNormalizedFactDomain,
    /// Source-free provider pass.
    pub provider_pass: String,
    /// Construction or verified-reuse cause.
    pub cause: RepositoryFactWorkCause,
    /// Exact normalized record count.
    pub fact_count: u64,
    /// Exact count and bounded identities for affected files.
    pub affected_files: RepositoryAffectedFileIds,
    /// Exact count and bounded identities for affected analysis units.
    pub affected_analysis_units: RepositoryAffectedAnalysisUnitIds,
}

/// Bounded planned fact-work groups and collection completeness.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryPlannedFactWorkCollection {
    /// Canonically ordered retained groups.
    pub groups: Vec<RepositoryPlannedFactWorkGroup>,
    /// Exact total number of groups before response bounding.
    pub total_groups: u64,
    /// Whether every group is retained.
    pub complete: bool,
}

/// Bounded normalized fact-work groups and collection completeness.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryNormalizedFactWorkCollection {
    /// Canonically ordered retained groups.
    pub groups: Vec<RepositoryNormalizedFactWorkGroup>,
    /// Exact total number of groups before response bounding.
    pub total_groups: u64,
    /// Whether every group is retained.
    pub complete: bool,
}

/// Durable grouped evidence for planned and normalized incremental fact work.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryIncrementalFactWorkEvidence {
    /// Planned logical work groups.
    pub planned: RepositoryPlannedFactWorkCollection,
    /// Completed normalized record groups.
    pub normalized: RepositoryNormalizedFactWorkCollection,
}

/// Durable source-free incremental and generation-resource evidence.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryOperationEvidence {
    /// Construction strategy used by this operation.
    pub build_strategy: RepositoryBuildStrategy,
    /// Explicit reason dependency-directed reuse was abandoned, when applicable.
    pub fallback_reason: Option<RepositoryFallbackReason>,
    /// Analysis units selected by the invalidation closure.
    pub invalidated_units: u64,
    /// Typed generation inputs changed from the parent snapshot.
    pub changed_inputs: u64,
    /// Authoritative file transitions observed by reconciliation.
    pub changed_files: u64,
    /// Source files whose immutable artifacts were reused.
    pub reused_files: u64,
    /// Source files lowered into fresh generation-bound facts.
    pub rebuilt_files: u64,
    /// Generation-bound normalized facts reused without rewriting.
    pub reused_facts: u64,
    /// Normalized facts rebuilt for the published generation.
    pub rebuilt_facts: u64,
    /// Existing artifact or generation bytes referenced by this operation.
    pub referenced_bytes: u64,
    /// Bytes confirmed by operation-owned durable writer boundaries.
    pub newly_written_bytes: u64,
    /// Conservative generation-memory reservation admitted for this operation.
    pub reserved_memory_bytes: u64,
    /// Retained generation-memory charge owned after successful publication.
    pub owned_memory_bytes: u64,
    /// Durable bytes retained for the resulting immutable generation.
    pub retained_durable_bytes: u64,
    /// Bounded canonical JSON for the source-free invalidation trace.
    pub invalidation_trace_json: Option<Vec<u8>>,
    /// Bounded grouped planned and completed normalized fact work.
    pub fact_work: Option<RepositoryIncrementalFactWorkEvidence>,
}

/// Durable repository-index operation state and bounded evidence.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryOperationStatus {
    /// Durable operation state.
    pub operation: OperationStatus,
    /// Published generation after successful completion.
    pub published_generation: Option<GenerationId>,
    /// Separately owned semantic refinement created by a successful Auto operation.
    pub semantic_operation: Option<OperationId>,
    /// Best-effort operation start time.
    pub started_unix_ms: u64,
    /// Peak resident memory measured for this operation.
    pub peak_rss_bytes: u64,
    /// Bytes written for this operation.
    pub written_bytes: u64,
    /// Repository inputs examined.
    pub files_examined: u64,
    /// Repository source bytes examined.
    pub bytes_examined: u64,
    /// Current source-free indexing stage.
    pub index_stage: String,
    /// Bounded polling delay for a nonterminal operation.
    pub retry_after_ms: Option<u32>,
    /// Final incremental and generation-resource evidence, when published.
    pub evidence: Option<RepositoryOperationEvidence>,
    /// Bounded source-free planning visible before terminal publication.
    pub planning: Option<RepositoryOperationPlanning>,
}

/// One generation-pinned lexical result.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct LocateHit {
    /// Whole immediate container dependency for a virtual extracted source.
    /// This is not byte-offset equivalence or an editable filesystem path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extracted_from: Option<SourceReference>,
    /// Stable symbol identity, absent for a file-only source hit.
    pub symbol: Option<SymbolId>,
    /// Stable file identity.
    pub file: FileId,
    /// Untrusted repository identifier text.
    pub identifier: String,
    /// Untrusted repository-qualified name.
    pub qualified_name: String,
    /// Bounded untrusted declaration text, absent when unavailable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Whether the retained signature omits a suffix of its complete text.
    pub signature_truncated: bool,
    /// Untrusted repository-relative path.
    pub path: String,
    /// Stable normalized entity kind.
    pub kind: String,
    /// Stable normalized language label.
    pub language: String,
    /// Evidence tier for this hit.
    pub tier: AnalysisTier,
    /// Whether generated-code policy applies.
    pub generated: bool,
    /// Fixed-point relevance score in the range 0 through 1000.
    pub score: u32,
    /// Optional immutable source selection.
    pub source: Option<SourceReference>,
}

impl std::fmt::Debug for LocateHit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LocateHit")
            .field("symbol", &self.symbol)
            .field("file", &self.file)
            .field("tier", &self.tier)
            .field("generated", &self.generated)
            .field("score", &self.score)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

/// Stored conditional-compilation membership, not runtime execution or source truth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionalActivityState {
    /// The assessed range has admitted active membership.
    Active,
    /// The assessed range has admitted inactive membership.
    Inactive,
    /// The available evidence cannot prove either membership.
    Unproven,
}

/// The exact source selection assessed for a returned item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionalActivityBasis {
    /// A unique definition token, not the entire entity body.
    DefinitionToken,
    /// The entire returned file selection or expanded source chunk.
    ReturnedRange,
}

/// Why conditional-compilation membership remains unproven.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionalActivityReason {
    /// No owning inventory was found.
    NoInventory,
    /// The owning inventory is incomplete.
    IncompleteInventory,
    /// No unique definition token was found.
    MissingDefinition,
    /// Multiple competing definition tokens were found.
    AmbiguousDefinition,
    /// The range crosses independently owned scopes.
    CrossScope,
    /// An empty range has no membership claim.
    EmptyRange,
    /// A complete inventory cannot prove this range's membership.
    MembershipUnproven,
    /// A bounded metadata scan did not complete.
    ScanIncomplete,
    /// The negotiated daemon protocol cannot carry this evidence.
    TransportUnavailable,
}

/// Half-open inventory scope inheriting the assessed source's immutable identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct ConditionalActivityScope {
    /// Inclusive byte offset.
    pub start_byte: u64,
    /// Exclusive byte offset.
    pub end_byte: u64,
}

/// Exact persisted compilation envelope and its parser provenance.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ConditionalActivityInventory {
    /// Typed identity of the persisted compilation envelope.
    pub fact_id: FactId,
    /// Typed identity of the envelope's parser provenance.
    pub parser_provenance_id: FactId,
    /// Source-relative owning scope.
    pub scope: ConditionalActivityScope,
    /// Whether the branch inventory is complete, not whether all conditions are known.
    pub complete: bool,
}

/// Source-bound membership metadata for one returned applicable item.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ConditionalActivityAssessment {
    /// Zero-based index into the returned items, not the original selectors.
    pub result_index: u32,
    /// Selection whose membership was assessed.
    pub basis: ConditionalActivityBasis,
    /// Stored membership outcome.
    pub activity: ConditionalActivityState,
    /// Exact assessed selection, or null when no unique token is established.
    pub assessed_source_ref: Option<SourceReference>,
    /// Owning inventory when one can support this outcome.
    pub inventory: Option<ConditionalActivityInventory>,
    /// Required for unproven outcomes and absent for proven membership.
    pub reason: Option<ConditionalActivityReason>,
}

/// Bounded lexical results for one generation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CodeLocate {
    /// Checked query correlation.
    pub context: QueryContext,
    /// Deterministically ordered hits.
    pub hits: Vec<LocateHit>,
    /// Candidates matching before the result cap.
    pub matched_candidates: u64,
    /// Whether the response was cut by a bound.
    pub truncated: bool,
    /// Offset of the next deterministic page when more matches remain.
    pub next_page_offset: Option<u64>,
    /// Authoritative execution-completeness diagnostics.
    pub execution_completeness: ResultCompleteness,
    /// Ordered source-bound membership metadata for applicable returned hits.
    pub conditional_activity: Vec<ConditionalActivityAssessment>,
}

/// One compact generation-pinned symbol explanation.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct SymbolExplanation {
    /// Stable symbol identity.
    pub symbol: SymbolId,
    /// Stable normalized entity kind.
    pub kind: String,
    /// Untrusted repository display name.
    pub display_name: String,
    /// Untrusted repository qualified display name.
    pub qualified_name: String,
    /// Optional untrusted repository signature.
    pub signature: Option<String>,
    /// Immutable source selection; `definition_is_declaration` in `section_gaps`
    /// identifies a non-defining declaration at this location.
    pub definition: SourceReference,
    /// Exact outgoing call edges.
    pub outbound_exact: u64,
    /// Candidate outgoing call edges.
    pub outbound_candidates: u64,
    /// Exact incoming call edges.
    pub inbound_exact: u64,
    /// Candidate incoming call edges.
    pub inbound_candidates: u64,
    /// Exact reference count.
    pub references_exact: u64,
    /// Semantic container label when available.
    pub container: Option<String>,
    /// Bounded typed relation samples.
    pub relation_samples: Vec<SymbolRelationSample>,
    /// Bounded untrusted source preview when requested.
    pub source_preview: Option<String>,
    /// Explicit source-free gaps for requested sections.
    pub section_gaps: Vec<String>,
    /// Stable provider label.
    pub provider: String,
    /// Stable evidence label.
    pub evidence: String,
    /// Stable normalized language label for the definition.
    pub language: String,
    /// Authoritative analysis tier of the definition file.
    pub tier: AnalysisTier,
    /// Fixed-point confidence in the range 0 through 1000.
    pub confidence: u32,
    /// Frontend version when full provenance was requested.
    pub provenance_frontend_version: Option<String>,
    /// Resolver rule when full provenance was requested.
    pub provenance_rule: Option<String>,
}

/// One typed relation sample attached to a symbol explanation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SymbolRelationSample {
    /// Stable relation predicate label.
    pub kind: String,
    /// Direction relative to the explained symbol.
    pub direction: String,
    /// Related symbol when the endpoint is an indexed entity.
    pub target: Option<SymbolId>,
    /// Direct immutable evidence.
    pub source_refs: Vec<SourceReference>,
    /// Fixed-point confidence from 0 through 1000.
    pub confidence: u16,
}

/// Bounded presentation controls for one symbol explanation request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolExplainProjection {
    /// Requested section labels in deterministic order.
    pub sections: Vec<String>,
    /// Per-relation sample ceiling.
    pub relation_sample_limit: Option<u8>,
    /// Source preview line ceiling.
    pub source_preview_lines: Option<u8>,
    /// Stable provenance level label.
    pub include_provenance: String,
}

impl Default for SymbolExplainProjection {
    fn default() -> Self {
        Self {
            sections: Vec::new(),
            relation_sample_limit: None,
            source_preview_lines: None,
            include_provenance: "compact".to_owned(),
        }
    }
}

impl std::fmt::Debug for SymbolExplanation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SymbolExplanation")
            .field("symbol", &self.symbol)
            .field("definition", &self.definition)
            .field("outbound_exact", &self.outbound_exact)
            .field("outbound_candidates", &self.outbound_candidates)
            .field("inbound_exact", &self.inbound_exact)
            .field("inbound_candidates", &self.inbound_candidates)
            .field("references_exact", &self.references_exact)
            .field("tier", &self.tier)
            .field("confidence", &self.confidence)
            .finish_non_exhaustive()
    }
}

/// Bounded explanations and unresolved identities for one generation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SymbolExplain {
    /// Checked query correlation.
    pub context: QueryContext,
    /// Resolved explanations in request-subsequence order.
    pub symbols: Vec<SymbolExplanation>,
    /// Unresolved identities in request-subsequence order.
    pub unresolved_symbols: Vec<SymbolId>,
    /// Whether the response was cut by a bound.
    pub truncated: bool,
    /// Authoritative execution-completeness diagnostics.
    pub execution_completeness: ResultCompleteness,
}

/// Requested and returned source representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceEncoding {
    /// Exact UTF-8 bytes.
    Utf8,
    /// Exact uninterpreted bytes.
    Bytes,
}

/// Bounded source-read presentation controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceReadOptions {
    /// Whole lines included before each selected range.
    pub context_lines_before: u8,
    /// Whole lines included after each selected range.
    pub context_lines_after: u8,
    /// Merge overlapping references to the same immutable file.
    pub merge_overlaps: bool,
    /// Include one-based line ranges in returned chunks.
    pub include_line_numbers: bool,
    /// Exact source representation.
    pub encoding: SourceEncoding,
}

impl SourceReadOptions {
    /// Creates exact UTF-8 reads with line numbers and no range expansion.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            context_lines_before: 0,
            context_lines_after: 0,
            merge_overlaps: false,
            include_line_numbers: true,
            encoding: SourceEncoding::Utf8,
        }
    }
}

impl Default for SourceReadOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// One verified source chunk.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct SourceChunk {
    /// Whole immediate container dependency; offsets address the derived source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extracted_from: Option<SourceReference>,
    /// Exact immutable source selection.
    pub source: SourceReference,
    /// Untrusted repository-relative path.
    pub path: String,
    /// Returned half-open byte range.
    pub start_byte: u64,
    /// Returned half-open byte range end.
    pub end_byte: u64,
    /// Returned first one-based line.
    pub start_line: Option<u64>,
    /// Returned final one-based line.
    pub end_line: Option<u64>,
    /// Untrusted exact repository bytes.
    pub content: Vec<u8>,
    /// Exact byte representation.
    pub encoding: SourceEncoding,
    /// Verified content digest.
    pub content_hash: ContentHash,
    /// Stable normalized language label.
    pub language: String,
    /// Authoritative analysis tier of the source file.
    pub tier: AnalysisTier,
    /// Whether generated-code policy applies.
    pub generated: bool,
}

impl std::fmt::Debug for SourceChunk {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SourceChunk")
            .field("source", &self.source)
            .field("start_byte", &self.start_byte)
            .field("end_byte", &self.end_byte)
            .field("start_line", &self.start_line)
            .field("end_line", &self.end_line)
            .field("content_bytes", &self.content.len())
            .field("content_hash", &self.content_hash)
            .field("language", &self.language)
            .field("tier", &self.tier)
            .field("generated", &self.generated)
            .finish_non_exhaustive()
    }
}

/// Bounded verified source response.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct SourceRead {
    /// Checked query correlation.
    pub context: QueryContext,
    /// Verified source chunks in request order.
    pub chunks: Vec<SourceChunk>,
    /// Authenticated source-only recovery; absence makes no completeness claim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_recovery: Option<SourceReadRecovery>,
    /// Total returned source bytes.
    pub total_source_bytes: u64,
    /// Whether the response was cut by a bound.
    pub truncated: bool,
    /// Authoritative execution-completeness diagnostics.
    pub execution_completeness: ResultCompleteness,
    /// Ordered membership metadata for the actual expanded returned ranges.
    pub conditional_activity: Vec<ConditionalActivityAssessment>,
}

impl std::fmt::Debug for SourceRead {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SourceRead")
            .field("context", &self.context)
            .field("chunk_count", &self.chunks.len())
            .field("total_source_bytes", &self.total_source_bytes)
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// One repository entry in the bounded repository list.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryListEntry {
    /// Process-local repository identity.
    pub repository_id: RepositoryId,
    /// Active immutable generation for the repository.
    pub active_generation: GenerationId,
    /// Indexed languages.
    pub languages: Vec<String>,
    /// Structural freshness label, such as `current`.
    pub structural_freshness: String,
    /// Semantic freshness label, such as `current`.
    pub semantic_freshness: String,
    /// Repository state label, such as `ready`.
    pub state: String,
}

/// Bounded list of repositories known to the daemon process.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryList {
    /// Known repositories in deterministic order.
    pub repositories: Vec<RepositoryListEntry>,
}

/// Opaque identity of one daemon-owned immutable repository catalog snapshot.
#[derive(Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(transparent)]
pub struct RepositoryCatalogSnapshotId([u8; 32]);

impl RepositoryCatalogSnapshotId {
    /// Creates a catalog snapshot identity from its fixed-width wire bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the fixed-width snapshot identity bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for RepositoryCatalogSnapshotId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("RepositoryCatalogSnapshotId")
            .field(&format_args!("{:02x?}", self.0))
            .finish()
    }
}

/// Validated opaque continuation key for repository catalog sort version 1.
#[derive(Clone, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(transparent)]
pub struct RepositoryCatalogSortKey(Vec<u8>);

impl RepositoryCatalogSortKey {
    /// Parses bounded canonical sort-key bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidRepositoryCatalogRequest`] when the key
    /// has an invalid length, UTF-8 name, canonical normalization, or shape.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ClientError> {
        validate_repository_catalog_sort_key(bytes)?;
        Ok(Self(bytes.to_vec()))
    }

    /// Returns the canonical opaque sort-key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for RepositoryCatalogSortKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RepositoryCatalogSortKey")
            .field("bytes", &self.0.len())
            .finish()
    }
}

/// Closed lifecycle filter and result state for repository catalog pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryCatalogState {
    /// The repository is indexed and queryable.
    Ready,
    /// An indexing operation is in progress.
    Indexing,
    /// The repository is queryable with reduced capabilities.
    Degraded,
    /// Index integrity checks failed.
    Corrupt,
    /// A schema migration is required before use.
    MigrationRequired,
    /// A complete rebuild is required before use.
    RebuildRequired,
}

impl RepositoryCatalogState {
    const fn as_wire_label(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Indexing => "indexing",
            Self::Degraded => "degraded",
            Self::Corrupt => "corrupt",
            Self::MigrationRequired => "migration_required",
            Self::RebuildRequired => "rebuild_required",
        }
    }
}

/// Closed freshness classification for repository catalog metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryCatalogFreshness {
    /// Metadata reflects the latest authoritative scan.
    Current,
    /// Metadata belongs to an older retained generation.
    Superseded,
    /// Metadata no longer satisfies the freshness policy.
    Stale,
}

/// Validated request for one immutable repository catalog page.
#[derive(Clone, PartialEq, Eq)]
pub struct RepositoryCatalogPageRequest {
    page_size: u16,
    normalized_query: Option<String>,
    states: Option<Vec<RepositoryCatalogState>>,
    snapshot_id: Option<RepositoryCatalogSnapshotId>,
    after: Option<RepositoryCatalogSortKey>,
}

impl RepositoryCatalogPageRequest {
    /// Creates a bounded canonical repository catalog page request.
    ///
    /// The query is normalized with canonical decomposition, default Unicode
    /// case folding, and canonical composition. State filters are deduplicated
    /// into their stable wire order.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidRepositoryCatalogRequest`] when a bound is
    /// exceeded or a continuation key is supplied without a snapshot identity.
    pub fn new(
        page_size: u16,
        query: Option<&str>,
        states: Option<&[RepositoryCatalogState]>,
        snapshot_id: Option<RepositoryCatalogSnapshotId>,
        after: Option<RepositoryCatalogSortKey>,
    ) -> Result<Self, ClientError> {
        if !(1..=MAX_REPOSITORY_CATALOG_PAGE_SIZE).contains(&page_size)
            || states.is_some_and(|states| states.len() > MAX_REPOSITORY_CATALOG_STATES)
            || (after.is_some() && snapshot_id.is_none())
        {
            return Err(ClientError::InvalidRepositoryCatalogRequest);
        }
        let normalized_query = normalize_repository_catalog_query(query)?;
        let states = states.map(|states| {
            states
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect()
        });
        Ok(Self {
            page_size,
            normalized_query,
            states,
            snapshot_id,
            after,
        })
    }

    /// Returns the effective page-size bound.
    #[must_use]
    pub const fn page_size(&self) -> u16 {
        self.page_size
    }

    /// Returns the canonical query, when one remains after normalization.
    #[must_use]
    pub fn normalized_query(&self) -> Option<&str> {
        self.normalized_query.as_deref()
    }

    /// Returns the canonical state filters.
    #[must_use]
    pub fn states(&self) -> Option<&[RepositoryCatalogState]> {
        self.states.as_deref()
    }

    /// Returns the selected immutable snapshot, when continuing or replaying.
    #[must_use]
    pub const fn snapshot_id(&self) -> Option<RepositoryCatalogSnapshotId> {
        self.snapshot_id
    }

    /// Returns the stable last-sort-key continuation, when continuing a page.
    #[must_use]
    pub fn after(&self) -> Option<&RepositoryCatalogSortKey> {
        self.after.as_ref()
    }

    /// Returns the catalog total-order version required by this request.
    #[must_use]
    pub const fn sort_version(&self) -> u32 {
        REPOSITORY_CATALOG_SORT_VERSION
    }
}

impl std::fmt::Debug for RepositoryCatalogPageRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RepositoryCatalogPageRequest")
            .field("page_size", &self.page_size)
            .field("normalized_query", &self.normalized_query)
            .field("states", &self.states)
            .field("snapshot_id", &self.snapshot_id)
            .field("after", &self.after)
            .field("sort_version", &REPOSITORY_CATALOG_SORT_VERSION)
            .finish()
    }
}

/// One authoritative repository summary in an immutable catalog snapshot.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryCatalogEntry {
    /// Stable process-local repository identity.
    pub repository_id: RepositoryId,
    /// Sanitized Rootlight-owned display label.
    pub display_name: String,
    /// Optional sanitized registered alias.
    pub alias: Option<String>,
    /// Sanitized canonical source directory retained as repository metadata.
    pub root_path: Option<String>,
    /// Active immutable generation, when one is published.
    pub active_generation: Option<GenerationId>,
    /// Number of retained published generations.
    pub generation_count: u64,
    /// Authoritative repository lifecycle state.
    pub state: RepositoryCatalogState,
    /// Observed languages in deterministic order.
    pub languages: Vec<String>,
    /// Structural metadata freshness.
    pub structural_freshness: RepositoryCatalogFreshness,
    /// Semantic metadata freshness.
    pub semantic_freshness: RepositoryCatalogFreshness,
    /// Language-scoped observed coverage in deterministic order.
    pub coverage: Vec<RepositoryCoverageEntry>,
}

/// One correlated page from a daemon-owned immutable repository catalog.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryCatalogPage {
    /// Repository summaries in stable total order.
    pub repositories: Vec<RepositoryCatalogEntry>,
    /// Immutable snapshot used to produce the page.
    pub snapshot_id: RepositoryCatalogSnapshotId,
    /// Last sort key required to continue, when the page is truncated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_after: Option<RepositoryCatalogSortKey>,
    /// Exact matching repository count, when the server knows it.
    pub total_count: Option<u64>,
    /// Whether another page remains in this immutable snapshot.
    pub truncated: bool,
    /// Total-order encoding version used by this page.
    pub sort_version: u32,
}

/// One language-scoped coverage entry for a repository generation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryCoverageEntry {
    /// Stable normalized language label.
    pub language: String,
    /// Aggregate analysis tier label, such as `tier_a`.
    pub tier: String,
    /// Aggregate completeness label, such as `complete` or `bounded`.
    pub status: String,
    /// Inputs admitted by deterministic discovery.
    pub discovered_files: u64,
    /// Files committed into normalized IR.
    pub indexed_files: u64,
}

/// Public generation-neutral logical snapshot identity.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LogicalSnapshotIdentity {
    /// Version of the canonical generation-neutral projection.
    pub schema_version: String,
    /// Complete logical snapshot digest.
    pub hash: ContentHash,
}

/// One repository's resolved and active generation status.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryStatus {
    /// Process-local repository identity.
    pub repository_id: RepositoryId,
    /// Sanitized Rootlight-owned display label.
    pub display_name: String,
    /// Optional sanitized registered alias.
    pub alias: Option<String>,
    /// Immutable generation selected by the request.
    pub resolved_generation: GenerationId,
    /// Active immutable generation for the repository.
    pub active_generation: GenerationId,
    /// Optional predecessor of the resolved generation.
    pub parent_generation: Option<GenerationId>,
    /// Optional predecessor of the active generation.
    pub active_parent_generation: Option<GenerationId>,
    /// Structural freshness of the active generation.
    pub active_structural_freshness: String,
    /// Semantic freshness of the active generation.
    pub active_semantic_freshness: String,
    /// Structural freshness label, such as `current`.
    pub structural_freshness: String,
    /// Semantic freshness label, such as `current`.
    pub semantic_freshness: String,
    /// Repository state label, such as `ready`.
    pub state: String,
    /// Publication relationship label, such as `published` or `retained`.
    pub publication_state: String,
    /// Durable bytes retained for the selected immutable generation.
    pub retained_durable_bytes: u64,
    /// Generation-neutral identity, absent when no supported persisted sidecar is available.
    pub logical_snapshot: Option<LogicalSnapshotIdentity>,
    /// Language-scoped coverage entries.
    pub coverage: Vec<RepositoryCoverageEntry>,
    /// Bounded current and recent repository-index operations.
    pub operations: Vec<RepositoryStatusOperation>,
}

/// Coverage projection supported by repository status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryStatusCoverageDetail {
    /// Aggregate counts only.
    Summary,
    /// Aggregate counts plus bounded per-language coverage.
    Language,
}

impl RepositoryStatusCoverageDetail {
    const fn as_wire_label(self) -> &'static str {
        match self {
            Self::Summary => "summary",
            Self::Language => "language",
        }
    }
}

/// Minimum freshness required from repository status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryStatusFreshnessRequirement {
    /// Accept any retained queryable generation.
    None,
    /// Require current structural facts.
    Structural,
    /// Require current semantic facts.
    Semantic,
}

impl RepositoryStatusFreshnessRequirement {
    const fn as_wire_label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Structural => "structural",
            Self::Semantic => "semantic",
        }
    }
}

/// Checked repository status request including supported detail controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepositoryStatusRequest {
    repository: RepositoryId,
    generation: GenerationSelector,
    coverage_detail: RepositoryStatusCoverageDetail,
    include_operations: bool,
    require_freshness: RepositoryStatusFreshnessRequirement,
}

impl RepositoryStatusRequest {
    /// Creates an aggregate status request without operation details or a freshness gate.
    #[must_use]
    pub const fn new(repository: RepositoryId, generation: GenerationSelector) -> Self {
        Self {
            repository,
            generation,
            coverage_detail: RepositoryStatusCoverageDetail::Summary,
            include_operations: false,
            require_freshness: RepositoryStatusFreshnessRequirement::None,
        }
    }

    /// Selects the supported coverage projection.
    #[must_use]
    pub const fn with_coverage_detail(
        mut self,
        coverage_detail: RepositoryStatusCoverageDetail,
    ) -> Self {
        self.coverage_detail = coverage_detail;
        self
    }

    /// Selects whether bounded operation summaries are returned.
    #[must_use]
    pub const fn with_operations(mut self, include_operations: bool) -> Self {
        self.include_operations = include_operations;
        self
    }

    /// Selects the minimum acceptable freshness.
    #[must_use]
    pub const fn with_freshness_requirement(
        mut self,
        require_freshness: RepositoryStatusFreshnessRequirement,
    ) -> Self {
        self.require_freshness = require_freshness;
        self
    }

    /// Returns the selected repository.
    #[must_use]
    pub const fn repository(self) -> RepositoryId {
        self.repository
    }

    /// Returns the active or exact generation selector.
    #[must_use]
    pub const fn generation(self) -> GenerationSelector {
        self.generation
    }

    /// Returns the requested coverage projection.
    #[must_use]
    pub const fn coverage_detail(self) -> RepositoryStatusCoverageDetail {
        self.coverage_detail
    }

    /// Reports whether operation summaries were requested.
    #[must_use]
    pub const fn include_operations(self) -> bool {
        self.include_operations
    }

    /// Returns the minimum acceptable freshness.
    #[must_use]
    pub const fn freshness_requirement(self) -> RepositoryStatusFreshnessRequirement {
        self.require_freshness
    }
}

/// One bounded source-free repository-index operation summary.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RepositoryStatusOperation {
    /// Stable operation identity.
    pub operation: OperationId,
    /// Stable operation kind.
    pub kind: OperationKind,
    /// Durable operation state.
    pub state: OperationState,
    /// Completed work units.
    pub completed_units: u32,
    /// Total work units, or zero while unknown.
    pub total_units: u32,
    /// Whether the authenticated client submitted the operation.
    pub owned_by_client: bool,
    /// Best-effort operation start time.
    pub started_unix_ms: u64,
}

/// One typed relationship target within a seed-relation group.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RelationshipTarget {
    /// Stable identity of the related entity.
    pub symbol: SymbolId,
    /// Fixed-point edge confidence from 0 through 1000.
    pub confidence: u16,
    /// Direct immutable source evidence for the edge.
    pub source_refs: Vec<SourceReference>,
}

/// One seed-relation group in a relationships response.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RelationshipGroup {
    /// Seed symbol that was expanded.
    pub seed: SymbolId,
    /// Relation family label, such as `calls`.
    pub relation: String,
    /// Effective direction label, such as `outbound`.
    pub direction: String,
    /// Bounded relationship targets in deterministic order.
    pub items: Vec<RelationshipTarget>,
    /// Qualifying edges known for this group before truncation.
    pub total_count: u64,
}

/// Bounded typed relation neighborhoods for one generation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SymbolRelationships {
    /// Checked query correlation.
    pub context: QueryContext,
    /// Seed-relation groups in deterministic order.
    pub groups: Vec<RelationshipGroup>,
    /// Total edges returned across all groups.
    pub returned_edges: u64,
    /// Qualifying edges known before budget limits.
    pub total_edges: u64,
    /// Whether the counts are exact or lower bounds.
    pub exact: bool,
    /// Whether the response was cut by a bound.
    pub truncated: bool,
    /// Offset of the next deterministic page when more edges remain.
    pub next_page_offset: Option<u64>,
    /// Authoritative execution-completeness diagnostics.
    pub execution_completeness: ResultCompleteness,
}

/// One evidence-bearing edge within a traced path.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FlowTraceEdge {
    /// Relation family label, such as `calls`.
    pub kind: String,
    /// Fixed-point edge confidence from 0 through 1000.
    pub confidence: u16,
    /// Direct immutable source evidence for the edge.
    pub source_refs: Vec<SourceReference>,
}

/// One complete traced path from the source toward a reached node.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FlowTracePath {
    /// Aggregate weakest-link edge confidence from 0 through 1000.
    pub confidence: u16,
    /// Ordered node identifiers along the path.
    pub nodes: Vec<SymbolId>,
    /// Evidence-bearing edges between consecutive nodes.
    pub edges: Vec<FlowTraceEdge>,
    /// Whether this path revisits a node.
    pub cyclic: bool,
}

/// Traversal boundary summary for a flow trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct FlowTraceFrontier {
    /// Distinct nodes entered during traversal.
    pub reached_nodes: u32,
    /// Adjacency edges examined during traversal.
    pub examined_edges: u32,
    /// Whether budget, path cap, or depth stopped complete exploration.
    pub truncated: bool,
    /// Reached nodes with an admissible edge leaving the reached set.
    pub unresolved_boundaries: u32,
}

/// Relation projection actually used by a flow trace.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FlowTraceProjection {
    /// Relation family labels included in the traversal.
    pub relations: Vec<String>,
    /// Minimum confidence threshold applied.
    pub min_confidence: u16,
}

/// Bounded directed paths between stable symbols for one generation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FlowTrace {
    /// Checked query correlation.
    pub context: QueryContext,
    /// Bounded traced paths in deterministic order.
    pub paths: Vec<FlowTracePath>,
    /// Traversal frontier and boundary summary.
    pub frontier: FlowTraceFrontier,
    /// Actual relation projection used.
    pub projection: FlowTraceProjection,
    /// Authoritative execution-completeness diagnostics.
    pub execution_completeness: ResultCompleteness,
}

/// Typed structural scope shared by architecture and reachability requests.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", content = "values", rename_all = "snake_case")]
pub enum AnalysisScope {
    /// Repository-relative path prefixes.
    Paths(Vec<String>),
    /// Package identities or canonical names.
    Packages(Vec<String>),
    /// Build-target identities or canonical names.
    BuildTargets(Vec<String>),
    /// Stable symbol identities.
    Symbols(Vec<SymbolId>),
}

/// Complete architecture-cycle request dimensions beyond the legacy slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchitectureCyclesOptions {
    /// Optional structural scope.
    pub scope: Option<AnalysisScope>,
    /// Aggregation level label.
    pub level: String,
    /// Ranking strategy label.
    pub rank_by: String,
}

impl Default for ArchitectureCyclesOptions {
    fn default() -> Self {
        Self {
            scope: None,
            level: "symbol".to_owned(),
            rank_by: "size".to_owned(),
        }
    }
}

/// Complete dead-code request dimensions beyond the legacy slice.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeDeadOptions {
    /// Optional structural scope.
    pub scope: Option<AnalysisScope>,
    /// Caller-supplied stable roots for the explicit entry-point policy.
    pub explicit_entry_points: Vec<SymbolId>,
}

/// Complete architecture-overview request dimensions beyond the legacy slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchitectureOverviewOptions {
    /// Optional structural scope.
    pub scope: Option<AnalysisScope>,
    /// Requested detail label.
    pub detail: String,
}

impl Default for ArchitectureOverviewOptions {
    fn default() -> Self {
        Self {
            scope: None,
            detail: "standard".to_owned(),
        }
    }
}

/// One strongly connected component containing cycles.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CycleComponent {
    /// Number of member symbols in the component.
    pub size: u32,
    /// Member symbol identifiers in deterministic order.
    pub members: Vec<SymbolId>,
    /// Count of served edges whose endpoints both lie in the component.
    pub internal_edges: u32,
    /// Sum of effective confidence across internal edges.
    pub edge_weight: u64,
    /// Bounded count of internal history edges.
    pub change_risk: u32,
    /// Cost of the least expensive candidate break edge.
    pub break_cost: u16,
}

/// One bounded representative minimal cycle with evidence.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Cycle {
    /// Ordered node identifiers forming the cycle, first repeated at the end.
    pub nodes: Vec<SymbolId>,
    /// Direct immutable source evidence for the cycle edges.
    pub edge_evidence: Vec<SourceReference>,
    /// Aggregate weakest-edge confidence from 0 through 1000.
    pub confidence: u16,
}

/// One candidate edge for breaking a reported cycle.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CycleBreakCandidate {
    /// Source symbol of the break edge.
    pub from: SymbolId,
    /// Target symbol of the break edge.
    pub to: SymbolId,
    /// Relation family label, such as `calls`.
    pub kind: String,
    /// Heuristic break cost from 0 through 1000; lower confidence is cheaper.
    pub break_cost: u16,
    /// Direct immutable source evidence for the break edge.
    pub source_refs: Vec<SourceReference>,
}

/// Relation projection actually used by an architecture cycles query.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CycleProjection {
    /// Relation family labels included in the detection.
    pub relations: Vec<String>,
    /// Minimum confidence threshold applied.
    pub min_confidence: u16,
    /// Aggregation level applied before cycle detection.
    pub level: String,
    /// Ranking strategy applied to cyclic components.
    pub rank_by: String,
    /// Scoped endpoints omitted because no requested-level container exists.
    pub omitted_nodes: u32,
}

/// Bounded architecture cycles among stable symbols for one generation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ArchitectureCycles {
    /// Checked query correlation.
    pub context: QueryContext,
    /// Strongly connected components containing cycles, in deterministic order.
    pub components: Vec<CycleComponent>,
    /// Bounded representative minimal cycles, in deterministic order.
    pub cycles: Vec<Cycle>,
    /// Ranked candidate break points, in deterministic order.
    pub break_candidates: Vec<CycleBreakCandidate>,
    /// Actual relation projection used.
    pub projection: CycleProjection,
    /// Authoritative execution-completeness diagnostics.
    pub execution_completeness: ResultCompleteness,
}

/// One static reachability observation with source-free evidence and caveats.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CodeDeadCandidate {
    /// Stable symbol identity of the candidate.
    pub symbol_id: SymbolId,
    /// Static reachability observation label, such as
    /// `no_observed_incoming_references`.
    pub classification: String,
    /// Classification confidence from 0 through 1000.
    pub confidence: u16,
    /// Source-free reasons supporting the classification.
    pub why: Vec<String>,
    /// Suppression rules checked for this candidate.
    pub suppressions_checked: Vec<String>,
    /// Static reachability measurements supporting the classification.
    pub reachability: CodeDeadReachabilitySummary,
    /// Source-free uncertainty conditions.
    pub uncertainty: Vec<String>,
    /// Direct immutable source evidence for the candidate definition.
    pub source_refs: Vec<SourceReference>,
}

/// Static reachability measurements for one dead-code candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct CodeDeadReachabilitySummary {
    /// Whether the selected entry-point closure reached the symbol.
    pub reached_from_entry_points: bool,
    /// Number of admitted incoming edges.
    pub incoming_edges: u32,
    /// Strongest admitted incoming edge confidence.
    pub strongest_incoming_confidence: u16,
}

/// Summary of the entry-point model used for reachability.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CodeDeadEntryPointSummary {
    /// Policy label used for entry-point resolution.
    pub policy: String,
    /// Number of resolved entry points.
    pub entry_point_count: u32,
    /// Bounded stable entry symbols used as reachability roots.
    pub entry_symbols: Vec<SymbolId>,
    /// Whether the model is complete for the scope.
    pub complete: bool,
}

/// One known blind spot in the reachability analysis.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CodeDeadBlindSpot {
    /// Source-free blind-spot category label.
    pub category: String,
    /// Number of symbols potentially affected.
    pub affected_count: u32,
}

/// One applied false-positive suppression rule.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CodeDeadSuppressionRule {
    /// Rule identifier or annotation pattern.
    pub rule: String,
    /// Number of symbols suppressed by this rule.
    pub suppressed_count: u32,
}

/// Bounded static reachability observations for one generation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CodeDead {
    /// Checked query correlation.
    pub context: QueryContext,
    /// Ranked static reachability observations in deterministic order.
    pub candidates: Vec<CodeDeadCandidate>,
    /// Entry-point model summary.
    pub entry_points: CodeDeadEntryPointSummary,
    /// Known analysis blind spots.
    pub blind_spots: Vec<CodeDeadBlindSpot>,
    /// Applied false-positive suppression rules.
    pub false_positive_controls: Vec<CodeDeadSuppressionRule>,
    /// Source-free coverage caveats governing negative conclusions.
    pub coverage_caveats: Vec<String>,
    /// Authoritative execution-completeness diagnostics.
    pub execution_completeness: ResultCompleteness,
}

/// One aggregated architecture component.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ArchitectureOverviewComponent {
    /// Stable component identity derived from the containing file identity.
    pub id: String,
    /// Component kind label, such as `file`.
    pub kind: String,
    /// Repository-controlled display path; always untrusted data.
    pub name: String,
    /// Number of contained symbols.
    pub symbol_count: u32,
    /// Number of distinct source files represented by the component.
    pub file_count: u32,
    /// Source-free evidence categories supporting the responsibility claim.
    pub responsibility_evidence: Vec<String>,
    /// Direct immutable source anchors.
    pub source_refs: Vec<SourceReference>,
    /// Aggregate containment confidence from 0 through 1000.
    pub confidence: u16,
}

/// One aggregated typed connection between two architecture components.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ArchitectureOverviewConnection {
    /// Source component identity.
    pub from: String,
    /// Target component identity.
    pub to: String,
    /// Relation kind label, such as `calls`.
    pub kind: String,
    /// Aggregated edge count.
    pub weight: u32,
    /// Strongest aggregated edge confidence from 0 through 1000.
    pub confidence: u16,
}

/// One structural hotspot ranking entry for a component.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ArchitectureOverviewHotspot {
    /// Component identity.
    pub component_id: String,
    /// Number of incoming connections from distinct components.
    pub fan_in: u32,
    /// Number of outgoing connections to distinct components.
    pub fan_out: u32,
    /// Change-frequency signal when available.
    pub change_frequency: Option<u32>,
    /// Complexity signal when available.
    pub complexity: Option<u32>,
    /// Ownership-edge signal when available.
    pub ownership_signal: Option<u32>,
    /// Test-edge signal when available.
    pub test_signal: Option<u32>,
    /// Aggregate hotspot score from 0 through 1000.
    pub score: u16,
}

/// One deterministic structural-affinity community.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ArchitectureOverviewCommunity {
    /// Stable derived community identity.
    pub id: String,
    /// Component identities assigned to this community.
    pub members: Vec<String>,
    /// Sum of weights for connections whose endpoints are both members.
    pub internal_connection_weight: u64,
    /// Always false because this view does not establish ownership.
    pub ownership_truth: bool,
}

/// Derived-view algorithm metadata reported by an architecture overview.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ArchitectureOverviewDerivedView {
    /// Derived-view category label, such as `hotspots`.
    pub view: String,
    /// Algorithm version identifier.
    pub algorithm_version: String,
    /// Canonically ordered source-free algorithm parameters.
    pub parameters: BTreeMap<String, String>,
}

/// Bounded file-granularity architecture overview for one generation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ArchitectureOverview {
    /// Checked query correlation.
    pub context: QueryContext,
    /// Aggregated file-granularity components in deterministic order.
    pub components: Vec<ArchitectureOverviewComponent>,
    /// Aggregated typed connections between distinct components.
    pub connections: Vec<ArchitectureOverviewConnection>,
    /// Structural hotspot rankings in deterministic order.
    pub hotspots: Vec<ArchitectureOverviewHotspot>,
    /// Deterministic non-canonical communities in deterministic order.
    pub communities: Vec<ArchitectureOverviewCommunity>,
    /// Derived-view algorithm metadata in deterministic order.
    pub views: Vec<ArchitectureOverviewDerivedView>,
    /// Authoritative execution-completeness diagnostics.
    pub execution_completeness: ResultCompleteness,
}

/// One ranked test selected for relevance to a seed set.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TestsSelectRankedTest {
    /// Stable test identity.
    pub test_id: String,
    /// Test granularity label, such as `unit`.
    pub kind: String,
    /// Source-free framework classification.
    pub framework: String,
    /// Repository-controlled display path to the test, when served.
    pub path: Option<String>,
    /// Relevance score from 0 through 1000.
    pub score: u16,
    /// Source-free rationale codes in deterministic order.
    pub why: Vec<String>,
    /// Estimated execution cost in milliseconds, when available.
    pub estimated_cost_ms: Option<u32>,
    /// Inert declarative command hint, when requested.
    pub command_hint: Option<String>,
}

/// Coverage signals actually used by a test selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct TestsSelectCoverageStrategy {
    /// Whether direct test-to-seed edges were used.
    pub direct_edges: bool,
    /// Whether transitive dependency signals were used.
    pub transitive_signals: bool,
    /// Whether historical co-change signals were used.
    pub history_signals: bool,
    /// Whether build-target dependency signals were used.
    pub build_target_signals: bool,
    /// Whether declaring-file co-location with a seed was used.
    pub file_colocation_signals: bool,
}

/// One honest gap where a seed scope has no related test.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TestsSelectGap {
    /// Seed scope identifier with no related test.
    pub scope: String,
    /// Source-free reason code.
    pub reason: String,
}

/// Bounded test selection for one generation and seed set.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TestsSelect {
    /// Checked query correlation.
    pub context: QueryContext,
    /// Ranked tests in deterministic order.
    pub tests: Vec<TestsSelectRankedTest>,
    /// Coverage signals actually used by the ranking.
    pub coverage_strategy: TestsSelectCoverageStrategy,
    /// Honest coverage gaps in deterministic order.
    pub gaps: Vec<TestsSelectGap>,
    /// Authoritative execution-completeness diagnostics.
    pub execution_completeness: ResultCompleteness,
}

/// One resolved change from the input change set.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ChangeImpactResolvedChange {
    /// Stable symbol identity, when the change maps to a known symbol.
    pub symbol_id: Option<SymbolId>,
    /// File identity for the changed span, when resolved.
    pub file_id: Option<FileId>,
    /// Classification label, such as `surface` or `body`.
    pub classification: String,
    /// Entity kind label of the affected symbol, when resolved.
    pub kind: Option<String>,
}

/// One impacted dependent with path rationale.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ChangeImpactEntry {
    /// Affected symbol identity.
    pub symbol_id: SymbolId,
    /// Entity kind label of the affected symbol.
    pub kind: String,
    /// Transitive distance from the change, 1 through 8.
    pub distance: u8,
    /// Confidence in the impact path, 0 through 1000.
    pub confidence: u16,
    /// Relation predicate labels forming the impact path.
    pub via: Vec<String>,
    /// Whether this dependent is a public surface.
    pub is_public: bool,
}

/// One grouped set of impacted dependents for a resolved change.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ChangeImpactGroup {
    /// Index of the originating resolved change.
    pub source_index: u16,
    /// Ranked dependents in deterministic order.
    pub dependents: Vec<ChangeImpactEntry>,
}

/// One test candidate relevant to the change.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ChangeImpactTest {
    /// Stable test identity.
    pub test_id: String,
    /// Relevance score, 0 through 1000.
    pub relevance: u16,
    /// Source-free rationale codes in deterministic order.
    pub why: Vec<String>,
    /// Estimated execution cost in milliseconds, when available.
    pub estimated_cost_ms: Option<u32>,
}

/// Aggregate risk summary for a change-impact result.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ChangeImpactRiskSummary {
    /// Aggregate risk level label, such as `low` or `high`.
    pub level: String,
    /// Source-free reason codes in deterministic order.
    pub reasons: Vec<String>,
    /// Coverage status label, such as `unknown`.
    pub coverage: String,
    /// Whether public surface was changed.
    pub breaking_surface: bool,
    /// Total transitive fanout count.
    pub fanout: u32,
    /// Whether dynamic or reflection-based relations create blind spots.
    pub dynamic_blind_spots: bool,
}

/// Bounded change impact for one generation and explicit change set.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ChangeImpact {
    /// Checked query correlation.
    pub context: QueryContext,
    /// Resolved changes from the input change set.
    pub resolved_changes: Vec<ChangeImpactResolvedChange>,
    /// Ranked impact groups, one per resolved change.
    pub impacted: Vec<ChangeImpactGroup>,
    /// Cross-boundary service impacts.
    pub service_impacts: Vec<ChangeImpactServiceImpact>,
    /// Test candidates when requested.
    pub tests: Vec<ChangeImpactTest>,
    /// Aggregate risk summary.
    pub risk_summary: ChangeImpactRiskSummary,
    /// Authoritative execution-completeness diagnostics.
    pub execution_completeness: ResultCompleteness,
}

/// One cross-boundary service impact.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ChangeImpactServiceImpact {
    /// Stable source-free target label.
    pub target: String,
    /// Stable cross-boundary effect label.
    pub kind: String,
    /// Fixed-point confidence from 0 through 1000.
    pub confidence: u16,
    /// Stable source-free rationale.
    pub reason: String,
}

/// Additional bounded selectors and filters for `tests.select`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestsSelectFilters {
    /// Repository-relative path seeds.
    pub seed_paths: Vec<String>,
    /// Build-target identity seeds.
    pub seed_build_targets: Vec<String>,
    /// Framework filters.
    pub frameworks: Vec<String>,
    /// Maximum estimated aggregate execution time.
    pub max_total_ms: Option<u32>,
    /// Maximum slow candidates.
    pub max_slow_tests: Option<u16>,
    /// Working-tree selector label for change-derived seeds.
    pub change_working_tree: Option<String>,
    /// Explicit Git revision range for change-derived seeds.
    pub change_revision_range: Option<String>,
}

/// Additional bounded selectors and policies for `change.impact`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeImpactOptions {
    /// Working-tree selector label.
    pub working_tree: Option<String>,
    /// Explicit Git revision range.
    pub revision_range: Option<String>,
    /// Repository-relative impact scope.
    pub scope_paths: Vec<String>,
    /// Package impact scope.
    pub scope_packages: Vec<String>,
    /// Service impact scope.
    pub scope_services: Vec<String>,
    /// Stable relation-policy label.
    pub relation_policy: String,
    /// Whether bounded historical signals should be included.
    pub include_history: bool,
}

impl Default for ChangeImpactOptions {
    fn default() -> Self {
        Self {
            working_tree: None,
            revision_range: None,
            scope_paths: Vec::new(),
            scope_packages: Vec::new(),
            scope_services: Vec::new(),
            relation_policy: "standard".to_owned(),
            include_history: true,
        }
    }
}

/// One ordered step in a change plan.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PlanChangeStep {
    /// One-based step ordinal.
    pub step: u8,
    /// Source-free action description.
    pub action: String,
    /// Target symbol identities for this step.
    pub targets: Vec<SymbolId>,
    /// Step ordinals this step depends on.
    pub depends_on: Vec<u8>,
    /// Source-free risk codes for this step.
    pub risks: Vec<String>,
    /// Source-free verification hint, when one applies.
    pub verification: Option<String>,
}

/// Compact impact and ownership summary for a change plan.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PlanChangeImpactSummary {
    /// Total affected symbol count.
    pub affected_symbols: u32,
    /// Total affected file count.
    pub affected_files: u32,
    /// Aggregate risk level label, such as `low` or `high`.
    pub risk_level: String,
    /// Whether public surface is affected.
    pub touches_public_surface: bool,
}

/// One open decision that cannot be safely inferred.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PlanChangeDecision {
    /// Source-free question identifier.
    pub question: String,
    /// Recommended default choice.
    pub recommended_default: String,
}

/// Ready follow-up context-pack arguments for a change plan.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PlanChangeContextPack {
    /// Symbol identities to include in the context pack.
    pub symbols: Vec<SymbolId>,
    /// File identities to include in the context pack.
    pub files: Vec<FileId>,
}

/// Bounded ordered change plan for one generation and target set.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PlanChange {
    /// Checked query correlation.
    pub context: QueryContext,
    /// Ordered plan steps.
    pub plan: Vec<PlanChangeStep>,
    /// Compact impact and ownership summary.
    pub affected_scope: PlanChangeImpactSummary,
    /// Ranked verification test plan.
    pub test_plan: Vec<ChangeImpactTest>,
    /// Open decisions requiring user input.
    pub open_decisions: Vec<PlanChangeDecision>,
    /// Ready follow-up context-pack arguments.
    pub context_pack_request: PlanChangeContextPack,
    /// Authoritative execution-completeness diagnostics.
    pub execution_completeness: ResultCompleteness,
}

/// Existing or hypothetical change facts carried into `plan.change`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanChangeContext {
    /// Working-tree selector (`staged`, `unstaged`, or `all`).
    pub working_tree: Option<String>,
    /// Explicit Git revision range.
    pub revision_range: Option<String>,
    /// Explicit changed symbols.
    pub symbol_ids: Vec<SymbolId>,
    /// Explicit changed repository-relative paths.
    pub paths: Vec<String>,
}

/// Resolved state pair for a history comparison.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct HistoryMatchedStates {
    /// Resolved base generation.
    pub base_generation: GenerationId,
    /// Resolved head generation.
    pub head_generation: GenerationId,
    /// Coverage label of the comparison, such as `complete` or `bounded`.
    pub coverage: String,
}

/// One semantic change between two revisions.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct HistorySemanticChange {
    /// Semantic change kind label, such as `added` or `removed`.
    pub kind: String,
    /// Affected symbol identity.
    pub symbol_id: SymbolId,
    /// Entity kind label of the affected symbol.
    pub entity_kind: String,
    /// Whether this change is a breaking candidate.
    pub breaking_candidate: bool,
    /// Significance rank, 0 through 1000.
    pub significance: u16,
}

/// Aggregate architecture delta between two revisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct HistoryArchitectureDelta {
    /// Number of new cross-service edges; always zero in this slice.
    pub new_cross_service_edges: u32,
    /// Number of removed cross-service edges; always zero in this slice.
    pub removed_cross_service_edges: u32,
    /// Number of new component boundaries; always zero in this slice.
    pub new_boundaries: u32,
    /// Number of removed component boundaries; always zero in this slice.
    pub removed_boundaries: u32,
}

/// One breaking-change candidate with consumer evidence.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct HistoryBreakingCandidate {
    /// Affected symbol identity.
    pub symbol_id: SymbolId,
    /// Number of known consumers in the base generation.
    pub consumer_count: u32,
    /// Whether the symbol is part of a public API surface.
    pub is_public_surface: bool,
    /// Source-free reason code.
    pub reason: String,
}

/// One lineage match between base and head entities.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct HistoryLineageMatch {
    /// Base symbol identity.
    pub base_symbol_id: SymbolId,
    /// Head symbol identity.
    pub head_symbol_id: SymbolId,
    /// Match confidence, 0 through 1000.
    pub confidence: u16,
    /// Whether this is a rename rather than identity preservation.
    pub is_rename: bool,
}

/// Bounded semantic comparison between two revisions or generations.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct HistoryCompare {
    /// Checked query correlation.
    pub context: QueryContext,
    /// Resolved state pair.
    pub matched_states: HistoryMatchedStates,
    /// Semantic changes in significance order.
    pub changes: Vec<HistorySemanticChange>,
    /// Aggregate architecture delta.
    pub architecture_delta: HistoryArchitectureDelta,
    /// Breaking-change candidates in significance order.
    pub breaking_candidates: Vec<HistoryBreakingCandidate>,
    /// Entity lineage matches in deterministic identity order.
    pub lineage: Vec<HistoryLineageMatch>,
    /// Authoritative execution-completeness diagnostics.
    pub execution_completeness: ResultCompleteness,
}

/// Revision selector accepted by `history.compare`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryRevisionSelector {
    /// An immutable retained generation.
    Generation(GenerationId),
    /// A bounded Git ref expression.
    Git(String),
}

/// Combined structural scope accepted by `history.compare`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HistoryCompareScope {
    /// Repository-relative path prefixes.
    pub paths: Vec<String>,
    /// Package identities or names.
    pub packages: Vec<String>,
    /// Service identities or names.
    pub services: Vec<String>,
    /// Stable symbol roots.
    pub symbols: Vec<SymbolId>,
}

/// One typed column definition in an advanced query result schema.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AdvancedColumn {
    /// Stable column name.
    pub name: String,
    /// Column type label, such as `symbol_id`, `text`, or `path`.
    pub column_type: String,
}

/// Operators, estimates, and applied limits for an advanced query plan.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AdvancedPlan {
    /// Estimated total cost units for the query plan.
    pub estimated_cost: u64,
    /// Ordered operator names in the physical plan.
    pub operators: Vec<String>,
    /// Applied limit descriptions.
    pub applied_limits: Vec<String>,
}

/// Bounded advanced query result over a safe typed AST.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct AdvancedQuery {
    /// Checked query correlation.
    pub context: QueryContext,
    /// Stable typed column definitions for the result rows.
    pub columns: Vec<AdvancedColumn>,
    /// Typed result rows as JSON objects keyed by column name.
    pub rows: Vec<serde_json::Value>,
    /// Operators, estimates, and applied limits when explain was requested.
    pub plan: Option<AdvancedPlan>,
    /// Completeness label: `complete`, `paged`, `truncated`, or `unsupported`.
    pub completeness: String,
    /// Offset of the next deterministic page when more rows remain.
    pub next_page_offset: Option<u64>,
    /// Authoritative execution-completeness diagnostics.
    pub execution_completeness: ResultCompleteness,
}

/// Validated total deadline budget for one asynchronous daemon request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestTimeout(Duration);

impl RequestTimeout {
    /// Smallest caller-level asynchronous request budget.
    pub const MINIMUM: Duration = Duration::from_millis(10);
    /// Largest caller-level asynchronous request budget.
    pub const MAXIMUM: Duration = Duration::from_secs(30);

    /// Validates a caller-level request budget.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidRequestTimeout`] when `duration` is outside
    /// the inclusive 10 millisecond through 30 second protocol range.
    pub fn new(duration: Duration) -> Result<Self, ClientError> {
        if !(Self::MINIMUM..=Self::MAXIMUM).contains(&duration)
            || u32::try_from(duration.as_millis()).is_err()
        {
            return Err(ClientError::InvalidRequestTimeout);
        }
        Ok(Self(duration))
    }

    /// Returns the validated relative request budget.
    #[must_use]
    pub const fn duration(self) -> Duration {
        self.0
    }
}

impl TryFrom<Duration> for RequestTimeout {
    type Error = ClientError;

    fn try_from(duration: Duration) -> Result<Self, Self::Error> {
        Self::new(duration)
    }
}

/// Complete values used to construct a validated daemon effective budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveBudgetLimits {
    /// Maximum logical rows inspected or materialized.
    pub rows: u64,
    /// Maximum typed edges inspected or traversed.
    pub edges: u64,
    /// Maximum records returned.
    pub results: u64,
    /// Maximum raw source bytes returned.
    pub source_bytes: u64,
    /// Maximum serialized JSON bytes returned.
    pub json_bytes: u64,
    /// Maximum conservative estimated tokens returned.
    pub estimated_tokens: u64,
    /// Maximum variable bytes owned by the response.
    pub memory_bytes: u64,
    /// Maximum monotonic execution duration.
    pub duration: Duration,
    /// Optional maximum traversal depth.
    pub depth: Option<u64>,
    /// Optional maximum returned path count.
    pub paths: Option<u64>,
}

/// A complete client-reduced resource budget accepted by daemon protocol 1.8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveBudget(EffectiveBudgetLimits, Option<bool>);

impl EffectiveBudget {
    /// Largest execution duration accepted by the daemon budget protocol.
    pub const MAXIMUM_DURATION: Duration =
        Duration::from_micros(MAX_FIRST_SLICE_BUDGET_DURATION_MICROS);

    /// Validates a complete set of resource ceilings against transport maxima.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidEffectiveBudget`] when any required
    /// ceiling is zero or exceeds the daemon protocol hard maximum, an optional
    /// traversal ceiling is invalid, or the duration cannot be represented.
    pub fn new(limits: EffectiveBudgetLimits) -> Result<Self, ClientError> {
        let duration_micros = u64::try_from(limits.duration.as_micros())
            .map_err(|_| ClientError::InvalidEffectiveBudget)?;
        for (value, maximum) in [
            (limits.rows, MAX_FIRST_SLICE_BUDGET_ROWS),
            (limits.edges, MAX_FIRST_SLICE_BUDGET_EDGES),
            (limits.results, MAX_FIRST_SLICE_BUDGET_RESULTS),
            (limits.source_bytes, MAX_FIRST_SLICE_BUDGET_SOURCE_BYTES),
            (limits.json_bytes, MAX_FIRST_SLICE_BUDGET_JSON_BYTES),
            (
                limits.estimated_tokens,
                MAX_FIRST_SLICE_BUDGET_ESTIMATED_TOKENS,
            ),
            (limits.memory_bytes, MAX_FIRST_SLICE_BUDGET_MEMORY_BYTES),
            (duration_micros, MAX_FIRST_SLICE_BUDGET_DURATION_MICROS),
        ] {
            if value == 0 || value > maximum {
                return Err(ClientError::InvalidEffectiveBudget);
            }
        }
        if limits
            .depth
            .is_some_and(|depth| depth == 0 || depth > MAX_FIRST_SLICE_BUDGET_DEPTH)
            || limits
                .paths
                .is_some_and(|paths| paths == 0 || paths > MAX_FIRST_SLICE_BUDGET_PATHS)
        {
            return Err(ClientError::InvalidEffectiveBudget);
        }
        Ok(Self(limits, None))
    }

    /// Returns the complete validated resource ceilings.
    #[must_use]
    pub const fn limits(self) -> EffectiveBudgetLimits {
        self.0
    }

    /// Preserves whether a source verification duration was explicitly requested.
    ///
    /// Absence retains legacy deadline behavior. `false` is meaningful only for
    /// source operations; other operations keep their ordinary duration limits.
    #[must_use]
    pub const fn with_source_verification_duration_explicit(mut self, explicit: bool) -> Self {
        self.1 = Some(explicit);
        self
    }

    /// Returns source duration provenance, absent for legacy explicit budgets.
    #[must_use]
    pub const fn source_verification_duration_explicit(self) -> Option<bool> {
        self.1
    }
}

/// Transport options for one synchronous or asynchronous daemon request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RequestOptions {
    timeout: Option<RequestTimeout>,
    effective_budget: Option<EffectiveBudget>,
}

impl RequestOptions {
    /// Creates options with the ordinary default transport deadline.
    /// Negotiated source operations omit that implicit deadline on protocol
    /// 1.28 and newer; older peers retain their legacy default behavior.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            timeout: None,
            effective_budget: None,
        }
    }

    /// Uses an explicit total transport deadline.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: RequestTimeout) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Sends a complete client-reduced effective budget.
    #[must_use]
    pub const fn with_effective_budget(mut self, budget: EffectiveBudget) -> Self {
        self.effective_budget = Some(budget);
        self
    }

    /// Returns the configured transport timeout, when explicitly selected.
    #[must_use]
    pub const fn timeout(self) -> Option<RequestTimeout> {
        self.timeout
    }

    /// Returns the configured effective budget, when present.
    #[must_use]
    pub const fn effective_budget(self) -> Option<EffectiveBudget> {
        self.effective_budget
    }
}

/// Policy for resolving a daemon control client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectPolicy {
    /// Connect only when a validated ready daemon already exists.
    ExistingOnly,
    /// Coordinate startup when no validated daemon is ready.
    StartIfMissing,
}

/// Owned Windows child launched without inheriting ambient standard handles.
#[cfg(windows)]
#[derive(Debug)]
pub struct DetachedProcess {
    child: ChildProcess,
}

/// Failure while launching or querying a detached Windows process.
#[cfg(windows)]
#[derive(Debug, thiserror::Error)]
#[error("detached process operation failed")]
pub struct DetachedProcessError(#[source] ProcessError);

#[cfg(windows)]
impl DetachedProcess {
    /// Returns the exit status when the exact child has terminated.
    ///
    /// # Errors
    ///
    /// Returns an error when the operating-system process handle cannot be queried.
    pub fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>, DetachedProcessError> {
        self.child.try_wait().map_err(DetachedProcessError)
    }
}

/// Launches a Windows child with all standard streams connected to the null device.
///
/// The explicit process facade prevents unrelated inheritable handles from the
/// invoking package manager or shell from keeping their pipelines open.
///
/// # Errors
///
/// Returns an error when command validation or operating-system process creation fails.
#[cfg(windows)]
pub fn spawn_detached_null_stdio_process(
    executable: &std::path::Path,
    arguments: &[&str],
) -> Result<DetachedProcess, DetachedProcessError> {
    spawn_detached_null_stdio_process_in(executable, arguments, None)
}

/// Launches a Windows child with null standard streams and an explicit working directory.
///
/// # Errors
///
/// Returns an error when command validation or operating-system process creation fails.
#[cfg(windows)]
pub fn spawn_detached_null_stdio_process_in(
    executable: &std::path::Path,
    arguments: &[&str],
    current_directory: Option<&std::path::Path>,
) -> Result<DetachedProcess, DetachedProcessError> {
    let mut command = ProcessCommand::new(executable)
        .stdin(StdioMode::Null)
        .stdout(StdioMode::Null)
        .stderr(StdioMode::Null);
    if let Some(current_directory) = current_directory {
        command = command.current_dir(current_directory);
    }
    for argument in arguments {
        command = command.arg(argument);
    }
    command
        .spawn()
        .map(|child| DetachedProcess { child })
        .map_err(DetachedProcessError)
}

/// One negotiated daemon control client.
#[derive(Debug)]
pub struct Client {
    endpoint: Endpoint,
    instance_nonce: [u8; 16],
    client_instance_id: [u8; 16],
    codec: FrameCodec,
    next_request_id: AtomicU64,
}

#[derive(Debug)]
struct CoordinatedDaemonProcess {
    child: ChildProcess,
    containment: Option<KillOnCloseJob>,
    startup_signal: Option<mpsc::Receiver<io::Result<CoordinatedStartupSignal>>>,
    cleanup_on_drop: bool,
}

impl CoordinatedDaemonProcess {
    #[cfg(not(windows))]
    fn uncontained(child: ChildProcess) -> Self {
        Self {
            child,
            containment: None,
            startup_signal: None,
            cleanup_on_drop: true,
        }
    }

    fn id(&self) -> u32 {
        self.child.id()
    }

    fn take_stdin(&mut self) -> Option<rootlight_sandbox::ChildStdin> {
        self.child.take_stdin()
    }

    fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>, ProcessError> {
        self.child.try_wait()
    }

    fn capture_startup_signal(&mut self) -> Result<(), ClientError> {
        let mut stdout = self
            .child
            .take_stdout()
            .ok_or(ClientError::DaemonLaunchFailed)?;
        let (sender, receiver) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("rootlight-startup-signal".to_owned())
            .spawn(move || {
                let signal = read_coordinated_startup_signal(&mut stdout);
                let _ = sender.send(signal);
            })
            .map_err(ClientError::LaunchIo)?;
        self.startup_signal = Some(receiver);
        Ok(())
    }

    fn poll_startup_signal(&mut self) -> Result<Option<CoordinatedStartupSignal>, ClientError> {
        let Some(receiver) = self.startup_signal.as_ref() else {
            return Ok(None);
        };
        match receiver.try_recv() {
            Ok(signal) => {
                self.startup_signal = None;
                signal.map(Some).map_err(ClientError::LaunchIo)
            }
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => {
                self.startup_signal = None;
                Err(ClientError::LaunchIo(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "coordinated startup signal pipe disconnected",
                )))
            }
        }
    }

    fn startup_signal_pending(&self) -> bool {
        self.startup_signal.is_some()
    }

    fn handoff(mut self) -> Result<(), ClientError> {
        if let Some(containment) = self.containment.take() {
            containment
                .handoff(&self.child)
                .map_err(launch_process_error)?;
        }
        self.cleanup_on_drop = false;
        Ok(())
    }
}

impl Drop for CoordinatedDaemonProcess {
    fn drop(&mut self) {
        if !self.cleanup_on_drop || self.containment.is_some() {
            return;
        }
        // Platforms without native kill-on-close containment still own the
        // exact child handle. Reap it on every non-handoff path so ordinary
        // errors and unwinds cannot detach a supervised daemon.
        for attempt in 0..START_CHILD_CLEANUP_ATTEMPTS {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            let _ = self.child.terminate();
            if attempt.saturating_add(1) < START_CHILD_CLEANUP_ATTEMPTS {
                std::thread::sleep(START_POLL_INTERVAL);
            }
        }
    }
}

/// Exact contained process ownership retained by a lifecycle startup winner.
#[derive(Debug)]
pub struct OwnedDaemon {
    paths: RuntimePaths,
    identity: ReadyDaemonIdentity,
    child: Option<CoordinatedDaemonProcess>,
}

impl OwnedDaemon {
    /// Requests supervised shutdown and reaps the exact retained child.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when discovery no longer identifies the retained
    /// child, shutdown IO fails, or bounded graceful exit requires forced cleanup.
    pub fn shutdown(mut self) -> Result<(), ClientError> {
        let child = self.child.as_mut().ok_or(ClientError::DaemonLaunchFailed)?;
        let discovery = self.paths.discover().map_err(ClientError::Runtime)?;
        let observed = ReadyDaemonIdentity::from_discovery(&discovery);
        if observed != self.identity || child.id() != self.identity.pid {
            self.terminate_owned();
            return Err(ClientError::DaemonLaunchFailed);
        }
        let mut stdin = child.take_stdin().ok_or(ClientError::DaemonLaunchFailed)?;
        stdin
            .write_all(b"shutdown\n")
            .map_err(ClientError::LaunchIo)?;
        stdin.flush().map_err(ClientError::LaunchIo)?;
        drop(stdin);
        let deadline = Instant::now()
            .checked_add(COORDINATED_SHUTDOWN_TIMEOUT)
            .ok_or(ClientError::InvalidRequestTimeout)?;
        loop {
            if let Some(status) = child.try_wait().map_err(launch_process_error)? {
                self.child = None;
                return if status.success() {
                    Ok(())
                } else {
                    Err(ClientError::DaemonLaunchFailed)
                };
            }
            if Instant::now() >= deadline {
                self.terminate_owned();
                return Err(ClientError::DaemonLaunchCleanupTimedOut);
            }
            std::thread::sleep(START_POLL_INTERVAL);
        }
    }

    fn terminate_owned(&mut self) {
        if let Some(child) = self.child.take() {
            terminate_startup_process(child);
        }
    }
}

impl Drop for OwnedDaemon {
    fn drop(&mut self) {
        self.terminate_owned();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartupOwnership {
    Detached,
    Retained,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartupReadiness {
    RequireReady,
    AllowRecovering,
}

#[derive(Debug)]
struct StartupConnection {
    client: Client,
    owned: Option<OwnedDaemon>,
}

impl Client {
    /// Resolves a validated daemon, optionally coordinating sibling startup.
    ///
    /// A validated existing daemon that is restoring durable generations is
    /// returned immediately so callers can observe typed recovery responses.
    /// A daemon started by this call still crosses the coordinated readiness
    /// barrier before it is returned. After that exact child announces active
    /// generation restoration, readiness has no elapsed ceiling; child exit,
    /// invalid startup signals, and failed authenticated probes still fail startup.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for runtime validation, discovery, launch-lock,
    /// sibling-spawn, timeout, negotiation, or readiness failures.
    pub fn connect_or_start(
        paths: &RuntimePaths,
        client_instance_id: [u8; 16],
        policy: ConnectPolicy,
    ) -> Result<Self, ClientError> {
        Self::connect_or_start_with_ownership(
            paths,
            client_instance_id,
            policy,
            StartupOwnership::Detached,
            StartupReadiness::RequireReady,
        )
        .map(|connection| connection.client)
    }

    /// Resolves a daemon for recovery-safe control-plane observation.
    ///
    /// Unlike [`Self::connect_or_start`], a daemon started by this call may be
    /// returned after its authenticated endpoint is available but while durable
    /// generations are still restoring. Callers must use the returned client
    /// only for operations whose contract is valid during recovery, such as
    /// health, quick diagnostics, and support-bundle collection.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for runtime validation, discovery, launch-lock,
    /// sibling-spawn, timeout, negotiation, or authenticated startup failures.
    pub fn connect_or_start_observing_recovery(
        paths: &RuntimePaths,
        client_instance_id: [u8; 16],
        policy: ConnectPolicy,
    ) -> Result<Self, ClientError> {
        Self::connect_or_start_with_ownership(
            paths,
            client_instance_id,
            policy,
            StartupOwnership::Detached,
            StartupReadiness::AllowRecovering,
        )
        .map(|connection| connection.client)
    }

    /// Resolves a daemon while retaining exact ownership when this call starts it.
    ///
    /// The optional [`OwnedDaemon`] is returned only to the winning startup caller.
    /// It is intended for lifecycle harnesses that must stop and reap the exact
    /// daemon they launched without signaling a discovery PID.
    /// An existing daemon that is restoring durable generations is returned
    /// without ownership so callers can observe typed recovery responses.
    /// Announced restoration uses the readiness contract of [`Self::connect_or_start`].
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for runtime validation, discovery, launch-lock,
    /// sibling-spawn, timeout, negotiation, or readiness failures.
    pub fn connect_or_start_owned(
        paths: &RuntimePaths,
        client_instance_id: [u8; 16],
        policy: ConnectPolicy,
    ) -> Result<(Self, Option<OwnedDaemon>), ClientError> {
        Self::connect_or_start_with_ownership(
            paths,
            client_instance_id,
            policy,
            StartupOwnership::Retained,
            StartupReadiness::RequireReady,
        )
        .map(|connection| (connection.client, connection.owned))
    }

    fn connect_or_start_with_ownership(
        paths: &RuntimePaths,
        client_instance_id: [u8; 16],
        policy: ConnectPolicy,
        ownership: StartupOwnership,
        readiness: StartupReadiness,
    ) -> Result<StartupConnection, ClientError> {
        match paths.client_directories_absent() {
            Ok(true) => {
                return match policy {
                    ConnectPolicy::ExistingOnly => Err(ClientError::DaemonUnavailable),
                    ConnectPolicy::StartIfMissing => {
                        paths.prepare_owner().map_err(ClientError::Runtime)?;
                        coordinate_start(paths, client_instance_id, ownership, readiness)
                    }
                };
            }
            Ok(false) => {}
            Err(rootlight_runtime::RuntimeError::OwnerSetupIncomplete) => match policy {
                ConnectPolicy::ExistingOnly => return Err(ClientError::DaemonUnavailable),
                ConnectPolicy::StartIfMissing => {
                    paths.complete_owner_setup().map_err(ClientError::Runtime)?;
                }
            },
            Err(error) => return Err(ClientError::Runtime(error)),
        }
        let probe = match probe_ready_client(paths, client_instance_id) {
            Ok(probe) => probe,
            Err(ClientError::Runtime(error))
                if policy == ConnectPolicy::StartIfMissing
                    && windows_policy_startup_retry(&error) =>
            {
                return coordinate_start(paths, client_instance_id, ownership, readiness);
            }
            Err(error) => return Err(error),
        };
        match probe {
            ProbeOutcome::Ready(ready) => {
                return Ok(StartupConnection {
                    client: ready.client,
                    owned: None,
                });
            }
            ProbeOutcome::Recovering(recovering) => {
                return Ok(StartupConnection {
                    client: recovering.client,
                    owned: None,
                });
            }
            ProbeOutcome::Unavailable if policy == ConnectPolicy::ExistingOnly => {
                return Err(ClientError::DaemonUnavailable);
            }
            ProbeOutcome::Unavailable => {}
        }
        coordinate_start(paths, client_instance_id, ownership, readiness)
    }

    /// Creates a client bound to one discovered daemon and validated client-declared identity.
    #[must_use]
    pub fn new(endpoint: Endpoint, instance_nonce: [u8; 16], client_instance_id: [u8; 16]) -> Self {
        // Keep this infallible constructor bounded even if its static tuning ever
        // drifts outside `FrameCodec`'s validated limits.
        let codec =
            FrameCodec::new(rootlight_ipc::MAX_FRAME_BYTES, REQUEST_IO_TIMEOUT).unwrap_or_default();
        Self {
            endpoint,
            instance_nonce,
            client_instance_id,
            codec,
            next_request_id: AtomicU64::new(1),
        }
    }

    /// Checks daemon negotiation without issuing a control request.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for transport, nonce, protocol, or public daemon errors.
    pub fn negotiate(&self) -> Result<(), ClientError> {
        let mut stream = connect(&self.endpoint)?;
        write_client_hello(
            self.codec,
            &mut stream,
            &client_hello(self.instance_nonce, self.client_instance_id),
        )?;
        let hello = read_server_hello(self.codec, &mut stream)?;
        validate_server_hello(&hello, self.instance_nonce).map(|_| ())
    }

    /// Reads daemon health.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for negotiation, transport, pairing, or response errors.
    pub fn health(&self) -> Result<Health, ClientError> {
        let (response, selected_protocol_minor) = self.request_with_protocol(
            daemon::request_envelope::Request::Health(daemon::HealthRequest {}),
        )?;
        match response {
            daemon::response_envelope::Response::Health(health) => {
                parse_health(health, selected_protocol_minor)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Reads daemon health without blocking the calling async executor.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid timeout, negotiation, transport,
    /// pairing, or response errors.
    pub async fn health_async(&self, timeout: RequestTimeout) -> Result<Health, ClientError> {
        let (response, selected_protocol_minor) = self
            .request_async_with_protocol(
                daemon::request_envelope::Request::Health(daemon::HealthRequest {}),
                timeout,
            )
            .await?;
        match response {
            daemon::response_envelope::Response::Health(health) => {
                parse_health(health, selected_protocol_minor)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Runs bounded source-free quick diagnostics.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for unavailable protocol support or malformed results.
    pub fn diagnostics_quick(&self) -> Result<DiagnosticsQuick, ClientError> {
        let (response, selected_protocol_minor) = self.request_with_protocol(
            daemon::request_envelope::Request::DiagnosticsQuick(daemon::DiagnosticsQuickRequest {}),
        )?;
        match response {
            daemon::response_envelope::Response::DiagnosticsQuick(response) => {
                parse_diagnostics_quick_for_minor(response, selected_protocol_minor)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Runs bounded source-free quick diagnostics asynchronously.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid timeout, unavailable protocol
    /// support, transport failure, or malformed results.
    pub async fn diagnostics_quick_async(
        &self,
        timeout: RequestTimeout,
    ) -> Result<DiagnosticsQuick, ClientError> {
        let (response, selected_protocol_minor) = self
            .request_async_with_protocol(
                daemon::request_envelope::Request::DiagnosticsQuick(
                    daemon::DiagnosticsQuickRequest {},
                ),
                timeout,
            )
            .await?;
        match response {
            daemon::response_envelope::Response::DiagnosticsQuick(response) => {
                parse_diagnostics_quick_for_minor(response, selected_protocol_minor)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Runs bounded repository, recovery, coverage, storage, adapter, and watcher diagnostics.
    ///
    /// The report is composed only from validated typed daemon responses and
    /// privacy-checked support inventory. It never includes source, paths,
    /// symbols, queries, or free-form diagnostic text.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when any underlying bounded snapshot is
    /// unavailable, malformed, uncorrelated, or fails privacy validation.
    pub fn diagnostics_full(
        &self,
        repository: RepositoryId,
    ) -> Result<DiagnosticsReport, ClientError> {
        let health = self.health()?;
        let quick = self.diagnostics_quick()?;
        let status = self.repository_status_with_options(
            RepositoryStatusRequest::new(repository, GenerationSelector::Active)
                .with_coverage_detail(RepositoryStatusCoverageDetail::Language)
                .with_operations(true),
        )?;
        let support = self.support_bundle_for_repository(repository)?;
        build_full_diagnostics(repository, &health, quick, &status, &support)
    }

    /// Runs bounded repository-scoped storage diagnostics.
    ///
    /// When `scrub` is true, every retained generation checksum observation
    /// for the repository must be verified; an unknown sample is degraded and
    /// a mismatch fails the aggregate.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for an unavailable repository, malformed
    /// diagnostic response, or invalid support-bundle privacy evidence.
    pub fn diagnostics_storage(
        &self,
        repository: RepositoryId,
        scrub: bool,
    ) -> Result<DiagnosticsReport, ClientError> {
        let health = self.health()?;
        let quick = self.diagnostics_quick()?;
        let status = self.repository_status(repository, GenerationSelector::Active)?;
        let support = self.support_bundle_for_repository(repository)?;
        build_storage_diagnostics(
            repository,
            scrub,
            health.generation_status,
            quick,
            &status,
            &support,
        )
    }

    /// Runs bounded diagnostics for one normalized language adapter.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidDiagnosticsScope`] when `language` is
    /// empty, oversized, or not a source-free ASCII label, and returns other
    /// [`ClientError`] variants for unavailable or malformed daemon evidence.
    pub fn diagnostics_adapter(&self, language: &str) -> Result<DiagnosticsReport, ClientError> {
        let language = normalize_diagnostic_language(language)?;
        let health = self.health()?;
        let support = self.support_bundle()?;
        build_adapter_diagnostics(language, &health, &support)
    }

    /// Audits private endpoint ownership and the daemon's default-deny network policy.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when daemon health is unavailable or malformed.
    pub fn diagnostics_network_audit(&self) -> Result<DiagnosticsReport, ClientError> {
        Ok(build_network_diagnostics(&self.health()?))
    }

    /// Builds one bounded source-free support archive.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for unavailable protocol support, malformed bounds,
    /// a digest mismatch, or a response that claims to contain source.
    pub fn support_bundle(&self) -> Result<SupportBundle, ClientError> {
        let (response, selected_protocol_minor) =
            self.request_with_protocol(daemon::request_envelope::Request::SupportBundle(
                daemon::SupportBundleRequest { repository: None },
            ))?;
        match response {
            daemon::response_envelope::Response::SupportBundle(response) => {
                parse_support_bundle(response, selected_protocol_minor)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Builds a bounded source-free support archive scoped to one repository.
    ///
    /// Global daemon, runtime, configuration, and catalog-policy context
    /// remains in the archive. Repository, generation, retained-generation
    /// bytes, and terminal-operation evidence contains only the selected
    /// repository.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for an unavailable repository or protocol
    /// support, malformed bounds, digest mismatch, or failed privacy validation.
    pub fn support_bundle_for_repository(
        &self,
        repository: RepositoryId,
    ) -> Result<SupportBundle, ClientError> {
        let (response, selected_protocol_minor) = self.request_with_protocol(
            daemon::request_envelope::Request::SupportBundle(daemon::SupportBundleRequest {
                repository: Some(repository_to_wire(repository)),
            }),
        )?;
        match response {
            daemon::response_envelope::Response::SupportBundle(response) => {
                let bundle = parse_support_bundle(response, selected_protocol_minor)?;
                validate_scoped_support_bundle(&bundle, repository)?;
                Ok(bundle)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Builds one bounded source-free support archive asynchronously.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid timeout, unavailable protocol
    /// support, transport failure, malformed bounds, a digest mismatch, or a
    /// response that claims to contain source.
    pub async fn support_bundle_async(
        &self,
        timeout: RequestTimeout,
    ) -> Result<SupportBundle, ClientError> {
        let (response, selected_protocol_minor) = self
            .request_async_with_protocol(
                daemon::request_envelope::Request::SupportBundle(daemon::SupportBundleRequest {
                    repository: None,
                }),
                timeout,
            )
            .await?;
        match response {
            daemon::response_envelope::Response::SupportBundle(response) => {
                parse_support_bundle(response, selected_protocol_minor)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Submits one durable operation for bounded admission.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for a reused identifier or invalid daemon response.
    pub fn operation_submit(&self, operation: OperationId) -> Result<OperationStatus, ClientError> {
        self.operation_submit_with_timeout(operation, None)
    }

    /// Submits one durable operation with an optional execution deadline.
    ///
    /// The absolute deadline is derived once before transport so a retry with the
    /// same request remains identical at the durable journal boundary.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for a reused identifier, invalid timeout, or invalid daemon response.
    pub fn operation_submit_with_timeout(
        &self,
        operation: OperationId,
        timeout: Option<Duration>,
    ) -> Result<OperationStatus, ClientError> {
        let deadline_unix_ms = timeout.map(operation_deadline).transpose()?;
        self.operation_submit_detached(operation, deadline_unix_ms)
    }

    /// Submits detached work with an explicit retry-stable absolute deadline.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for a zero deadline, reused identifier, or invalid response.
    pub fn operation_submit_detached(
        &self,
        operation: OperationId,
        deadline_unix_ms: Option<u64>,
    ) -> Result<OperationStatus, ClientError> {
        let request = operation_submit_request(operation, true, deadline_unix_ms, None)?;
        self.submit_operation_request(request)
    }

    /// Submits work attached to this validated client-declared identity lease.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for zero timing values, reused identifiers, or invalid responses.
    pub fn operation_submit_attached(
        &self,
        operation: OperationId,
        deadline_unix_ms: Option<u64>,
        lease_expires_unix_ms: u64,
    ) -> Result<OperationStatus, ClientError> {
        let request = operation_submit_request(
            operation,
            false,
            deadline_unix_ms,
            Some(lease_expires_unix_ms),
        )?;
        self.submit_operation_request(request)
    }

    /// Legacy compatibility stub for the unsupported P1 lease-renewal operation.
    ///
    /// This method never contacts the daemon. A nonzero expiry deterministically
    /// returns an `UnsupportedCapability` public error.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidOperationLease`] for a zero expiry and
    /// [`ClientError::Public`] with `UnsupportedCapability` otherwise.
    pub fn operation_renew_lease(
        &self,
        operation: OperationId,
        lease_expires_unix_ms: u64,
    ) -> Result<OperationStatus, ClientError> {
        if lease_expires_unix_ms == 0 {
            return Err(ClientError::InvalidOperationLease);
        }
        let error = lease_renewal_unsupported(operation)?;
        Err(ClientError::Public(Box::new(error)))
    }

    fn submit_operation_request(
        &self,
        request: daemon::OperationSubmitRequest,
    ) -> Result<OperationStatus, ClientError> {
        let operation = parse_operation(request.operation.clone())?;
        let (response, selected_protocol_minor) = self
            .request_with_protocol(daemon::request_envelope::Request::OperationSubmit(request))?;
        match response {
            daemon::response_envelope::Response::OperationSubmit(response) => {
                parse_expected_operation_status_for_minor(
                    response.operation,
                    operation,
                    selected_protocol_minor,
                )
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Reads one durable operation status.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid or error responses.
    pub fn operation_status(&self, operation: OperationId) -> Result<OperationStatus, ClientError> {
        let (response, selected_protocol_minor) = self.request_with_protocol(
            daemon::request_envelope::Request::OperationStatus(daemon::OperationStatusRequest {
                operation: Some(operation_to_wire(operation)),
            }),
        )?;
        match response {
            daemon::response_envelope::Response::OperationStatus(response) => {
                parse_expected_operation_status_for_minor(
                    response.operation,
                    operation,
                    selected_protocol_minor,
                )
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Requests cooperative cancellation and returns acknowledgement plus state.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid or error responses.
    pub fn operation_cancel(
        &self,
        operation: OperationId,
    ) -> Result<(bool, OperationStatus), ClientError> {
        let (response, selected_protocol_minor) = self.request_with_protocol(
            daemon::request_envelope::Request::OperationCancel(daemon::OperationCancelRequest {
                operation: Some(operation_to_wire(operation)),
            }),
        )?;
        match response {
            daemon::response_envelope::Response::OperationCancel(response) => Ok((
                response.accepted,
                parse_expected_operation_status_for_minor(
                    response.operation,
                    operation,
                    selected_protocol_minor,
                )?,
            )),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Indexes one bounded repository root and publishes one immutable generation.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid request bounds, unavailable protocol
    /// support, transport failure, or a malformed or uncorrelated response.
    pub fn repository_index(
        &self,
        root: &str,
        operation: OperationId,
        detached: bool,
    ) -> Result<RepositoryIndex, ClientError> {
        self.repository_index_with_mode(root, operation, detached, RepositoryIndexMode::Structural)
    }

    /// Indexes one repository using the requested analysis strength.
    ///
    /// # Errors
    ///
    /// Returns the same failures as [`Self::repository_index`].
    pub fn repository_index_with_mode(
        &self,
        root: &str,
        operation: OperationId,
        detached: bool,
        mode: RepositoryIndexMode,
    ) -> Result<RepositoryIndex, ClientError> {
        let (response, selected_protocol_minor) = self.request_with_protocol(
            build_repository_index_request(root, operation, detached, mode)?,
        )?;
        match response {
            daemon::response_envelope::Response::RepositoryIndex(response) => {
                parse_repository_index_for_minor(response, operation, selected_protocol_minor)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously indexes one bounded repository root within a total request budget.
    ///
    /// Dropping the returned future closes its one-request stream, allowing the
    /// daemon to cancel work attached to that connection.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid request bounds, unavailable protocol
    /// support, transport failure, timeout, or a malformed or uncorrelated response.
    pub async fn repository_index_async(
        &self,
        root: &str,
        operation: OperationId,
        detached: bool,
        timeout: RequestTimeout,
    ) -> Result<RepositoryIndex, ClientError> {
        self.repository_index_async_with_mode(
            root,
            operation,
            detached,
            RepositoryIndexMode::Structural,
            timeout,
        )
        .await
    }

    /// Asynchronously indexes one repository using the requested analysis strength.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns the same failures as [`Self::repository_index_async`].
    pub async fn repository_index_async_with_mode(
        &self,
        root: &str,
        operation: OperationId,
        detached: bool,
        mode: RepositoryIndexMode,
        timeout: RequestTimeout,
    ) -> Result<RepositoryIndex, ClientError> {
        let (response, selected_protocol_minor) = self
            .request_async_with_protocol(
                build_repository_index_request(root, operation, detached, mode)?,
                timeout,
            )
            .await?;
        match response {
            daemon::response_envelope::Response::RepositoryIndex(response) => {
                parse_repository_index_for_minor(response, operation, selected_protocol_minor)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Reads or cooperatively cancels one repository-index operation.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid wait bounds, unavailable protocol
    /// support, transport failure, or a malformed or uncorrelated response.
    pub fn repository_operation_status(
        &self,
        operation: OperationId,
        action: RepositoryOperationAction,
        wait_ms: Option<u32>,
        after_revision: Option<u64>,
    ) -> Result<RepositoryOperationStatus, ClientError> {
        let request =
            build_repository_operation_status_request(operation, action, wait_ms, after_revision)?;
        let (response, selected_protocol_minor) = self.request_with_protocol_and_options(
            request,
            operation_status_request_options(wait_ms)?,
        )?;
        match response {
            daemon::response_envelope::Response::RepositoryOperationStatus(response) => {
                parse_repository_operation_status_for_minor(
                    response,
                    operation,
                    selected_protocol_minor,
                )
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously reads or cancels one repository-index operation.
    ///
    /// Dropping the returned future closes its one-request stream. The independent
    /// `wait_ms` long-poll bound remains part of the daemon request, while `timeout`
    /// bounds the complete client exchange.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid wait bounds, unavailable protocol
    /// support, transport failure, timeout, or a malformed or uncorrelated response.
    pub async fn repository_operation_status_async(
        &self,
        operation: OperationId,
        action: RepositoryOperationAction,
        wait_ms: Option<u32>,
        after_revision: Option<u64>,
        timeout: RequestTimeout,
    ) -> Result<RepositoryOperationStatus, ClientError> {
        let (response, selected_protocol_minor) = self
            .request_repository_operation_status_async(
                operation,
                action,
                wait_ms,
                after_revision,
                timeout,
            )
            .await?;
        parse_repository_operation_status_for_minor(response, operation, selected_protocol_minor)
    }

    /// Reads an attached index status and its exact committed publication receipt.
    ///
    /// Running operations and peers negotiated below the completion minor may
    /// omit the receipt. A successful modern operation requires a receipt for
    /// the expected repository, carried alongside its exact published generation.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid wait bounds, transport failure, timeout,
    /// uncorrelated status, or an unavailable completion receipt.
    pub async fn repository_index_operation_status_async(
        &self,
        operation: OperationId,
        expected_repository: RepositoryId,
        wait_ms: Option<u32>,
        after_revision: Option<u64>,
        timeout: RequestTimeout,
    ) -> Result<(RepositoryOperationStatus, Option<RepositoryIndexCompletion>), ClientError> {
        let (response, selected_protocol_minor) = self
            .request_repository_operation_status_async(
                operation,
                RepositoryOperationAction::Get,
                wait_ms,
                after_revision,
                timeout,
            )
            .await?;
        let (status, completion) = parse_repository_operation_status_with_completion_for_minor(
            response,
            operation,
            selected_protocol_minor,
        )?;
        if status.operation.kind != OperationKind::RepositoryIndex
            || completion
                .as_ref()
                .is_some_and(|completion| completion.repository != expected_repository)
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        if selected_protocol_minor >= rootlight_protocol::INDEX_COMPLETION_SUMMARY_PROTOCOL_MINOR
            && status.operation.state == OperationState::Succeeded
            && completion.is_none()
        {
            let error = PublicError::builder(
                ErrorCode::NotFound,
                "repository index completion receipt is unavailable",
            )
            .operation(operation)
            .next_action(NextAction::InspectOperation)
            .build()
            .unwrap_or_else(|_| unreachable!("closed public error is statically bounded"));
            return Err(ClientError::Public(Box::new(error)));
        }
        Ok((status, completion))
    }

    async fn request_repository_operation_status_async(
        &self,
        operation: OperationId,
        action: RepositoryOperationAction,
        wait_ms: Option<u32>,
        after_revision: Option<u64>,
        timeout: RequestTimeout,
    ) -> Result<(daemon::RepositoryOperationStatusResponse, u32), ClientError> {
        let (response, selected_protocol_minor) = self
            .request_async_with_protocol(
                build_repository_operation_status_request(
                    operation,
                    action,
                    wait_ms,
                    after_revision,
                )?,
                timeout,
            )
            .await?;
        match response {
            daemon::response_envelope::Response::RepositoryOperationStatus(response) => {
                Ok((response, selected_protocol_minor))
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Executes one bounded generation-pinned lexical lookup.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid query bounds, unavailable protocol
    /// support, transport failure, or a malformed or uncorrelated response.
    pub fn code_locate(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        query: &str,
        mode: LocateMode,
        maximum_results: u32,
        page_offset: u64,
    ) -> Result<CodeLocate, ClientError> {
        self.code_locate_with_options(
            repository,
            generation,
            query,
            mode,
            maximum_results,
            page_offset,
            RequestOptions::new(),
        )
    }

    /// Executes one bounded generation-pinned lexical lookup with explicit
    /// transport options.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid query or budget bounds, unavailable
    /// protocol support, transport failure, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded lookup or transport dimension"
    )]
    pub fn code_locate_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        query: &str,
        mode: LocateMode,
        maximum_results: u32,
        page_offset: u64,
        options: RequestOptions,
    ) -> Result<CodeLocate, ClientError> {
        let (response, minor) = self.request_with_protocol_and_options(
            build_code_locate_request(
                repository,
                generation,
                query,
                mode,
                &[],
                &[],
                maximum_results,
                page_offset,
            )?,
            options,
        )?;
        match response {
            daemon::response_envelope::Response::CodeLocate(response) => {
                parse_code_locate_for_minor(
                    response,
                    repository,
                    generation,
                    maximum_results,
                    page_offset,
                    minor,
                )
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously executes one bounded generation-pinned lexical lookup.
    ///
    /// Dropping the returned future closes its one-request stream, allowing the
    /// daemon to cancel the attached lookup.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid query bounds, unavailable protocol
    /// support, transport failure, timeout, or a malformed or uncorrelated response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded asynchronous lookup dimension"
    )]
    pub async fn code_locate_async(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        query: &str,
        mode: LocateMode,
        maximum_results: u32,
        page_offset: u64,
        timeout: RequestTimeout,
    ) -> Result<CodeLocate, ClientError> {
        self.code_locate_async_with_options(
            repository,
            generation,
            query,
            mode,
            maximum_results,
            page_offset,
            RequestOptions::new().with_timeout(timeout),
        )
        .await
    }

    /// Asynchronously executes one bounded lexical lookup with explicit
    /// transport options.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid query or budget bounds, unavailable
    /// protocol support, transport failure, timeout, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded asynchronous lookup or transport dimension"
    )]
    pub async fn code_locate_async_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        query: &str,
        mode: LocateMode,
        maximum_results: u32,
        page_offset: u64,
        options: RequestOptions,
    ) -> Result<CodeLocate, ClientError> {
        let (response, minor) = self
            .request_async_with_options_and_protocol(
                build_code_locate_request(
                    repository,
                    generation,
                    query,
                    mode,
                    &[],
                    &[],
                    maximum_results,
                    page_offset,
                )?,
                options,
            )
            .await?;
        match response {
            daemon::response_envelope::Response::CodeLocate(response) => {
                parse_code_locate_for_minor(
                    response,
                    repository,
                    generation,
                    maximum_results,
                    page_offset,
                    minor,
                )
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously executes one bounded lexical lookup over a language union.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for an invalid language filter, query or budget
    /// bounds, unavailable protocol support, transport failure, timeout, or a
    /// malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded asynchronous lookup or transport dimension"
    )]
    pub async fn code_locate_async_with_languages_and_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        query: &str,
        mode: LocateMode,
        languages: &[String],
        maximum_results: u32,
        page_offset: u64,
        options: RequestOptions,
    ) -> Result<CodeLocate, ClientError> {
        self.code_locate_async_with_filters_and_options(
            repository,
            generation,
            query,
            mode,
            languages,
            &[],
            maximum_results,
            page_offset,
            options,
        )
        .await
    }

    /// Asynchronously executes one bounded lexical lookup over language and path unions.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for an invalid language or path filter, query or
    /// budget bounds, unavailable protocol support, transport failure, timeout,
    /// or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded asynchronous lookup or transport dimension"
    )]
    pub async fn code_locate_async_with_filters_and_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        query: &str,
        mode: LocateMode,
        languages: &[String],
        path_prefixes: &[String],
        maximum_results: u32,
        page_offset: u64,
        options: RequestOptions,
    ) -> Result<CodeLocate, ClientError> {
        self.code_locate_async_with_entity_filters_and_options(
            repository,
            generation,
            query,
            mode,
            languages,
            path_prefixes,
            None,
            maximum_results,
            page_offset,
            options,
        )
        .await
    }

    /// Locates generation-pinned entities using canonical raw kind, language, and path unions.
    ///
    /// `None` leaves kinds unrestricted; an empty explicit union matches none.
    /// Explicit kinds require protocol 1.18 and are never sent to an older daemon.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid filters, unavailable protocol support,
    /// transport failure, timeout, or an invalid response.
    #[expect(
        clippy::too_many_arguments,
        reason = "bounded filters extend the existing asynchronous lookup contract"
    )]
    pub async fn code_locate_async_with_entity_filters_and_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        query: &str,
        mode: LocateMode,
        languages: &[String],
        path_prefixes: &[String],
        kinds: Option<&[String]>,
        maximum_results: u32,
        page_offset: u64,
        options: RequestOptions,
    ) -> Result<CodeLocate, ClientError> {
        let (response, minor) = self
            .request_async_with_options_and_protocol(
                build_code_locate_request_with_kinds(
                    repository,
                    generation,
                    query,
                    mode,
                    languages,
                    path_prefixes,
                    kinds,
                    maximum_results,
                    page_offset,
                )?,
                options,
            )
            .await?;
        match response {
            daemon::response_envelope::Response::CodeLocate(response) => {
                let response = parse_code_locate_for_minor(
                    response,
                    repository,
                    generation,
                    maximum_results,
                    page_offset,
                    minor,
                )?;
                if kinds.is_some_and(|kinds| {
                    response
                        .hits
                        .iter()
                        .any(|hit| kinds.binary_search(&hit.kind).is_err())
                        || (kinds.is_empty() && response.matched_candidates != 0)
                }) {
                    return Err(ClientError::InvalidResponseCorrelation);
                }
                Ok(response)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Explains a bounded set of generation-pinned symbols.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid symbol bounds, unavailable protocol
    /// support, transport failure, or a malformed or uncorrelated response.
    pub fn symbol_explain(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        symbols: &[SymbolId],
    ) -> Result<SymbolExplain, ClientError> {
        self.symbol_explain_with_options(repository, generation, symbols, RequestOptions::new())
    }

    /// Explains a bounded set of symbols with explicit transport options.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid symbol or budget bounds, unavailable
    /// protocol support, transport failure, or a malformed response.
    pub fn symbol_explain_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        symbols: &[SymbolId],
        options: RequestOptions,
    ) -> Result<SymbolExplain, ClientError> {
        match self.request_with_options(
            build_symbol_explain_request(
                repository,
                generation,
                symbols,
                &SymbolExplainProjection::default(),
            )?,
            options,
        )? {
            daemon::response_envelope::Response::SymbolExplain(response) => parse_symbol_explain(
                response,
                repository,
                generation,
                symbols,
                DEFAULT_SYMBOL_RELATION_SAMPLE_LIMIT,
            ),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously explains a bounded set of generation-pinned symbols.
    ///
    /// Dropping the returned future closes its one-request stream, allowing the
    /// daemon to cancel the attached explanation.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid symbol bounds, unavailable protocol
    /// support, transport failure, timeout, or a malformed or uncorrelated response.
    pub async fn symbol_explain_async(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        symbols: &[SymbolId],
        timeout: RequestTimeout,
    ) -> Result<SymbolExplain, ClientError> {
        self.symbol_explain_async_with_options(
            repository,
            generation,
            symbols,
            RequestOptions::new().with_timeout(timeout),
        )
        .await
    }

    /// Asynchronously explains symbols with explicit transport options.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid symbol or budget bounds, unavailable
    /// protocol support, transport failure, timeout, or a malformed response.
    pub async fn symbol_explain_async_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        symbols: &[SymbolId],
        options: RequestOptions,
    ) -> Result<SymbolExplain, ClientError> {
        self.symbol_explain_async_with_projection_and_options(
            repository,
            generation,
            symbols,
            &SymbolExplainProjection::default(),
            options,
        )
        .await
    }

    /// Asynchronously explains symbols with explicit presentation and transport options.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid projection or budget bounds,
    /// unavailable protocol support, transport failure, timeout, or a malformed
    /// response.
    pub async fn symbol_explain_async_with_projection_and_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        symbols: &[SymbolId],
        projection: &SymbolExplainProjection,
        options: RequestOptions,
    ) -> Result<SymbolExplain, ClientError> {
        match self
            .request_async_with_options(
                build_symbol_explain_request(repository, generation, symbols, projection)?,
                options,
            )
            .await?
        {
            daemon::response_envelope::Response::SymbolExplain(response) => parse_symbol_explain(
                response,
                repository,
                generation,
                symbols,
                projection
                    .relation_sample_limit
                    .unwrap_or(DEFAULT_SYMBOL_RELATION_SAMPLE_LIMIT),
            ),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Reads a bounded ordered set of immutable source selections.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid reference bounds or correlation,
    /// unavailable protocol support, transport failure, or a malformed response.
    pub fn source_read(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        references: &[SourceReference],
    ) -> Result<SourceRead, ClientError> {
        self.source_read_with_options(repository, generation, references, RequestOptions::new())
    }

    /// Reads immutable source selections with explicit transport options.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid reference or budget bounds,
    /// unavailable protocol support, transport failure, or a malformed response.
    pub fn source_read_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        references: &[SourceReference],
        options: RequestOptions,
    ) -> Result<SourceRead, ClientError> {
        let (response, minor) = self.request_with_protocol_and_options(
            build_source_read_request(
                repository,
                generation,
                references,
                SourceReadOptions::new(),
            )?,
            options,
        )?;
        match response {
            daemon::response_envelope::Response::SourceRead(response) => {
                parse_source_read_for_minor(
                    response,
                    repository,
                    generation,
                    references,
                    SourceReadOptions::new(),
                    minor,
                )
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously reads a bounded ordered set of immutable source selections.
    ///
    /// Dropping the returned future closes its one-request stream, allowing the
    /// daemon to cancel the attached source read.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid reference bounds or correlation,
    /// unavailable protocol support, transport failure, timeout, or a malformed response.
    pub async fn source_read_async(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        references: &[SourceReference],
        timeout: RequestTimeout,
    ) -> Result<SourceRead, ClientError> {
        self.source_read_async_with_options(
            repository,
            generation,
            references,
            RequestOptions::new().with_timeout(timeout),
        )
        .await
    }

    /// Asynchronously reads immutable source selections with explicit transport
    /// options.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid reference or budget bounds,
    /// unavailable protocol support, transport failure, timeout, or a malformed
    /// response.
    pub async fn source_read_async_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        references: &[SourceReference],
        options: RequestOptions,
    ) -> Result<SourceRead, ClientError> {
        let (response, minor) = self
            .request_async_with_options_and_protocol(
                build_source_read_request(
                    repository,
                    generation,
                    references,
                    SourceReadOptions::new(),
                )?,
                options,
            )
            .await?;
        match response {
            daemon::response_envelope::Response::SourceRead(response) => {
                parse_source_read_for_minor(
                    response,
                    repository,
                    generation,
                    references,
                    SourceReadOptions::new(),
                    minor,
                )
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously reads source with explicit byte and presentation controls.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid references or controls, transport
    /// failure, or a malformed or uncorrelated response.
    pub async fn source_read_projected_async_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        references: &[SourceReference],
        projection: SourceReadOptions,
        options: RequestOptions,
    ) -> Result<SourceRead, ClientError> {
        let (response, minor) = self
            .request_async_with_options_and_protocol(
                build_source_read_request(repository, generation, references, projection)?,
                options,
            )
            .await?;
        match response {
            daemon::response_envelope::Response::SourceRead(response) => {
                parse_source_read_for_minor(
                    response, repository, generation, references, projection, minor,
                )
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Lists repositories known to this daemon process.
    ///
    /// The optional `max_results` bounds the returned list; the optional
    /// `query` is accepted for forward compatibility but repositories are
    /// opaque process-local identities, so it does not filter today.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid list bounds, unavailable protocol
    /// support, transport failure, or a malformed or uncorrelated response.
    pub fn repository_list(
        &self,
        max_results: Option<u32>,
        query: Option<&str>,
    ) -> Result<RepositoryList, ClientError> {
        match self.request(build_repository_list_request(max_results, query)?)? {
            daemon::response_envelope::Response::RepositoryList(response) => {
                parse_repository_list(response, max_results)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously lists repositories known to this daemon process.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid list bounds, unavailable protocol
    /// support, transport failure, timeout, or a malformed or uncorrelated
    /// response.
    pub async fn repository_list_async(
        &self,
        max_results: Option<u32>,
        query: Option<&str>,
        timeout: RequestTimeout,
    ) -> Result<RepositoryList, ClientError> {
        match self
            .request_async(build_repository_list_request(max_results, query)?, timeout)
            .await?
        {
            daemon::response_envelope::Response::RepositoryList(response) => {
                parse_repository_list(response, max_results)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Reads one bounded page from a daemon-owned repository catalog snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for unavailable protocol support, transport
    /// failure, or a malformed or uncorrelated catalog page.
    pub fn repository_catalog_page(
        &self,
        request: &RepositoryCatalogPageRequest,
    ) -> Result<RepositoryCatalogPage, ClientError> {
        match self.request(build_repository_catalog_page_request(request))? {
            daemon::response_envelope::Response::RepositoryCatalogPage(response) => {
                parse_repository_catalog_page(response, request)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously reads one bounded repository catalog page.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for unavailable protocol support, transport
    /// failure, timeout, or a malformed or uncorrelated catalog page.
    pub async fn repository_catalog_page_async(
        &self,
        request: &RepositoryCatalogPageRequest,
        timeout: RequestTimeout,
    ) -> Result<RepositoryCatalogPage, ClientError> {
        match self
            .request_async(build_repository_catalog_page_request(request), timeout)
            .await?
        {
            daemon::response_envelope::Response::RepositoryCatalogPage(response) => {
                parse_repository_catalog_page(response, request)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Changes the authoritative user-facing name of one repository.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] when the alias is invalid, protocol support is
    /// unavailable, transport fails, or the daemon rejects the mutation.
    pub fn rename_repository(
        &self,
        repository: RepositoryId,
        alias: &str,
    ) -> Result<(), ClientError> {
        let request = build_repository_rename_request(repository, alias)?;
        match self.request(request)? {
            daemon::response_envelope::Response::RepositoryCatalogMutation(response) => {
                parse_repository_catalog_mutation(response, repository, Some(alias), false)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously changes the authoritative user-facing repository name.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] under the same conditions as
    /// [`Self::rename_repository`], plus request timeout.
    pub async fn rename_repository_async(
        &self,
        repository: RepositoryId,
        alias: &str,
        timeout: RequestTimeout,
    ) -> Result<(), ClientError> {
        let request = build_repository_rename_request(repository, alias)?;
        match self.request_async(request, timeout).await? {
            daemon::response_envelope::Response::RepositoryCatalogMutation(response) => {
                parse_repository_catalog_mutation(response, repository, Some(alias), false)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Removes one repository's Rootlight-owned index and metadata.
    ///
    /// The source repository is not opened or changed.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for unavailable protocol support, transport
    /// failure, a busy repository, or a rejected mutation.
    pub fn delete_repository(&self, repository: RepositoryId) -> Result<(), ClientError> {
        match self.request(build_repository_delete_request(repository))? {
            daemon::response_envelope::Response::RepositoryCatalogMutation(response) => {
                parse_repository_catalog_mutation(response, repository, None, true)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously removes Rootlight-owned state for one repository.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] under the same conditions as
    /// [`Self::delete_repository`], plus request timeout.
    pub async fn delete_repository_async(
        &self,
        repository: RepositoryId,
        timeout: RequestTimeout,
    ) -> Result<(), ClientError> {
        match self
            .request_async(build_repository_delete_request(repository), timeout)
            .await?
        {
            daemon::response_envelope::Response::RepositoryCatalogMutation(response) => {
                parse_repository_catalog_mutation(response, repository, None, true)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Reads the active or exact generation status of one repository.
    ///
    /// The response separates the selector's resolved immutable generation
    /// from the repository generation that was active at resolution time.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for unavailable protocol support, transport
    /// failure, or a malformed or uncorrelated response.
    pub fn repository_status(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
    ) -> Result<RepositoryStatus, ClientError> {
        self.repository_status_with_options(RepositoryStatusRequest::new(repository, generation))
    }

    /// Reads repository status with supported coverage, operation, and freshness controls.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for unavailable protocol support, transport
    /// failure, or a malformed or uncorrelated response.
    pub fn repository_status_with_options(
        &self,
        request: RepositoryStatusRequest,
    ) -> Result<RepositoryStatus, ClientError> {
        let (response, selected_protocol_minor) =
            self.request_with_protocol(build_repository_status_request(request))?;
        match response {
            daemon::response_envelope::Response::RepositoryStatus(response) => {
                parse_repository_status(response, request, selected_protocol_minor)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously reads the active or exact generation status of one repository.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for unavailable protocol support, transport
    /// failure, timeout, or a malformed or uncorrelated response.
    pub async fn repository_status_async(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        timeout: RequestTimeout,
    ) -> Result<RepositoryStatus, ClientError> {
        self.repository_status_with_options_async(
            RepositoryStatusRequest::new(repository, generation),
            timeout,
        )
        .await
    }

    /// Asynchronously reads repository status with supported detail controls.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for unavailable protocol support, transport
    /// failure, timeout, or a malformed or uncorrelated response.
    pub async fn repository_status_with_options_async(
        &self,
        request: RepositoryStatusRequest,
        timeout: RequestTimeout,
    ) -> Result<RepositoryStatus, ClientError> {
        let (response, selected_protocol_minor) = self
            .request_async_with_protocol(build_repository_status_request(request), timeout)
            .await?;
        match response {
            daemon::response_envelope::Response::RepositoryStatus(response) => {
                parse_repository_status(response, request, selected_protocol_minor)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Expands bounded typed relation neighborhoods for stable symbols.
    ///
    /// The `relations` labels and optional `direction` label use the stable
    /// snake_case spellings shared with the daemon protocol. `min_confidence`
    /// floors edge confidence and `max_results` bounds returned edges.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid seed, relation, confidence, or
    /// result bounds, unavailable protocol support, transport failure, or a
    /// malformed or uncorrelated response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded relationships query dimension"
    )]
    pub fn symbol_relationships(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        seeds: &[SymbolId],
        relations: &[String],
        direction: Option<&str>,
        min_confidence: Option<u16>,
        max_results: Option<u16>,
        page_offset: u64,
    ) -> Result<SymbolRelationships, ClientError> {
        self.symbol_relationships_with_options(
            repository,
            generation,
            seeds,
            relations,
            direction,
            min_confidence,
            max_results,
            page_offset,
            RequestOptions::new(),
        )
    }

    /// Expands bounded relation neighborhoods with explicit transport options.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid query or budget bounds, unavailable
    /// protocol support, transport failure, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded relationships query or transport dimension"
    )]
    pub fn symbol_relationships_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        seeds: &[SymbolId],
        relations: &[String],
        direction: Option<&str>,
        min_confidence: Option<u16>,
        max_results: Option<u16>,
        page_offset: u64,
        options: RequestOptions,
    ) -> Result<SymbolRelationships, ClientError> {
        match self.request_with_options(
            build_symbol_relationships_request(
                repository,
                generation,
                seeds,
                relations,
                direction,
                min_confidence,
                max_results,
                page_offset,
            )?,
            options,
        )? {
            daemon::response_envelope::Response::SymbolRelationships(response) => {
                parse_symbol_relationships(
                    response,
                    repository,
                    generation,
                    seeds,
                    max_results,
                    page_offset,
                )
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously expands bounded typed relation neighborhoods for symbols.
    ///
    /// Dropping the returned future closes its one-request stream, allowing the
    /// daemon to cancel the attached expansion.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid seed, relation, confidence, or
    /// result bounds, unavailable protocol support, transport failure, timeout,
    /// or a malformed or uncorrelated response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded relationships query dimension"
    )]
    pub async fn symbol_relationships_async(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        seeds: &[SymbolId],
        relations: &[String],
        direction: Option<&str>,
        min_confidence: Option<u16>,
        max_results: Option<u16>,
        page_offset: u64,
        timeout: RequestTimeout,
    ) -> Result<SymbolRelationships, ClientError> {
        self.symbol_relationships_async_with_options(
            repository,
            generation,
            seeds,
            relations,
            direction,
            min_confidence,
            max_results,
            page_offset,
            RequestOptions::new().with_timeout(timeout),
        )
        .await
    }

    /// Asynchronously expands relation neighborhoods with explicit transport
    /// options.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid query or budget bounds, unavailable
    /// protocol support, transport failure, timeout, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded relationships query or transport dimension"
    )]
    pub async fn symbol_relationships_async_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        seeds: &[SymbolId],
        relations: &[String],
        direction: Option<&str>,
        min_confidence: Option<u16>,
        max_results: Option<u16>,
        page_offset: u64,
        options: RequestOptions,
    ) -> Result<SymbolRelationships, ClientError> {
        match self
            .request_async_with_options(
                build_symbol_relationships_request(
                    repository,
                    generation,
                    seeds,
                    relations,
                    direction,
                    min_confidence,
                    max_results,
                    page_offset,
                )?,
                options,
            )
            .await?
        {
            daemon::response_envelope::Response::SymbolRelationships(response) => {
                parse_symbol_relationships(
                    response,
                    repository,
                    generation,
                    seeds,
                    max_results,
                    page_offset,
                )
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Traces bounded directed paths between stable symbols.
    ///
    /// The `relations` labels and optional `direction` label use the stable
    /// snake_case spellings shared with the daemon protocol. `min_confidence`
    /// floors edge confidence, `max_depth` bounds traversal depth, and
    /// `max_paths` bounds independently returned paths.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid endpoint, relation, confidence,
    /// depth, or path bounds, unavailable protocol support, transport failure,
    /// or a malformed or uncorrelated response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded flow trace dimension"
    )]
    pub fn flow_trace(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        from: SymbolId,
        to: Option<SymbolId>,
        relations: &[String],
        direction: Option<&str>,
        max_depth: Option<u8>,
        max_paths: Option<u16>,
        min_confidence: Option<u16>,
    ) -> Result<FlowTrace, ClientError> {
        self.flow_trace_with_options(
            repository,
            generation,
            from,
            to,
            relations,
            direction,
            max_depth,
            max_paths,
            min_confidence,
            RequestOptions::new(),
        )
    }

    /// Traces bounded directed paths with explicit transport options.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid trace or budget bounds, unavailable
    /// protocol support, transport failure, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded flow trace or transport dimension"
    )]
    pub fn flow_trace_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        from: SymbolId,
        to: Option<SymbolId>,
        relations: &[String],
        direction: Option<&str>,
        max_depth: Option<u8>,
        max_paths: Option<u16>,
        min_confidence: Option<u16>,
        options: RequestOptions,
    ) -> Result<FlowTrace, ClientError> {
        match self.request_with_options(
            build_flow_trace_request(
                repository,
                generation,
                from,
                to,
                relations,
                direction,
                max_depth,
                max_paths,
                min_confidence,
                false,
            )?,
            options,
        )? {
            daemon::response_envelope::Response::FlowTrace(response) => {
                parse_flow_trace(response, repository, generation, from, to)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously traces bounded directed paths between stable symbols.
    ///
    /// Dropping the returned future closes its one-request stream, allowing the
    /// daemon to cancel the attached trace.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid endpoint, relation, confidence,
    /// depth, or path bounds, unavailable protocol support, transport failure,
    /// timeout, or a malformed or uncorrelated response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded flow trace dimension"
    )]
    pub async fn flow_trace_async(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        from: SymbolId,
        to: Option<SymbolId>,
        relations: &[String],
        direction: Option<&str>,
        max_depth: Option<u8>,
        max_paths: Option<u16>,
        min_confidence: Option<u16>,
        timeout: RequestTimeout,
    ) -> Result<FlowTrace, ClientError> {
        self.flow_trace_async_with_options(
            repository,
            generation,
            from,
            to,
            relations,
            direction,
            max_depth,
            max_paths,
            min_confidence,
            RequestOptions::new().with_timeout(timeout),
        )
        .await
    }

    /// Asynchronously traces bounded paths with explicit transport options.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid trace or budget bounds, unavailable
    /// protocol support, transport failure, timeout, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded flow trace or transport dimension"
    )]
    pub async fn flow_trace_async_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        from: SymbolId,
        to: Option<SymbolId>,
        relations: &[String],
        direction: Option<&str>,
        max_depth: Option<u8>,
        max_paths: Option<u16>,
        min_confidence: Option<u16>,
        options: RequestOptions,
    ) -> Result<FlowTrace, ClientError> {
        match self
            .request_async_with_options(
                build_flow_trace_request(
                    repository,
                    generation,
                    from,
                    to,
                    relations,
                    direction,
                    max_depth,
                    max_paths,
                    min_confidence,
                    false,
                )?,
                options,
            )
            .await?
        {
            daemon::response_envelope::Response::FlowTrace(response) => {
                parse_flow_trace(response, repository, generation, from, to)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously traces paths across active repository generations.
    ///
    /// Cross-repository stitching remains target-directed and evidence-backed;
    /// the daemon never expands an unbounded catalog-wide frontier.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid trace dimensions, unavailable
    /// evidence, transport failure, timeout, or malformed response data.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded cross-repository trace dimension"
    )]
    pub async fn flow_trace_async_with_options_cross_repository(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        from: SymbolId,
        to: Option<SymbolId>,
        relations: &[String],
        direction: Option<&str>,
        max_depth: Option<u8>,
        max_paths: Option<u16>,
        min_confidence: Option<u16>,
        cross_repository: bool,
        options: RequestOptions,
    ) -> Result<FlowTrace, ClientError> {
        match self
            .request_async_with_options(
                build_flow_trace_request(
                    repository,
                    generation,
                    from,
                    to,
                    relations,
                    direction,
                    max_depth,
                    max_paths,
                    min_confidence,
                    cross_repository,
                )?,
                options,
            )
            .await?
        {
            daemon::response_envelope::Response::FlowTrace(response) => {
                parse_flow_trace(response, repository, generation, from, to)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Detects bounded architecture cycles over a relation projection.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid endpoint, relation, component-size,
    /// or cycle bounds, unavailable protocol support, transport failure,
    /// timeout, or a malformed or uncorrelated response.
    pub fn architecture_cycles(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        relations: &[String],
        min_size: Option<u8>,
        max_cycles: Option<u16>,
        include_self_cycles: Option<bool>,
    ) -> Result<ArchitectureCycles, ClientError> {
        self.architecture_cycles_with_options(
            repository,
            generation,
            relations,
            min_size,
            max_cycles,
            include_self_cycles,
            RequestOptions::new(),
        )
    }

    /// Detects architecture cycles with explicit transport options.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid cycle or budget bounds, unavailable
    /// protocol support, transport failure, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded architecture cycles or transport dimension"
    )]
    pub fn architecture_cycles_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        relations: &[String],
        min_size: Option<u8>,
        max_cycles: Option<u16>,
        include_self_cycles: Option<bool>,
        options: RequestOptions,
    ) -> Result<ArchitectureCycles, ClientError> {
        self.architecture_cycles_with_contract_options(
            repository,
            generation,
            relations,
            min_size,
            max_cycles,
            include_self_cycles,
            &ArchitectureCyclesOptions::default(),
            options,
        )
    }

    /// Detects architecture cycles with complete projection and transport options.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid scope, projection, cycle, budget,
    /// transport, or response correlation.
    #[expect(
        clippy::too_many_arguments,
        reason = "the contract object groups scope, level, and ranking dimensions"
    )]
    pub fn architecture_cycles_with_contract_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        relations: &[String],
        min_size: Option<u8>,
        max_cycles: Option<u16>,
        include_self_cycles: Option<bool>,
        contract: &ArchitectureCyclesOptions,
        options: RequestOptions,
    ) -> Result<ArchitectureCycles, ClientError> {
        match self.request_with_options(
            build_architecture_cycles_request(
                repository,
                generation,
                relations,
                min_size,
                max_cycles,
                include_self_cycles,
                contract,
            )?,
            options,
        )? {
            daemon::response_envelope::Response::ArchitectureCycles(response) => {
                parse_architecture_cycles(response, repository, generation, relations, contract)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously detects bounded architecture cycles over a projection.
    ///
    /// Dropping the returned future closes its one-request stream, allowing the
    /// daemon to cancel the attached detection.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid endpoint, relation, component-size,
    /// or cycle bounds, unavailable protocol support, transport failure,
    /// timeout, or a malformed or uncorrelated response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded architecture cycles dimension"
    )]
    pub async fn architecture_cycles_async(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        relations: &[String],
        min_size: Option<u8>,
        max_cycles: Option<u16>,
        include_self_cycles: Option<bool>,
        timeout: RequestTimeout,
    ) -> Result<ArchitectureCycles, ClientError> {
        self.architecture_cycles_async_with_options(
            repository,
            generation,
            relations,
            min_size,
            max_cycles,
            include_self_cycles,
            RequestOptions::new().with_timeout(timeout),
        )
        .await
    }

    /// Asynchronously detects architecture cycles with explicit transport
    /// options.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid cycle or budget bounds, unavailable
    /// protocol support, transport failure, timeout, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded architecture cycles or transport dimension"
    )]
    pub async fn architecture_cycles_async_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        relations: &[String],
        min_size: Option<u8>,
        max_cycles: Option<u16>,
        include_self_cycles: Option<bool>,
        options: RequestOptions,
    ) -> Result<ArchitectureCycles, ClientError> {
        self.architecture_cycles_async_with_contract_options(
            repository,
            generation,
            relations,
            min_size,
            max_cycles,
            include_self_cycles,
            &ArchitectureCyclesOptions::default(),
            options,
        )
        .await
    }

    /// Asynchronously detects cycles with complete projection and transport options.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid scope, projection, cycle, budget,
    /// transport, or response correlation.
    #[expect(
        clippy::too_many_arguments,
        reason = "the contract object groups scope, level, and ranking dimensions"
    )]
    pub async fn architecture_cycles_async_with_contract_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        relations: &[String],
        min_size: Option<u8>,
        max_cycles: Option<u16>,
        include_self_cycles: Option<bool>,
        contract: &ArchitectureCyclesOptions,
        options: RequestOptions,
    ) -> Result<ArchitectureCycles, ClientError> {
        match self
            .request_async_with_options(
                build_architecture_cycles_request(
                    repository,
                    generation,
                    relations,
                    min_size,
                    max_cycles,
                    include_self_cycles,
                    contract,
                )?,
                options,
            )
            .await?
        {
            daemon::response_envelope::Response::ArchitectureCycles(response) => {
                parse_architecture_cycles(response, repository, generation, relations, contract)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Reports bounded static reachability observations over one generation.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid endpoint, policy, confidence, or
    /// candidate bounds, unavailable protocol support, transport failure,
    /// timeout, or a malformed or uncorrelated response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded code dead dimension"
    )]
    pub fn code_dead(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        entry_point_policy: Option<&str>,
        include_exported: Option<bool>,
        include_tests: Option<bool>,
        min_confidence: Option<u16>,
        max_candidates: Option<u16>,
    ) -> Result<CodeDead, ClientError> {
        self.code_dead_with_options(
            repository,
            generation,
            entry_point_policy,
            include_exported,
            include_tests,
            min_confidence,
            max_candidates,
            RequestOptions::new(),
        )
    }

    /// Reports static reachability observations with explicit transport options.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid query or budget bounds, unavailable
    /// protocol support, transport failure, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded code dead or transport dimension"
    )]
    pub fn code_dead_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        entry_point_policy: Option<&str>,
        include_exported: Option<bool>,
        include_tests: Option<bool>,
        min_confidence: Option<u16>,
        max_candidates: Option<u16>,
        options: RequestOptions,
    ) -> Result<CodeDead, ClientError> {
        self.code_dead_with_contract_options(
            repository,
            generation,
            entry_point_policy,
            include_exported,
            include_tests,
            min_confidence,
            max_candidates,
            &CodeDeadOptions::default(),
            options,
        )
    }

    /// Reports dead-code candidates with a typed scope and explicit entry roots.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid scope, entry model, bounds,
    /// transport, or response correlation.
    #[expect(
        clippy::too_many_arguments,
        reason = "the contract object groups scope and explicit entry roots"
    )]
    pub fn code_dead_with_contract_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        entry_point_policy: Option<&str>,
        include_exported: Option<bool>,
        include_tests: Option<bool>,
        min_confidence: Option<u16>,
        max_candidates: Option<u16>,
        contract: &CodeDeadOptions,
        options: RequestOptions,
    ) -> Result<CodeDead, ClientError> {
        match self.request_with_options(
            build_code_dead_request(
                repository,
                generation,
                entry_point_policy,
                include_exported,
                include_tests,
                min_confidence,
                max_candidates,
                contract,
            )?,
            options,
        )? {
            daemon::response_envelope::Response::CodeDead(response) => parse_code_dead(
                response,
                repository,
                generation,
                entry_point_policy.unwrap_or("standard"),
                contract,
            ),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously reports bounded static reachability observations.
    ///
    /// Dropping the returned future closes its one-request stream, allowing the
    /// daemon to cancel the attached detection.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid endpoint, policy, confidence, or
    /// candidate bounds, unavailable protocol support, transport failure,
    /// timeout, or a malformed or uncorrelated response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded code dead dimension"
    )]
    pub async fn code_dead_async(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        entry_point_policy: Option<&str>,
        include_exported: Option<bool>,
        include_tests: Option<bool>,
        min_confidence: Option<u16>,
        max_candidates: Option<u16>,
        timeout: RequestTimeout,
    ) -> Result<CodeDead, ClientError> {
        self.code_dead_async_with_options(
            repository,
            generation,
            entry_point_policy,
            include_exported,
            include_tests,
            min_confidence,
            max_candidates,
            RequestOptions::new().with_timeout(timeout),
        )
        .await
    }

    /// Asynchronously reports static reachability observations with explicit transport
    /// options.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid query or budget bounds, unavailable
    /// protocol support, transport failure, timeout, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded code dead or transport dimension"
    )]
    pub async fn code_dead_async_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        entry_point_policy: Option<&str>,
        include_exported: Option<bool>,
        include_tests: Option<bool>,
        min_confidence: Option<u16>,
        max_candidates: Option<u16>,
        options: RequestOptions,
    ) -> Result<CodeDead, ClientError> {
        self.code_dead_async_with_contract_options(
            repository,
            generation,
            entry_point_policy,
            include_exported,
            include_tests,
            min_confidence,
            max_candidates,
            &CodeDeadOptions::default(),
            options,
        )
        .await
    }

    /// Asynchronously reports candidates with a typed scope and explicit roots.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid scope, entry model, bounds,
    /// transport, or response correlation.
    #[expect(
        clippy::too_many_arguments,
        reason = "the contract object groups scope and explicit entry roots"
    )]
    pub async fn code_dead_async_with_contract_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        entry_point_policy: Option<&str>,
        include_exported: Option<bool>,
        include_tests: Option<bool>,
        min_confidence: Option<u16>,
        max_candidates: Option<u16>,
        contract: &CodeDeadOptions,
        options: RequestOptions,
    ) -> Result<CodeDead, ClientError> {
        match self
            .request_async_with_options(
                build_code_dead_request(
                    repository,
                    generation,
                    entry_point_policy,
                    include_exported,
                    include_tests,
                    min_confidence,
                    max_candidates,
                    contract,
                )?,
                options,
            )
            .await?
        {
            daemon::response_envelope::Response::CodeDead(response) => parse_code_dead(
                response,
                repository,
                generation,
                entry_point_policy.unwrap_or("standard"),
                contract,
            ),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Aggregates a bounded file-granularity architecture overview over one
    /// generation.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid endpoint, view, confidence, or
    /// component bounds, unavailable protocol support, transport failure,
    /// timeout, or a malformed or uncorrelated response.
    pub fn architecture_overview(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        views: &[String],
        max_components: Option<u16>,
        include_edges: Option<bool>,
        min_confidence: Option<u16>,
    ) -> Result<ArchitectureOverview, ClientError> {
        self.architecture_overview_with_options(
            repository,
            generation,
            views,
            max_components,
            include_edges,
            min_confidence,
            RequestOptions::new(),
        )
    }

    /// Aggregates an architecture overview with explicit transport options.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid query or budget bounds, unavailable
    /// protocol support, transport failure, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded architecture overview or transport dimension"
    )]
    pub fn architecture_overview_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        views: &[String],
        max_components: Option<u16>,
        include_edges: Option<bool>,
        min_confidence: Option<u16>,
        options: RequestOptions,
    ) -> Result<ArchitectureOverview, ClientError> {
        self.architecture_overview_with_contract_options(
            repository,
            generation,
            views,
            max_components,
            include_edges,
            min_confidence,
            &ArchitectureOverviewOptions::default(),
            options,
        )
    }

    /// Aggregates an architecture overview with complete scope and detail options.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid scope, detail, bounds, transport,
    /// or response correlation.
    #[expect(
        clippy::too_many_arguments,
        reason = "the contract object groups scope and detail dimensions"
    )]
    pub fn architecture_overview_with_contract_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        views: &[String],
        max_components: Option<u16>,
        include_edges: Option<bool>,
        min_confidence: Option<u16>,
        contract: &ArchitectureOverviewOptions,
        options: RequestOptions,
    ) -> Result<ArchitectureOverview, ClientError> {
        match self.request_with_options(
            build_architecture_overview_request(
                repository,
                generation,
                views,
                max_components,
                include_edges,
                min_confidence,
                contract,
            )?,
            options,
        )? {
            daemon::response_envelope::Response::ArchitectureOverview(response) => {
                parse_architecture_overview(response, repository, generation, views)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously aggregates a bounded file-granularity architecture
    /// overview over one generation.
    ///
    /// Dropping the returned future closes its one-request stream, allowing the
    /// daemon to cancel the attached aggregation.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid endpoint, view, confidence, or
    /// component bounds, unavailable protocol support, transport failure,
    /// timeout, or a malformed or uncorrelated response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded architecture overview dimension"
    )]
    pub async fn architecture_overview_async(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        views: &[String],
        max_components: Option<u16>,
        include_edges: Option<bool>,
        min_confidence: Option<u16>,
        timeout: RequestTimeout,
    ) -> Result<ArchitectureOverview, ClientError> {
        self.architecture_overview_async_with_options(
            repository,
            generation,
            views,
            max_components,
            include_edges,
            min_confidence,
            RequestOptions::new().with_timeout(timeout),
        )
        .await
    }

    /// Asynchronously aggregates an architecture overview with explicit
    /// transport options.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid query or budget bounds, unavailable
    /// protocol support, transport failure, timeout, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded architecture overview or transport dimension"
    )]
    pub async fn architecture_overview_async_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        views: &[String],
        max_components: Option<u16>,
        include_edges: Option<bool>,
        min_confidence: Option<u16>,
        options: RequestOptions,
    ) -> Result<ArchitectureOverview, ClientError> {
        self.architecture_overview_async_with_contract_options(
            repository,
            generation,
            views,
            max_components,
            include_edges,
            min_confidence,
            &ArchitectureOverviewOptions::default(),
            options,
        )
        .await
    }

    /// Asynchronously aggregates an overview with complete scope and detail options.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid scope, detail, bounds, transport,
    /// or response correlation.
    #[expect(
        clippy::too_many_arguments,
        reason = "the contract object groups scope and detail dimensions"
    )]
    pub async fn architecture_overview_async_with_contract_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        views: &[String],
        max_components: Option<u16>,
        include_edges: Option<bool>,
        min_confidence: Option<u16>,
        contract: &ArchitectureOverviewOptions,
        options: RequestOptions,
    ) -> Result<ArchitectureOverview, ClientError> {
        match self
            .request_async_with_options(
                build_architecture_overview_request(
                    repository,
                    generation,
                    views,
                    max_components,
                    include_edges,
                    min_confidence,
                    contract,
                )?,
                options,
            )
            .await?
        {
            daemon::response_envelope::Response::ArchitectureOverview(response) => {
                parse_architecture_overview(response, repository, generation, views)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Selects bounded relevant tests for a seed set over one generation.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid endpoint, seed, test-kind, or test
    /// bounds, unavailable protocol support, transport failure, timeout, or a
    /// malformed or uncorrelated response.
    pub fn tests_select(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        seeds: &[SymbolId],
        test_kinds: &[String],
        max_tests: Option<u16>,
        include_commands: Option<bool>,
    ) -> Result<TestsSelect, ClientError> {
        self.tests_select_with_options(
            repository,
            generation,
            seeds,
            test_kinds,
            max_tests,
            include_commands,
            RequestOptions::new(),
        )
    }

    /// Selects relevant tests with explicit transport options.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid query or budget bounds, unavailable
    /// protocol support, transport failure, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded tests select or transport dimension"
    )]
    pub fn tests_select_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        seeds: &[SymbolId],
        test_kinds: &[String],
        max_tests: Option<u16>,
        include_commands: Option<bool>,
        options: RequestOptions,
    ) -> Result<TestsSelect, ClientError> {
        match self.request_with_options(
            build_tests_select_request(
                repository,
                generation,
                seeds,
                test_kinds,
                max_tests,
                include_commands,
                &TestsSelectFilters::default(),
            )?,
            options,
        )? {
            daemon::response_envelope::Response::TestsSelect(response) => {
                parse_tests_select(response, repository, generation)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously selects bounded relevant tests for a seed set over one
    /// generation.
    ///
    /// Dropping the returned future closes its one-request stream, allowing the
    /// daemon to cancel the attached selection.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid endpoint, seed, test-kind, or test
    /// bounds, unavailable protocol support, transport failure, timeout, or a
    /// malformed or uncorrelated response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded tests select dimension"
    )]
    pub async fn tests_select_async(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        seeds: &[SymbolId],
        test_kinds: &[String],
        max_tests: Option<u16>,
        include_commands: Option<bool>,
        timeout: RequestTimeout,
    ) -> Result<TestsSelect, ClientError> {
        self.tests_select_async_with_options(
            repository,
            generation,
            seeds,
            test_kinds,
            max_tests,
            include_commands,
            RequestOptions::new().with_timeout(timeout),
        )
        .await
    }

    /// Asynchronously selects relevant tests with explicit transport options.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid query or budget bounds, unavailable
    /// protocol support, transport failure, timeout, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded tests select or transport dimension"
    )]
    pub async fn tests_select_async_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        seeds: &[SymbolId],
        test_kinds: &[String],
        max_tests: Option<u16>,
        include_commands: Option<bool>,
        options: RequestOptions,
    ) -> Result<TestsSelect, ClientError> {
        self.tests_select_async_with_filters_and_options(
            repository,
            generation,
            seeds,
            test_kinds,
            max_tests,
            include_commands,
            &TestsSelectFilters::default(),
            options,
        )
        .await
    }

    /// Asynchronously selects tests with every bounded selector and filter.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid selectors, filters, or budget
    /// bounds, unavailable protocol support, transport failure, timeout, or a
    /// malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded tests-select or transport dimension"
    )]
    pub async fn tests_select_async_with_filters_and_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        seeds: &[SymbolId],
        test_kinds: &[String],
        max_tests: Option<u16>,
        include_commands: Option<bool>,
        filters: &TestsSelectFilters,
        options: RequestOptions,
    ) -> Result<TestsSelect, ClientError> {
        match self
            .request_async_with_options(
                build_tests_select_request(
                    repository,
                    generation,
                    seeds,
                    test_kinds,
                    max_tests,
                    include_commands,
                    filters,
                )?,
                options,
            )
            .await?
        {
            daemon::response_envelope::Response::TestsSelect(response) => {
                parse_tests_select(response, repository, generation)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Maps bounded change impact for an explicit change set over one
    /// generation.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for an invalid endpoint, an empty or oversized
    /// change set, out-of-range depth, confidence, or dependent bounds,
    /// unavailable protocol support, transport failure, or a malformed or
    /// uncorrelated response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded change impact dimension"
    )]
    pub fn change_impact(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        changed_symbols: &[SymbolId],
        changed_paths: &[String],
        max_depth: Option<u8>,
        min_confidence: Option<u16>,
        include_tests: Option<bool>,
        max_dependents: Option<u16>,
    ) -> Result<ChangeImpact, ClientError> {
        self.change_impact_with_options(
            repository,
            generation,
            changed_symbols,
            changed_paths,
            max_depth,
            min_confidence,
            include_tests,
            max_dependents,
            RequestOptions::new(),
        )
    }

    /// Maps bounded change impact with explicit transport options.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid change or budget bounds, unavailable
    /// protocol support, transport failure, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded change impact or transport dimension"
    )]
    pub fn change_impact_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        changed_symbols: &[SymbolId],
        changed_paths: &[String],
        max_depth: Option<u8>,
        min_confidence: Option<u16>,
        include_tests: Option<bool>,
        max_dependents: Option<u16>,
        options: RequestOptions,
    ) -> Result<ChangeImpact, ClientError> {
        match self.request_with_options(
            build_change_impact_request(
                repository,
                generation,
                changed_symbols,
                changed_paths,
                max_depth,
                min_confidence,
                include_tests,
                max_dependents,
                &ChangeImpactOptions::default(),
            )?,
            options,
        )? {
            daemon::response_envelope::Response::ChangeImpact(response) => {
                parse_change_impact(response, repository, generation, false)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously maps bounded change impact for an explicit change set over
    /// one generation.
    ///
    /// Dropping the returned future closes its one-request stream, allowing the
    /// daemon to cancel the attached analysis.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for an invalid endpoint, an empty or oversized
    /// change set, out-of-range depth, confidence, or dependent bounds,
    /// unavailable protocol support, transport failure, timeout, or a malformed
    /// or uncorrelated response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded change impact dimension"
    )]
    pub async fn change_impact_async(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        changed_symbols: &[SymbolId],
        changed_paths: &[String],
        max_depth: Option<u8>,
        min_confidence: Option<u16>,
        include_tests: Option<bool>,
        max_dependents: Option<u16>,
        timeout: RequestTimeout,
    ) -> Result<ChangeImpact, ClientError> {
        self.change_impact_async_with_options(
            repository,
            generation,
            changed_symbols,
            changed_paths,
            max_depth,
            min_confidence,
            include_tests,
            max_dependents,
            RequestOptions::new().with_timeout(timeout),
        )
        .await
    }

    /// Asynchronously maps bounded change impact with explicit transport
    /// options.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid change or budget bounds, unavailable
    /// protocol support, transport failure, timeout, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded change impact or transport dimension"
    )]
    pub async fn change_impact_async_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        changed_symbols: &[SymbolId],
        changed_paths: &[String],
        max_depth: Option<u8>,
        min_confidence: Option<u16>,
        include_tests: Option<bool>,
        max_dependents: Option<u16>,
        options: RequestOptions,
    ) -> Result<ChangeImpact, ClientError> {
        self.change_impact_async_with_policy_and_options(
            repository,
            generation,
            changed_symbols,
            changed_paths,
            max_depth,
            min_confidence,
            include_tests,
            max_dependents,
            &ChangeImpactOptions::default(),
            options,
        )
        .await
    }

    /// Asynchronously maps change impact with every bounded selector and policy.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid selectors, scope, policy, or budget
    /// bounds, unavailable protocol support, transport failure, timeout, or a
    /// malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded change-impact or transport dimension"
    )]
    pub async fn change_impact_async_with_policy_and_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        changed_symbols: &[SymbolId],
        changed_paths: &[String],
        max_depth: Option<u8>,
        min_confidence: Option<u16>,
        include_tests: Option<bool>,
        max_dependents: Option<u16>,
        impact_options: &ChangeImpactOptions,
        options: RequestOptions,
    ) -> Result<ChangeImpact, ClientError> {
        match self
            .request_async_with_options(
                build_change_impact_request(
                    repository,
                    generation,
                    changed_symbols,
                    changed_paths,
                    max_depth,
                    min_confidence,
                    include_tests,
                    max_dependents,
                    impact_options,
                )?,
                options,
            )
            .await?
        {
            daemon::response_envelope::Response::ChangeImpact(response) => parse_change_impact(
                response,
                repository,
                generation,
                impact_options.include_history,
            ),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Builds a bounded ordered change plan for an explicit target set over one
    /// generation.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for an invalid endpoint, an empty or oversized
    /// target set, an invalid objective or objective text, an out-of-range step
    /// cap, unavailable protocol support, transport failure, or a malformed or
    /// uncorrelated response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded plan change dimension"
    )]
    pub fn plan_change(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        objective: &str,
        objective_text: &str,
        target_symbols: &[SymbolId],
        target_files: &[FileId],
        max_steps: Option<u8>,
    ) -> Result<PlanChange, ClientError> {
        self.plan_change_with_options(
            repository,
            generation,
            objective,
            objective_text,
            target_symbols,
            target_files,
            max_steps,
            RequestOptions::new(),
        )
    }

    /// Builds a bounded change plan with explicit transport options.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid plan or budget bounds, unavailable
    /// protocol support, transport failure, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded plan change or transport dimension"
    )]
    pub fn plan_change_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        objective: &str,
        objective_text: &str,
        target_symbols: &[SymbolId],
        target_files: &[FileId],
        max_steps: Option<u8>,
        options: RequestOptions,
    ) -> Result<PlanChange, ClientError> {
        match self.request_with_options(
            build_plan_change_request(
                repository,
                generation,
                objective,
                objective_text,
                target_symbols,
                target_files,
                max_steps,
            )?,
            options,
        )? {
            daemon::response_envelope::Response::PlanChange(response) => {
                parse_plan_change(response, repository, generation)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously builds a bounded ordered change plan for an explicit
    /// target set over one generation.
    ///
    /// Dropping the returned future closes its one-request stream, allowing the
    /// daemon to cancel the attached analysis.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for an invalid endpoint, an empty or oversized
    /// target set, an invalid objective or objective text, an out-of-range step
    /// cap, unavailable protocol support, transport failure, timeout, or a
    /// malformed or uncorrelated response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded plan change dimension"
    )]
    pub async fn plan_change_async(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        objective: &str,
        objective_text: &str,
        target_symbols: &[SymbolId],
        target_files: &[FileId],
        max_steps: Option<u8>,
        timeout: RequestTimeout,
    ) -> Result<PlanChange, ClientError> {
        self.plan_change_async_with_options(
            repository,
            generation,
            objective,
            objective_text,
            target_symbols,
            target_files,
            max_steps,
            RequestOptions::new().with_timeout(timeout),
        )
        .await
    }

    /// Asynchronously builds a bounded change plan with explicit transport
    /// options.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid plan or budget bounds, unavailable
    /// protocol support, transport failure, timeout, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded plan change or transport dimension"
    )]
    pub async fn plan_change_async_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        objective: &str,
        objective_text: &str,
        target_symbols: &[SymbolId],
        target_files: &[FileId],
        max_steps: Option<u8>,
        options: RequestOptions,
    ) -> Result<PlanChange, ClientError> {
        self.plan_change_async_with_context_and_options(
            repository,
            generation,
            objective,
            objective_text,
            target_symbols,
            target_files,
            &[],
            None,
            max_steps,
            options,
        )
        .await
    }

    /// Asynchronously builds a bounded plan with constraints and change context.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid bounded arguments, transport failure,
    /// or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "change context and constraints are independent bounded transport dimensions"
    )]
    pub async fn plan_change_async_with_context_and_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        objective: &str,
        objective_text: &str,
        target_symbols: &[SymbolId],
        target_files: &[FileId],
        constraints: &[String],
        change_context: Option<&PlanChangeContext>,
        max_steps: Option<u8>,
        options: RequestOptions,
    ) -> Result<PlanChange, ClientError> {
        match self
            .request_async_with_options(
                build_plan_change_request_with_context(
                    repository,
                    generation,
                    objective,
                    objective_text,
                    target_symbols,
                    target_files,
                    constraints,
                    change_context,
                    max_steps,
                )?,
                options,
            )
            .await?
        {
            daemon::response_envelope::Response::PlanChange(response) => {
                parse_plan_change(response, repository, generation)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Compares two explicit generations for bounded semantic changes.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for an invalid endpoint, an oversized change-kind
    /// filter, an out-of-range result cap, unavailable protocol support,
    /// transport failure, or a malformed or uncorrelated response.
    pub fn history_compare(
        &self,
        repository: RepositoryId,
        base: GenerationId,
        head: GenerationId,
        change_kinds: &[&str],
        max_results: Option<u16>,
    ) -> Result<HistoryCompare, ClientError> {
        self.history_compare_with_options(
            repository,
            base,
            head,
            change_kinds,
            max_results,
            RequestOptions::new(),
        )
    }

    /// Compares generations with explicit transport options.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid comparison or budget bounds,
    /// unavailable protocol support, transport failure, or a malformed response.
    pub fn history_compare_with_options(
        &self,
        repository: RepositoryId,
        base: GenerationId,
        head: GenerationId,
        change_kinds: &[&str],
        max_results: Option<u16>,
        options: RequestOptions,
    ) -> Result<HistoryCompare, ClientError> {
        match self.request_with_options(
            build_history_compare_request(repository, base, head, change_kinds, max_results)?,
            options,
        )? {
            daemon::response_envelope::Response::HistoryCompare(response) => {
                parse_history_compare(response, repository, Some(head))
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously compares two explicit generations for bounded semantic
    /// changes.
    ///
    /// Dropping the returned future closes its one-request stream, allowing the
    /// daemon to cancel the attached analysis.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for an invalid endpoint, an oversized change-kind
    /// filter, an out-of-range result cap, unavailable protocol support,
    /// transport failure, timeout, or a malformed or uncorrelated response.
    pub async fn history_compare_async(
        &self,
        repository: RepositoryId,
        base: GenerationId,
        head: GenerationId,
        change_kinds: &[&str],
        max_results: Option<u16>,
        timeout: RequestTimeout,
    ) -> Result<HistoryCompare, ClientError> {
        self.history_compare_async_with_options(
            repository,
            base,
            head,
            change_kinds,
            max_results,
            RequestOptions::new().with_timeout(timeout),
        )
        .await
    }

    /// Asynchronously compares generations with explicit transport options.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid comparison or budget bounds,
    /// unavailable protocol support, transport failure, timeout, or a malformed
    /// response.
    pub async fn history_compare_async_with_options(
        &self,
        repository: RepositoryId,
        base: GenerationId,
        head: GenerationId,
        change_kinds: &[&str],
        max_results: Option<u16>,
        options: RequestOptions,
    ) -> Result<HistoryCompare, ClientError> {
        self.history_compare_async_with_scope_and_options(
            repository,
            &HistoryRevisionSelector::Generation(base),
            &HistoryRevisionSelector::Generation(head),
            &HistoryCompareScope::default(),
            change_kinds,
            false,
            max_results,
            options,
        )
        .await
    }

    /// Asynchronously compares revisions with combined structural scope.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid bounded arguments, transport failure,
    /// unavailable revision state, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "revision selectors and scope are independent bounded comparison dimensions"
    )]
    pub async fn history_compare_async_with_scope_and_options(
        &self,
        repository: RepositoryId,
        base: &HistoryRevisionSelector,
        head: &HistoryRevisionSelector,
        scope: &HistoryCompareScope,
        change_kinds: &[&str],
        include_unchanged_context: bool,
        max_results: Option<u16>,
        options: RequestOptions,
    ) -> Result<HistoryCompare, ClientError> {
        match self
            .request_async_with_options(
                build_history_compare_request_with_scope(
                    repository,
                    base,
                    head,
                    scope,
                    change_kinds,
                    include_unchanged_context,
                    max_results,
                )?,
                options,
            )
            .await?
        {
            daemon::response_envelope::Response::HistoryCompare(response) => {
                parse_history_compare(response, repository, None)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Executes one bounded advanced query over a safe typed AST.
    ///
    /// The `query_ast` is the JSON-encoded declarative AST. The optional bounds
    /// default daemon-side to one hundred rows and a depth of three.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for an invalid AST or bounds, unavailable
    /// protocol support, transport failure, or a malformed or uncorrelated
    /// response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded advanced query dimension"
    )]
    pub fn advanced_query(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        query_ast: &str,
        explain: Option<bool>,
        max_results: Option<u16>,
        max_depth: Option<u8>,
        cost_limit: Option<u64>,
        page_offset: u64,
    ) -> Result<AdvancedQuery, ClientError> {
        self.advanced_query_with_options(
            repository,
            generation,
            query_ast,
            explain,
            max_results,
            max_depth,
            cost_limit,
            page_offset,
            RequestOptions::new(),
        )
    }

    /// Executes one bounded advanced query with explicit transport options.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid query or budget bounds, unavailable
    /// protocol support, transport failure, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded advanced query or transport dimension"
    )]
    pub fn advanced_query_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        query_ast: &str,
        explain: Option<bool>,
        max_results: Option<u16>,
        max_depth: Option<u8>,
        cost_limit: Option<u64>,
        page_offset: u64,
        options: RequestOptions,
    ) -> Result<AdvancedQuery, ClientError> {
        match self.request_with_options(
            build_advanced_query_request(
                repository,
                generation,
                query_ast,
                explain,
                max_results,
                max_depth,
                cost_limit,
                page_offset,
            )?,
            options,
        )? {
            daemon::response_envelope::Response::AdvancedQuery(response) => {
                parse_advanced_query(response, repository, generation, max_results, page_offset)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously executes one bounded advanced query over a safe typed AST.
    ///
    /// Dropping the returned future closes its one-request stream, allowing the
    /// daemon to cancel the attached query.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for an invalid AST or bounds, unavailable
    /// protocol support, transport failure, timeout, or a malformed or
    /// uncorrelated response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded advanced query dimension"
    )]
    pub async fn advanced_query_async(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        query_ast: &str,
        explain: Option<bool>,
        max_results: Option<u16>,
        max_depth: Option<u8>,
        cost_limit: Option<u64>,
        page_offset: u64,
        timeout: RequestTimeout,
    ) -> Result<AdvancedQuery, ClientError> {
        self.advanced_query_async_with_options(
            repository,
            generation,
            query_ast,
            explain,
            max_results,
            max_depth,
            cost_limit,
            page_offset,
            RequestOptions::new().with_timeout(timeout),
        )
        .await
    }

    /// Asynchronously executes one bounded advanced query with explicit
    /// transport options.
    ///
    /// Dropping the returned future closes its one-request stream.
    ///
    /// # Panics
    ///
    /// Panics if polled without Tokio's time or I/O drivers enabled.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] for invalid query or budget bounds, unavailable
    /// protocol support, transport failure, timeout, or a malformed response.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one bounded advanced query or transport dimension"
    )]
    pub async fn advanced_query_async_with_options(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        query_ast: &str,
        explain: Option<bool>,
        max_results: Option<u16>,
        max_depth: Option<u8>,
        cost_limit: Option<u64>,
        page_offset: u64,
        options: RequestOptions,
    ) -> Result<AdvancedQuery, ClientError> {
        match self
            .request_async_with_options(
                build_advanced_query_request(
                    repository,
                    generation,
                    query_ast,
                    explain,
                    max_results,
                    max_depth,
                    cost_limit,
                    page_offset,
                )?,
                options,
            )
            .await?
        {
            daemon::response_envelope::Response::AdvancedQuery(response) => {
                parse_advanced_query(response, repository, generation, max_results, page_offset)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    fn request(
        &self,
        request: daemon::request_envelope::Request,
    ) -> Result<daemon::response_envelope::Response, ClientError> {
        self.request_with_options(request, RequestOptions::new())
    }

    fn request_with_options(
        &self,
        request: daemon::request_envelope::Request,
        options: RequestOptions,
    ) -> Result<daemon::response_envelope::Response, ClientError> {
        self.request_with_protocol_and_options(request, options)
            .map(|(response, _)| response)
    }

    fn request_with_protocol(
        &self,
        request: daemon::request_envelope::Request,
    ) -> Result<(daemon::response_envelope::Response, u32), ClientError> {
        self.request_with_protocol_and_options(request, RequestOptions::new())
    }

    fn request_with_protocol_and_options(
        &self,
        request: daemon::request_envelope::Request,
        options: RequestOptions,
    ) -> Result<(daemon::response_envelope::Response, u32), ClientError> {
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        if request_id == 0 {
            return Err(ClientError::RequestIdExhausted);
        }
        let timeout = request_options_timeout(options);
        let io_timeout = timeout
            .checked_add(Duration::from_secs(1))
            .ok_or(ClientError::InvalidRequestTimeout)?;
        let codec = FrameCodec::new(rootlight_ipc::MAX_FRAME_BYTES, io_timeout)?;

        let mut stream = connect(&self.endpoint)?;
        write_client_hello(
            codec,
            &mut stream,
            &client_hello(self.instance_nonce, self.client_instance_id),
        )?;
        let hello = read_server_hello(codec, &mut stream)?;
        let selected_protocol_minor = validate_server_hello(&hello, self.instance_nonce)?;
        ensure_request_supported(&request, selected_protocol_minor)?;
        ensure_request_capability(&request, &hello.capabilities)?;
        let transport_timeout =
            source_transport_timeout(&request, options, selected_protocol_minor);
        let timeout_ms = transport_timeout.map(request_timeout_ms).transpose()?;
        let effective_budget =
            effective_budget_to_wire(options.effective_budget, transport_timeout)?;
        ensure_effective_budget_supported(effective_budget.as_ref(), selected_protocol_minor)?;
        ensure_budget_within_transport_timeout(effective_budget.as_ref(), transport_timeout)?;
        write_request(
            codec,
            &mut stream,
            &daemon::RequestEnvelope {
                request_id,
                instance_nonce: self.instance_nonce.to_vec(),
                timeout_ms,
                effective_budget,
                request: Some(request),
            },
        )?;
        let response = if transport_timeout.is_none() {
            read_response_waiting(codec, &mut stream)?
        } else {
            read_response(codec, &mut stream)?
        };
        match correlated_response(response, request_id)? {
            daemon::response_envelope::Response::Error(error) => {
                Err(ClientError::Public(Box::new(parse_public_error_for_minor(
                    error,
                    selected_protocol_minor,
                )?)))
            }
            response => Ok((response, selected_protocol_minor)),
        }
    }

    async fn request_async(
        &self,
        request: daemon::request_envelope::Request,
        timeout: RequestTimeout,
    ) -> Result<daemon::response_envelope::Response, ClientError> {
        self.request_async_with_options(request, RequestOptions::new().with_timeout(timeout))
            .await
    }

    async fn request_async_with_protocol(
        &self,
        request: daemon::request_envelope::Request,
        timeout: RequestTimeout,
    ) -> Result<(daemon::response_envelope::Response, u32), ClientError> {
        self.request_async_with_options_and_protocol(
            request,
            RequestOptions::new().with_timeout(timeout),
        )
        .await
    }

    async fn request_async_with_options(
        &self,
        request: daemon::request_envelope::Request,
        options: RequestOptions,
    ) -> Result<daemon::response_envelope::Response, ClientError> {
        self.request_async_with_options_and_protocol(request, options)
            .await
            .map(|(response, _)| response)
    }

    async fn request_async_with_options_and_protocol(
        &self,
        request: daemon::request_envelope::Request,
        options: RequestOptions,
    ) -> Result<(daemon::response_envelope::Response, u32), ClientError> {
        let timeout = request_options_timeout(options);
        let deadline = TokioInstant::now()
            .checked_add(timeout)
            .ok_or(ClientError::InvalidRequestTimeout)?;
        let codec = FrameCodec::new(rootlight_ipc::MAX_FRAME_BYTES, timeout)?;
        self.request_async_until(request, options, deadline, codec)
            .await
    }

    async fn request_async_until(
        &self,
        request: daemon::request_envelope::Request,
        options: RequestOptions,
        handshake_deadline: TokioInstant,
        codec: FrameCodec,
    ) -> Result<(daemon::response_envelope::Response, u32), ClientError> {
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        if request_id == 0 {
            return Err(ClientError::RequestIdExhausted);
        }

        // The unsplit stream stays owned by this future so cancellation by drop
        // closes the daemon peer instead of leaving detached transport work.
        let (mut stream, hello) = tokio::time::timeout_at(handshake_deadline, async {
            let mut stream = connect_async(&self.endpoint).await?;
            write_client_hello_async(
                codec,
                &mut stream,
                &client_hello(self.instance_nonce, self.client_instance_id),
            )
            .await?;
            let hello = read_server_hello_async(codec, &mut stream).await?;
            Ok::<_, ClientError>((stream, hello))
        })
        .await
        .map_err(|_| ClientError::RequestTimedOut)??;
        let selected_protocol_minor = validate_server_hello(&hello, self.instance_nonce)?;
        ensure_request_supported(&request, selected_protocol_minor)?;
        ensure_request_capability(&request, &hello.capabilities)?;
        let deadline = source_transport_timeout(&request, options, selected_protocol_minor)
            .map(|_| handshake_deadline);
        let timeout_ms = deadline
            .map(|deadline| remaining_timeout_ms(deadline, TokioInstant::now()))
            .transpose()?;
        let transport_timeout =
            timeout_ms.map(|milliseconds| Duration::from_millis(u64::from(milliseconds)));
        let effective_budget =
            effective_budget_to_wire(options.effective_budget, transport_timeout)?;
        ensure_effective_budget_supported(effective_budget.as_ref(), selected_protocol_minor)?;
        ensure_budget_within_transport_timeout(effective_budget.as_ref(), transport_timeout)?;
        let exchange = async {
            write_request_async(
                codec,
                &mut stream,
                &daemon::RequestEnvelope {
                    request_id,
                    instance_nonce: self.instance_nonce.to_vec(),
                    timeout_ms,
                    effective_budget,
                    request: Some(request),
                },
            )
            .await?;
            let response = if deadline.is_none() {
                read_response_waiting_async(codec, &mut stream).await?
            } else {
                read_response_async(codec, &mut stream).await?
            };
            wait_for_peer_close_async(&mut stream).await?;
            match correlated_response(response, request_id)? {
                daemon::response_envelope::Response::Error(error) => {
                    Err(ClientError::Public(Box::new(parse_public_error_for_minor(
                        error,
                        selected_protocol_minor,
                    )?)))
                }
                response => Ok((response, selected_protocol_minor)),
            }
        };
        match deadline {
            Some(deadline) => match tokio::time::timeout_at(deadline, exchange).await {
                Ok(response) => finish_async_request(deadline, TokioInstant::now(), response),
                Err(_) => Err(ClientError::RequestTimedOut),
            },
            None => exchange.await,
        }
    }
}

fn source_transport_timeout(
    request: &daemon::request_envelope::Request,
    options: RequestOptions,
    selected_protocol_minor: u32,
) -> Option<Duration> {
    let source = matches!(
        request,
        daemon::request_envelope::Request::SourceRead(_)
            | daemon::request_envelope::Request::SourceFind(_)
            | daemon::request_envelope::Request::SourceTextPrefixMetadataQuote(_)
    );
    if source
        && selected_protocol_minor
            >= rootlight_protocol::SOURCE_VERIFICATION_DURATION_PROTOCOL_MINOR
        && options.timeout.is_none()
        && options
            .effective_budget
            .is_none_or(|budget| budget.source_verification_duration_explicit() == Some(false))
    {
        None
    } else {
        Some(request_options_timeout(options))
    }
}

fn request_options_timeout(options: RequestOptions) -> Duration {
    options
        .timeout
        .map_or(DEFAULT_REQUEST_TIMEOUT, RequestTimeout::duration)
}

fn request_timeout_ms(timeout: Duration) -> Result<u32, ClientError> {
    let milliseconds =
        u32::try_from(timeout.as_millis()).map_err(|_| ClientError::InvalidRequestTimeout)?;
    if milliseconds == 0 {
        return Err(ClientError::InvalidRequestTimeout);
    }
    Ok(milliseconds)
}

fn effective_budget_to_wire(
    budget: Option<EffectiveBudget>,
    transport_timeout: Option<Duration>,
) -> Result<Option<daemon::FirstSliceEffectiveBudget>, ClientError> {
    let Some(budget) = budget else {
        return Ok(None);
    };
    let limits = budget.limits();
    if transport_timeout.is_some_and(|timeout| limits.duration > timeout) {
        return Err(ClientError::InvalidEffectiveBudget);
    }
    let duration_micros = u64::try_from(limits.duration.as_micros())
        .map_err(|_| ClientError::InvalidEffectiveBudget)?;
    Ok(Some(daemon::FirstSliceEffectiveBudget {
        schema_version: FIRST_SLICE_EFFECTIVE_BUDGET_SCHEMA_VERSION,
        rows: limits.rows,
        edges: limits.edges,
        results: limits.results,
        source_bytes: limits.source_bytes,
        json_bytes: limits.json_bytes,
        estimated_tokens: limits.estimated_tokens,
        memory_bytes: limits.memory_bytes,
        duration_micros,
        depth: limits.depth,
        paths: limits.paths,
        source_verification_duration_explicit: budget.source_verification_duration_explicit(),
    }))
}

fn ensure_budget_within_transport_timeout(
    budget: Option<&daemon::FirstSliceEffectiveBudget>,
    transport_timeout: Option<Duration>,
) -> Result<(), ClientError> {
    let Some(budget) = budget else {
        return Ok(());
    };
    let Some(transport_timeout) = transport_timeout else {
        return Ok(());
    };
    let transport_micros = u64::try_from(transport_timeout.as_micros())
        .map_err(|_| ClientError::InvalidRequestTimeout)?;
    if budget.duration_micros > transport_micros {
        return Err(ClientError::InvalidEffectiveBudget);
    }
    Ok(())
}

fn ensure_effective_budget_supported(
    budget: Option<&daemon::FirstSliceEffectiveBudget>,
    selected_protocol_minor: u32,
) -> Result<(), ClientError> {
    if budget.is_some_and(|budget| budget.source_verification_duration_explicit.is_some())
        && selected_protocol_minor < rootlight_protocol::SOURCE_VERIFICATION_DURATION_PROTOCOL_MINOR
    {
        return Err(ClientError::ProtocolFeatureUnavailable);
    }
    if budget.is_some() && selected_protocol_minor < 7 {
        return Err(ClientError::ProtocolFeatureUnavailable);
    }
    Ok(())
}

fn correlated_response(
    response: daemon::ResponseEnvelope,
    request_id: u64,
) -> Result<daemon::response_envelope::Response, ClientError> {
    if response.request_id != request_id {
        return Err(ClientError::MismatchedRequestId);
    }
    response.response.ok_or(ClientError::MissingResponse)
}

fn coordinate_start(
    paths: &RuntimePaths,
    client_instance_id: [u8; 16],
    ownership: StartupOwnership,
    readiness: StartupReadiness,
) -> Result<StartupConnection, ClientError> {
    let mut deadlines = StartupDeadlines::new(Instant::now())?;
    let mut contention_interval = START_POLL_INTERVAL;
    loop {
        match paths.acquire_launch_lock() {
            Ok(launch) => {
                match probe_ready_client(paths, client_instance_id) {
                    Ok(ProbeOutcome::Ready(ready)) => {
                        return Ok(StartupConnection {
                            client: ready.client,
                            owned: None,
                        });
                    }
                    Ok(ProbeOutcome::Recovering(recovering))
                        if readiness == StartupReadiness::AllowRecovering =>
                    {
                        return Ok(StartupConnection {
                            client: recovering.client,
                            owned: None,
                        });
                    }
                    Ok(ProbeOutcome::Recovering(_)) => {
                        deadlines.authorize_recovery(Instant::now())?;
                        drop(launch);
                        wait_before_startup_probe(deadlines, &mut contention_interval)?;
                        continue;
                    }
                    Ok(ProbeOutcome::Unavailable) => {}
                    Err(error) if startup_probe_retryable(&error) => {}
                    Err(error) => return Err(error),
                }
                if deadlines.expired(Instant::now()) {
                    return Err(ClientError::DaemonStartTimedOut);
                }
                let startup = CoordinatedStartup::spawn(launch, ownership, paths)?;
                return wait_for_ready_daemon(paths, client_instance_id, startup, readiness);
            }
            Err(rootlight_runtime::RuntimeError::LaunchBusy) => {
                match probe_ready_client(paths, client_instance_id)? {
                    ProbeOutcome::Ready(ready) => {
                        return Ok(StartupConnection {
                            client: ready.client,
                            owned: None,
                        });
                    }
                    ProbeOutcome::Recovering(recovering)
                        if readiness == StartupReadiness::AllowRecovering =>
                    {
                        return Ok(StartupConnection {
                            client: recovering.client,
                            owned: None,
                        });
                    }
                    ProbeOutcome::Recovering(_) => {
                        deadlines.authorize_recovery(Instant::now())?;
                    }
                    ProbeOutcome::Unavailable => {}
                }
                wait_before_startup_probe(deadlines, &mut contention_interval)?;
            }
            Err(error) => return Err(ClientError::Runtime(error)),
        }
    }
}

fn wait_for_ready_daemon(
    paths: &RuntimePaths,
    client_instance_id: [u8; 16],
    mut startup: CoordinatedStartup,
    readiness: StartupReadiness,
) -> Result<StartupConnection, ClientError> {
    loop {
        if startup.child_exited()? {
            return Err(ClientError::DaemonLaunchFailed);
        }
        let action = match startup.poll_readiness(
            || probe_ready_client(paths, client_instance_id),
            readiness,
            Instant::now,
        ) {
            Ok(action) => action,
            Err(error) => {
                startup.terminate()?;
                return Err(error);
            }
        };
        match action {
            StartupProbeAction::Ready(ready) => {
                if startup.matches_running(ready.identity)? {
                    return startup.finish(paths.clone(), ready);
                }
                startup.terminate()?;
                return Ok(StartupConnection {
                    client: ready.client,
                    owned: None,
                });
            }
            StartupProbeAction::Continue => {
                std::thread::sleep(startup.deadlines.poll_interval());
            }
            StartupProbeAction::TimedOut => {
                startup.terminate()?;
                return Err(ClientError::DaemonStartTimedOut);
            }
        }
    }
}

enum StartupProbeAction {
    Ready(ReadyDaemon),
    Continue,
    TimedOut,
}

fn classify_startup_probe(
    probe: Result<ProbeOutcome, ClientError>,
    startup_signal_pending: bool,
    now: Instant,
    deadlines: StartupDeadlines,
    readiness: StartupReadiness,
) -> Result<StartupProbeAction, ClientError> {
    match probe {
        Ok(ProbeOutcome::Ready(_)) if startup_signal_pending && deadlines.expired(now) => {
            Ok(StartupProbeAction::TimedOut)
        }
        Ok(ProbeOutcome::Ready(_)) if startup_signal_pending => Ok(StartupProbeAction::Continue),
        Ok(ProbeOutcome::Ready(ready)) => Ok(StartupProbeAction::Ready(ready)),
        Ok(ProbeOutcome::Recovering(_)) if startup_signal_pending && deadlines.expired(now) => {
            Ok(StartupProbeAction::TimedOut)
        }
        Ok(ProbeOutcome::Recovering(_)) if startup_signal_pending => {
            Ok(StartupProbeAction::Continue)
        }
        Ok(ProbeOutcome::Recovering(recovering))
            if readiness == StartupReadiness::AllowRecovering =>
        {
            Ok(StartupProbeAction::Ready(recovering))
        }
        Ok(ProbeOutcome::Recovering(_) | ProbeOutcome::Unavailable) => {
            if deadlines.expired(now) {
                Ok(StartupProbeAction::TimedOut)
            } else {
                Ok(StartupProbeAction::Continue)
            }
        }
        Err(error) if startup_probe_retryable(&error) => {
            if deadlines.expired(now) {
                Ok(StartupProbeAction::TimedOut)
            } else {
                Ok(StartupProbeAction::Continue)
            }
        }
        Err(error) => Err(error),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartupRecoveryDeadline {
    AuthenticatedProbe(Instant),
    ExactChildAnnouncement,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StartupDeadlines {
    initial: Instant,
    recovery: Option<StartupRecoveryDeadline>,
}

impl StartupDeadlines {
    fn new(started_at: Instant) -> Result<Self, ClientError> {
        Self::with_initial_timeout(started_at, COORDINATED_INITIAL_START_TIMEOUT)
    }

    fn with_initial_timeout(
        started_at: Instant,
        initial_timeout: Duration,
    ) -> Result<Self, ClientError> {
        Ok(Self {
            initial: started_at
                .checked_add(initial_timeout)
                .ok_or(ClientError::InvalidRequestTimeout)?,
            recovery: None,
        })
    }

    fn authorize_recovery(&mut self, observed_at: Instant) -> Result<(), ClientError> {
        if self.recovery.is_none() {
            self.recovery = Some(StartupRecoveryDeadline::AuthenticatedProbe(
                observed_at
                    .checked_add(STARTUP_ACTIVE_GENERATION_RESTORE_TIMEOUT)
                    .ok_or(ClientError::InvalidRequestTimeout)?,
            ));
        }
        Ok(())
    }

    fn authorize_announced_recovery(&mut self) {
        self.recovery = Some(StartupRecoveryDeadline::ExactChildAnnouncement);
    }

    fn deadline(self) -> Option<Instant> {
        match self.recovery {
            Some(StartupRecoveryDeadline::ExactChildAnnouncement) => None,
            Some(StartupRecoveryDeadline::AuthenticatedProbe(deadline)) => Some(deadline),
            None => Some(self.initial),
        }
    }

    fn expired(self, now: Instant) -> bool {
        self.deadline().is_some_and(|deadline| now >= deadline)
    }

    fn poll_interval(self) -> Duration {
        if self.recovery.is_some() {
            START_RECOVERY_POLL_INTERVAL
        } else {
            START_POLL_INTERVAL
        }
    }
}

#[cfg(test)]
fn initial_start_deadline(started_at: Instant) -> Result<Instant, ClientError> {
    started_at
        .checked_add(COORDINATED_INITIAL_START_TIMEOUT)
        .ok_or(ClientError::InvalidRequestTimeout)
}

fn read_coordinated_startup_signal(
    reader: &mut impl io::Read,
) -> io::Result<CoordinatedStartupSignal> {
    let mut encoded = [0_u8; 1];
    reader.read_exact(&mut encoded)?;
    CoordinatedStartupSignal::from_byte(encoded[0]).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "coordinated startup signal is invalid",
        )
    })
}

#[derive(Debug)]
struct CoordinatedStartup {
    authority: Option<LaunchLock>,
    ownership: StartupOwnership,
    child: Option<CoordinatedDaemonProcess>,
    deadlines: StartupDeadlines,
}

impl CoordinatedStartup {
    fn spawn(
        authority: LaunchLock,
        ownership: StartupOwnership,
        paths: &RuntimePaths,
    ) -> Result<Self, ClientError> {
        let child = spawn_coordinated_daemon(ownership, paths)?;
        Self::from_spawned_child(authority, ownership, child)
    }

    fn from_spawned_child(
        authority: LaunchLock,
        ownership: StartupOwnership,
        child: CoordinatedDaemonProcess,
    ) -> Result<Self, ClientError> {
        // A contender's earlier recovery observation belongs to that daemon;
        // every newly owned child must first prove its own startup announcement.
        let deadlines = StartupDeadlines::new(Instant::now())?;
        Ok(Self {
            authority: Some(authority),
            ownership,
            child: Some(child),
            deadlines,
        })
    }

    fn poll_readiness(
        &mut self,
        probe: impl FnOnce() -> Result<ProbeOutcome, ClientError>,
        readiness: StartupReadiness,
        now: impl FnOnce() -> Instant,
    ) -> Result<StartupProbeAction, ClientError> {
        if self.poll_startup_signal()? == Some(CoordinatedStartupSignal::ActiveGenerationRestore) {
            // Only this child's validated pipe signal permits an unlimited
            // restore wait. Its exact process handle is still checked each poll.
            self.deadlines.authorize_announced_recovery();
        }
        classify_startup_probe(
            probe(),
            self.startup_signal_pending(),
            now(),
            self.deadlines,
            readiness,
        )
    }

    fn poll_startup_signal(&mut self) -> Result<Option<CoordinatedStartupSignal>, ClientError> {
        self.child
            .as_mut()
            .ok_or(ClientError::DaemonLaunchFailed)?
            .poll_startup_signal()
    }

    fn startup_signal_pending(&self) -> bool {
        self.child
            .as_ref()
            .is_some_and(CoordinatedDaemonProcess::startup_signal_pending)
    }

    fn matches_running(&mut self, identity: ReadyDaemonIdentity) -> Result<bool, ClientError> {
        // Recheck after the authenticated readiness probe: if the child exited
        // during that probe, Windows may already be free to reuse its PID.
        if self.child_exited()? {
            return Ok(false);
        }
        Ok(self
            .child
            .as_ref()
            .is_some_and(|child| child.id() == identity.pid))
    }

    fn finish(
        mut self,
        paths: RuntimePaths,
        ready: ReadyDaemon,
    ) -> Result<StartupConnection, ClientError> {
        let child = self.child.take().ok_or(ClientError::DaemonLaunchFailed)?;
        let owned = match self.ownership {
            StartupOwnership::Detached => {
                child.handoff()?;
                None
            }
            StartupOwnership::Retained => Some(OwnedDaemon {
                paths,
                identity: ready.identity,
                child: Some(child),
            }),
        };
        Ok(StartupConnection {
            client: ready.client,
            owned,
        })
    }

    fn child_exited(&mut self) -> Result<bool, ClientError> {
        let Some(child) = self.child.as_mut() else {
            return Ok(true);
        };
        if child.try_wait().map_err(launch_process_error)?.is_none() {
            return Ok(false);
        }
        self.child = None;
        Ok(true)
    }

    fn terminate(&mut self) -> Result<(), ClientError> {
        let Some(child) = self.child.as_mut() else {
            return Ok(());
        };
        terminate_startup_child(child)?;
        self.child = None;
        Ok(())
    }
}

impl Drop for CoordinatedStartup {
    fn drop(&mut self) {
        let Some(child) = self.child.take() else {
            return;
        };
        let authority = self.authority.take();
        terminate_startup_process(child);
        drop(authority);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartupCleanup {
    Reaped,
    AttemptsExhausted,
}

fn terminate_startup_process(process: impl StartupProcess) -> StartupCleanup {
    terminate_startup_process_with(process, START_CHILD_CLEANUP_ATTEMPTS, || {
        std::thread::sleep(START_POLL_INTERVAL)
    })
}

fn terminate_startup_process_with(
    mut process: impl StartupProcess,
    max_attempts: usize,
    mut pause: impl FnMut(),
) -> StartupCleanup {
    for attempt in 0..max_attempts {
        if matches!(process.try_exited(), Ok(true)) {
            return StartupCleanup::Reaped;
        }
        let _ = process.terminate();
        if matches!(process.try_exited(), Ok(true)) {
            return StartupCleanup::Reaped;
        }
        if attempt.saturating_add(1) < max_attempts {
            pause();
        }
    }
    // The production process wrapper retains kill-on-close containment while
    // these exact-handle attempts run. Dropping it after bounded retries is the
    // final fail-closed termination action, never an ownership leak.
    StartupCleanup::AttemptsExhausted
}

fn terminate_startup_child(child: &mut impl StartupProcess) -> Result<(), ClientError> {
    let deadline = Instant::now()
        .checked_add(START_CHILD_STOP_TIMEOUT)
        .ok_or(ClientError::InvalidRequestTimeout)?;
    terminate_startup_process_until(child, || Instant::now() >= deadline)
}

trait StartupProcess {
    fn try_exited(&mut self) -> io::Result<bool>;
    fn terminate(&mut self) -> io::Result<()>;
}

impl StartupProcess for CoordinatedDaemonProcess {
    fn try_exited(&mut self) -> io::Result<bool> {
        self.child
            .try_wait()
            .map(|status| status.is_some())
            .map_err(process_io_error)
    }

    fn terminate(&mut self) -> io::Result<()> {
        if let Some(containment) = self.containment.as_ref() {
            containment.terminate(1).map_err(process_io_error)
        } else {
            self.child.terminate().map_err(process_io_error)
        }
    }
}

fn process_io_error(source: ProcessError) -> io::Error {
    io::Error::other(source)
}

fn launch_process_error(source: ProcessError) -> ClientError {
    ClientError::LaunchIo(process_io_error(source))
}

fn terminate_startup_process_until(
    process: &mut impl StartupProcess,
    mut deadline_expired: impl FnMut() -> bool,
) -> Result<(), ClientError> {
    if process.try_exited().map_err(ClientError::LaunchIo)? {
        return Ok(());
    }
    if let Err(source) = process.terminate() {
        if process.try_exited().map_err(ClientError::LaunchIo)? {
            return Ok(());
        }
        return Err(ClientError::LaunchIo(source));
    }
    loop {
        if process.try_exited().map_err(ClientError::LaunchIo)? {
            return Ok(());
        }
        if deadline_expired() {
            return Err(ClientError::DaemonLaunchCleanupTimedOut);
        }
        std::thread::sleep(START_POLL_INTERVAL);
    }
}

#[derive(Debug)]
enum ProbeOutcome {
    Ready(ReadyDaemon),
    Recovering(ReadyDaemon),
    Unavailable,
}

#[derive(Debug)]
struct ReadyDaemon {
    client: Client,
    identity: ReadyDaemonIdentity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReadyDaemonIdentity {
    pid: u32,
    instance_nonce: [u8; 16],
}

impl ReadyDaemonIdentity {
    fn from_discovery(discovery: &rootlight_runtime::DiscoveryRecord) -> Self {
        Self {
            pid: discovery.pid(),
            instance_nonce: discovery.instance_nonce(),
        }
    }
}

fn probe_ready_client(
    paths: &RuntimePaths,
    client_instance_id: [u8; 16],
) -> Result<ProbeOutcome, ClientError> {
    if let Err(error) = paths.validate_client() {
        return if runtime_absence(&error) {
            Ok(ProbeOutcome::Unavailable)
        } else {
            Err(ClientError::Runtime(error))
        };
    }
    let discovery = match paths.discover() {
        Ok(discovery) => discovery,
        Err(error) if runtime_absence(&error) => return Ok(ProbeOutcome::Unavailable),
        Err(error) => return Err(ClientError::Runtime(error)),
    };
    let client = Client::new(
        discovery.endpoint(paths).map_err(ClientError::Runtime)?,
        discovery.instance_nonce(),
        client_instance_id,
    );
    let health = client.health();
    classify_health_probe(
        client,
        ReadyDaemonIdentity::from_discovery(&discovery),
        health,
    )
}

fn classify_health_probe(
    client: Client,
    identity: ReadyDaemonIdentity,
    health: Result<Health, ClientError>,
) -> Result<ProbeOutcome, ClientError> {
    match health {
        Ok(health)
            if health.lifecycle == DaemonLifecycle::Ready
                && health.catalog_status == HealthStatus::Healthy
                && matches!(
                    health.generation_status,
                    HealthStatus::Healthy | HealthStatus::Degraded | HealthStatus::NotConfigured
                )
                && matches!(
                    health.endpoint_status,
                    HealthStatus::Healthy | HealthStatus::NotConfigured
                ) =>
        {
            Ok(ProbeOutcome::Ready(ReadyDaemon { client, identity }))
        }
        Ok(health)
            if matches!(
                health.lifecycle,
                DaemonLifecycle::Starting | DaemonLifecycle::Ready
            ) && health.catalog_status == HealthStatus::Healthy
                && health.generation_status == HealthStatus::Unavailable
                && matches!(
                    health.endpoint_status,
                    HealthStatus::Healthy | HealthStatus::NotConfigured
                ) =>
        {
            Ok(ProbeOutcome::Recovering(ReadyDaemon { client, identity }))
        }
        Ok(_) => Ok(ProbeOutcome::Unavailable),
        Err(ClientError::Ipc(error)) if ipc_unavailable(&error) => Ok(ProbeOutcome::Unavailable),
        Err(error) => Err(error),
    }
}

fn wait_before_startup_probe(
    deadlines: StartupDeadlines,
    contention_interval: &mut Duration,
) -> Result<(), ClientError> {
    let now = Instant::now();
    if deadlines.expired(now) {
        return Err(ClientError::DaemonStartTimedOut);
    }
    let remaining = deadlines
        .deadline()
        .map(|deadline| deadline.saturating_duration_since(now));
    // Contenders must leave CPU for the launch owner's child instead of
    // saturating a constrained host with filesystem and health probes.
    let interval = deadlines.poll_interval().max(*contention_interval);
    std::thread::sleep(remaining.map_or(interval, |remaining| interval.min(remaining)));
    *contention_interval = next_startup_contention_interval(*contention_interval);
    Ok(())
}

fn next_startup_contention_interval(current: Duration) -> Duration {
    current.saturating_mul(2).min(START_RECOVERY_POLL_INTERVAL)
}

#[cfg(windows)]
fn windows_policy_startup_retry(error: &rootlight_runtime::RuntimeError) -> bool {
    matches!(
        error,
        rootlight_runtime::RuntimeError::WindowsSecurityPolicy
    )
}

#[cfg(not(windows))]
fn windows_policy_startup_retry(_error: &rootlight_runtime::RuntimeError) -> bool {
    false
}

fn startup_probe_retryable(error: &ClientError) -> bool {
    match error {
        ClientError::Runtime(error) => {
            runtime_absence(error) || windows_policy_startup_retry(error)
        }
        ClientError::Ipc(error) => ipc_unavailable(error),
        _ => false,
    }
}

fn runtime_absence(error: &rootlight_runtime::RuntimeError) -> bool {
    matches!(
        error,
        rootlight_runtime::RuntimeError::Io(source)
            if source.kind() == io::ErrorKind::NotFound
    )
}

fn ipc_unavailable(error: &IpcError) -> bool {
    matches!(
        error,
        IpcError::Transport(source)
            if matches!(
                source.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::WouldBlock
            )
    )
}

fn spawn_coordinated_daemon(
    ownership: StartupOwnership,
    paths: &RuntimePaths,
) -> Result<CoordinatedDaemonProcess, ClientError> {
    let executable = std::env::current_exe().map_err(ClientError::LaunchIo)?;
    let directory = executable
        .parent()
        .ok_or(ClientError::DaemonExecutableMissing)?;
    let daemon = directory.join(sibling_daemon_name());
    if !daemon.is_file() {
        return Err(ClientError::DaemonExecutableMissing);
    }
    let (argument, stdin) = match ownership {
        StartupOwnership::Detached => ("--coordinated-start", StdioMode::Null),
        StartupOwnership::Retained => ("--coordinated-stdio", StdioMode::Piped),
    };
    let command = ProcessCommand::new(daemon)
        .arg(argument)
        .env("ROOTLIGHT_STATE_DIR", paths.state_dir())
        .env("ROOTLIGHT_RUNTIME_DIR", paths.runtime_dir())
        .env(
            COORDINATED_START_SIGNAL_ENV,
            COORDINATED_START_SIGNAL_VERSION,
        )
        .stdin(stdin)
        .stdout(StdioMode::Piped)
        .stderr(StdioMode::Null);
    spawn_coordinated_process(command, true)
}

#[cfg(windows)]
fn spawn_coordinated_process(
    command: ProcessCommand,
    capture_startup_signal: bool,
) -> Result<CoordinatedDaemonProcess, ClientError> {
    let containment = KillOnCloseJob::new().map_err(launch_process_error)?;
    let child = containment.spawn(command).map_err(launch_process_error)?;
    let mut process = CoordinatedDaemonProcess {
        child,
        containment: Some(containment),
        startup_signal: None,
        cleanup_on_drop: true,
    };
    if capture_startup_signal {
        process.capture_startup_signal()?;
    }
    Ok(process)
}

#[cfg(not(windows))]
fn spawn_coordinated_process(
    command: ProcessCommand,
    capture_startup_signal: bool,
) -> Result<CoordinatedDaemonProcess, ClientError> {
    let child = command.spawn().map_err(launch_process_error)?;
    let mut process = CoordinatedDaemonProcess::uncontained(child);
    if capture_startup_signal {
        process.capture_startup_signal()?;
    }
    Ok(process)
}

#[cfg(windows)]
fn sibling_daemon_name() -> &'static str {
    "rootlight-daemon.exe"
}

#[cfg(not(windows))]
fn sibling_daemon_name() -> &'static str {
    "rootlight-daemon"
}

fn client_hello(instance_nonce: [u8; 16], client_instance_id: [u8; 16]) -> daemon::ClientHello {
    daemon::ClientHello {
        supported_protocols: Some(common::VersionRange {
            minimum: Some(common::ContractVersion {
                major: 1,
                minor: MINIMUM_PROTOCOL_MINOR,
            }),
            maximum: Some(common::ContractVersion {
                major: 1,
                minor: CURRENT_PROTOCOL_MINOR,
            }),
        }),
        capabilities: CLIENT_CAPABILITIES
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
        expected_instance_nonce: instance_nonce.to_vec(),
        client_instance_id: client_instance_id.to_vec(),
    }
}

fn validate_server_hello(
    hello: &daemon::ServerHello,
    expected_nonce: [u8; 16],
) -> Result<u32, ClientError> {
    if !nonce_matches(&hello.instance_nonce, expected_nonce) {
        return Err(ClientError::NonceMismatch);
    }
    if let Some(error) = hello.error.clone() {
        return Err(ClientError::Public(Box::new(parse_public_error_for_minor(
            error,
            PRE_NEGOTIATION_PUBLIC_ERROR_MINOR,
        )?)));
    }
    let selected = hello
        .selected_protocol
        .as_ref()
        .ok_or(ClientError::MissingProtocol)?;
    if selected.major != 1
        || !(MINIMUM_PROTOCOL_MINOR..=CURRENT_PROTOCOL_MINOR).contains(&selected.minor)
    {
        return Err(ClientError::ProtocolMismatch);
    }
    Ok(selected.minor)
}

fn ensure_request_supported(
    request: &daemon::request_envelope::Request,
    selected_protocol_minor: u32,
) -> Result<(), ClientError> {
    if let daemon::request_envelope::Request::SourceRead(request) = request
        && request.maximum_text_bytes_per_chunk.is_some()
    {
        source_text::validate_source_text_prefix_request(request)?;
    }
    let required_minor = match request {
        daemon::request_envelope::Request::SourceEditorConfig(_) => {
            rootlight_protocol::SOURCE_EDITORCONFIG_PROTOCOL_MINOR
        }
        daemon::request_envelope::Request::CodeOccurrences(_) => {
            rootlight_protocol::CODE_OCCURRENCES_PROTOCOL_MINOR
        }
        daemon::request_envelope::Request::SourceFind(_) => {
            rootlight_protocol::SOURCE_FIND_PROTOCOL_MINOR
        }
        daemon::request_envelope::Request::SourceTextPrefixMetadataQuote(_) => {
            rootlight_protocol::SOURCE_TEXT_PREFIX_METADATA_QUOTE_PROTOCOL_MINOR
        }
        daemon::request_envelope::Request::SourceRead(request)
            if request.maximum_text_bytes_per_chunk.is_some() =>
        {
            rootlight_protocol::LOSSLESS_SOURCE_TEXT_PREFIX_PROTOCOL_MINOR
        }
        daemon::request_envelope::Request::GraphProjectionOpen(_)
        | daemon::request_envelope::Request::GraphProjectionPage(_)
        | daemon::request_envelope::Request::GraphProjectionRelease(_) => 10,
        daemon::request_envelope::Request::RepositoryCatalogMutation(_) => 11,
        daemon::request_envelope::Request::CodeLocate(request) if request.kind_filter.is_some() => {
            rootlight_protocol::CODE_LOCATE_KIND_FILTER_PROTOCOL_MINOR
        }
        daemon::request_envelope::Request::CodeLocate(request) if !request.languages.is_empty() => {
            8
        }
        daemon::request_envelope::Request::SupportBundle(request)
            if request.repository.is_some() =>
        {
            8
        }
        daemon::request_envelope::Request::RepositoryIndex(request)
            if request.mode == daemon::RepositoryIndexMode::RepositoryIndexRebuild as i32 =>
        {
            16
        }
        daemon::request_envelope::Request::SourceRead(request)
            if request.encoding == daemon::SourceReadEncoding::LosslessText as i32 =>
        {
            rootlight_protocol::LOSSLESS_SOURCE_TEXT_PROTOCOL_MINOR
        }
        daemon::request_envelope::Request::RepositoryIndex(_)
        | daemon::request_envelope::Request::RepositoryOperationStatus(_)
        | daemon::request_envelope::Request::CodeLocate(_)
        | daemon::request_envelope::Request::SymbolExplain(_)
        | daemon::request_envelope::Request::SourceRead(_)
        | daemon::request_envelope::Request::RepositoryList(_)
        | daemon::request_envelope::Request::RepositoryStatus(_)
        | daemon::request_envelope::Request::SymbolRelationships(_)
        | daemon::request_envelope::Request::FlowTrace(_)
        | daemon::request_envelope::Request::ArchitectureCycles(_)
        | daemon::request_envelope::Request::CodeDead(_)
        | daemon::request_envelope::Request::ArchitectureOverview(_)
        | daemon::request_envelope::Request::TestsSelect(_)
        | daemon::request_envelope::Request::ChangeImpact(_)
        | daemon::request_envelope::Request::PlanChange(_)
        | daemon::request_envelope::Request::HistoryCompare(_)
        | daemon::request_envelope::Request::AdvancedQuery(_) => 5,
        daemon::request_envelope::Request::RepositoryCatalogPage(_) => 6,
        daemon::request_envelope::Request::DiagnosticsQuick(_)
        | daemon::request_envelope::Request::SupportBundle(_) => 3,
        daemon::request_envelope::Request::OperationLeaseRenew(_) => {
            return Err(ClientError::ProtocolFeatureUnavailable);
        }
        daemon::request_envelope::Request::OperationSubmit(request)
            if request.deadline_unix_ms.is_some()
                || request.lease_expires_unix_ms.is_some()
                || !request.detached =>
        {
            2
        }
        daemon::request_envelope::Request::Health(_)
        | daemon::request_envelope::Request::OperationStatus(_)
        | daemon::request_envelope::Request::OperationCancel(_)
        | daemon::request_envelope::Request::OperationSubmit(_) => 1,
    };
    if selected_protocol_minor < required_minor {
        Err(ClientError::ProtocolFeatureUnavailable)
    } else {
        Ok(())
    }
}

fn ensure_request_capability(
    request: &daemon::request_envelope::Request,
    capabilities: &[String],
) -> Result<(), ClientError> {
    if matches!(
        request,
        daemon::request_envelope::Request::SourceEditorConfig(_)
    ) && !capabilities
        .iter()
        .any(|capability| capability == rootlight_protocol::SOURCE_EDITORCONFIG_CAPABILITY)
    {
        return Err(ClientError::ProtocolFeatureUnavailable);
    }
    if matches!(
        request,
        daemon::request_envelope::Request::CodeOccurrences(_)
    ) && !capabilities
        .iter()
        .any(|capability| capability == "code.occurrences.v1")
    {
        return Err(ClientError::ProtocolFeatureUnavailable);
    }
    if matches!(request, daemon::request_envelope::Request::SourceFind(_))
        && !capabilities
            .iter()
            .any(|capability| capability == "source.find.v1")
    {
        return Err(ClientError::ProtocolFeatureUnavailable);
    }
    if matches!(
        request,
        daemon::request_envelope::Request::GraphProjectionOpen(_)
            | daemon::request_envelope::Request::GraphProjectionPage(_)
            | daemon::request_envelope::Request::GraphProjectionRelease(_)
    ) && !capabilities
        .iter()
        .any(|capability| capability == "rootlight.ui.graph_projection.v1")
    {
        return Err(ClientError::ProtocolFeatureUnavailable);
    }
    if matches!(
        request,
        daemon::request_envelope::Request::RepositoryIndex(request)
            if request.mode == daemon::RepositoryIndexMode::RepositoryIndexRebuild as i32
    ) && !capabilities
        .iter()
        .any(|capability| capability == "repository.index.clean-rebuild.v1")
    {
        return Err(ClientError::ProtocolFeatureUnavailable);
    }
    Ok(())
}

fn parse_health(
    health: daemon::HealthResponse,
    selected_protocol_minor: u32,
) -> Result<Health, ClientError> {
    let legacy = selected_protocol_minor < 3;
    Ok(Health {
        ready: health.ready,
        active_operations: health.active_operations,
        admitted_operations: health.admitted_operations,
        protocol_version: health.protocol_version,
        lifecycle: parse_daemon_lifecycle(health.lifecycle)?,
        accepting_operations: health.accepting_operations,
        active_connections: health.active_connections,
        connection_limit: health.connection_limit,
        queued_operations: health.queued_operations,
        running_operations: health.running_operations,
        operation_queue_limit: health.operation_queue_limit,
        journal_healthy: health.journal_healthy,
        catalog_status: parse_health_status(
            health.catalog_status,
            legacy.then_some(if health.journal_healthy {
                HealthStatus::Healthy
            } else {
                HealthStatus::Failed
            }),
        )?,
        catalog_schema_version: health.catalog_schema_version,
        generation_status: parse_health_status(
            health.generation_status,
            legacy.then_some(HealthStatus::NotConfigured),
        )?,
        adapter_status: parse_health_status(
            health.adapter_status,
            legacy.then_some(HealthStatus::NotConfigured),
        )?,
        watcher_status: parse_health_status(
            health.watcher_status,
            legacy.then_some(HealthStatus::NotConfigured),
        )?,
        resource_pressure: parse_resource_pressure(
            health.resource_pressure,
            legacy.then_some(ResourcePressure::Unknown),
        )?,
        endpoint_status: parse_health_status(
            health.endpoint_status,
            legacy.then_some(HealthStatus::Unavailable),
        )?,
        endpoint_schema_version: health.endpoint_schema_version,
    })
}

fn parse_health_status(
    value: i32,
    legacy_default: Option<HealthStatus>,
) -> Result<HealthStatus, ClientError> {
    match daemon::HealthStatus::try_from(value).map_err(|_| ClientError::InvalidHealthStatus)? {
        daemon::HealthStatus::Healthy => Ok(HealthStatus::Healthy),
        daemon::HealthStatus::Degraded => Ok(HealthStatus::Degraded),
        daemon::HealthStatus::Unavailable => Ok(HealthStatus::Unavailable),
        daemon::HealthStatus::NotConfigured => Ok(HealthStatus::NotConfigured),
        daemon::HealthStatus::Failed => Ok(HealthStatus::Failed),
        daemon::HealthStatus::Unspecified => legacy_default.ok_or(ClientError::InvalidHealthStatus),
    }
}

fn parse_resource_pressure(
    value: i32,
    legacy_default: Option<ResourcePressure>,
) -> Result<ResourcePressure, ClientError> {
    match daemon::ResourcePressure::try_from(value)
        .map_err(|_| ClientError::InvalidResourcePressure)?
    {
        daemon::ResourcePressure::Normal => Ok(ResourcePressure::Normal),
        daemon::ResourcePressure::Elevated => Ok(ResourcePressure::Elevated),
        daemon::ResourcePressure::High => Ok(ResourcePressure::High),
        daemon::ResourcePressure::Critical => Ok(ResourcePressure::Critical),
        daemon::ResourcePressure::Unknown => Ok(ResourcePressure::Unknown),
        daemon::ResourcePressure::Unspecified => {
            legacy_default.ok_or(ClientError::InvalidResourcePressure)
        }
    }
}

fn parse_diagnostics_quick_for_minor(
    response: daemon::DiagnosticsQuickResponse,
    selected_protocol_minor: u32,
) -> Result<DiagnosticsQuick, ClientError> {
    if response.schema_version != 1 || response.results.len() != 1 {
        return Err(ClientError::InvalidDiagnostics);
    }
    let result = response
        .results
        .into_iter()
        .next()
        .ok_or(ClientError::InvalidDiagnostics)?;
    if daemon::DiagnosticCheck::try_from(result.check)
        .map_err(|_| ClientError::InvalidDiagnostics)?
        != daemon::DiagnosticCheck::CatalogQuickCheck
    {
        return Err(ClientError::InvalidDiagnostics);
    }
    let outcome = match daemon::DiagnosticOutcome::try_from(result.outcome)
        .map_err(|_| ClientError::InvalidDiagnostics)?
    {
        daemon::DiagnosticOutcome::Passed => DiagnosticOutcome::Passed,
        daemon::DiagnosticOutcome::Failed => DiagnosticOutcome::Failed,
        daemon::DiagnosticOutcome::TimedOut => DiagnosticOutcome::TimedOut,
        daemon::DiagnosticOutcome::Unavailable => DiagnosticOutcome::Unavailable,
        daemon::DiagnosticOutcome::Unspecified => return Err(ClientError::InvalidDiagnostics),
    };
    Ok(DiagnosticsQuick {
        schema_version: response.schema_version,
        overall_status: parse_health_status(response.overall_status, None)?,
        catalog: DiagnosticResult {
            outcome,
            duration_ms: result.duration_ms,
            error: result
                .error
                .map(|error| parse_public_error_for_minor(error, selected_protocol_minor))
                .transpose()?,
        },
    })
}

fn parse_support_bundle(
    response: daemon::SupportBundleResponse,
    selected_protocol_minor: u32,
) -> Result<SupportBundle, ClientError> {
    let expected_schema = if selected_protocol_minor
        >= rootlight_protocol::COMPLETE_SUPPORT_LANGUAGE_TABLE_PROTOCOL_MINOR
    {
        CURRENT_SUPPORT_BUNDLE_SCHEMA_VERSION
    } else if selected_protocol_minor >= 15 {
        SUPPORT_BUNDLE_SCHEMA_VERSION_V8
    } else if selected_protocol_minor >= 14 {
        SUPPORT_BUNDLE_SCHEMA_VERSION_V7
    } else if selected_protocol_minor >= 13 {
        SUPPORT_BUNDLE_SCHEMA_VERSION_V6
    } else if selected_protocol_minor >= 12 {
        SUPPORT_BUNDLE_SCHEMA_VERSION_V5
    } else if selected_protocol_minor >= 8 {
        SUPPORT_BUNDLE_SCHEMA_VERSION_V4
    } else if selected_protocol_minor >= 5 {
        SUPPORT_BUNDLE_SCHEMA_VERSION_V3
    } else if selected_protocol_minor >= 4 {
        PREVIOUS_SUPPORT_BUNDLE_SCHEMA_VERSION
    } else {
        SUPPORT_BUNDLE_SCHEMA_VERSION
    };
    if response.schema_version != expected_schema
        || response.contains_source
        || response.archive.len() > MAX_SUPPORT_ARCHIVE_BYTES
        || response.archive_bytes
            != u64::try_from(response.archive.len())
                .map_err(|_| ClientError::InvalidSupportBundle)?
    {
        return Err(ClientError::InvalidSupportBundle);
    }
    let sha256: [u8; 32] = response
        .sha256
        .try_into()
        .map_err(|_| ClientError::InvalidSupportBundle)?;
    if Sha256::digest(&response.archive) != sha256 {
        return Err(ClientError::InvalidSupportBundle);
    }
    let validated = validate_support_archive(&response.archive, response.schema_version)?;
    Ok(SupportBundle {
        schema_version: response.schema_version,
        archive: response.archive,
        sha256,
        archive_bytes: response.archive_bytes,
        contains_source: false,
        telemetry: validated.telemetry,
        inventory: validated.inventory,
        terminal_operations: validated.terminal_operations,
    })
}

struct ValidatedSupportArchive {
    telemetry: Option<TelemetrySnapshot>,
    inventory: Option<SupportInventory>,
    terminal_operations: Vec<SupportTerminalOperation>,
}

fn validate_support_archive(
    archive: &[u8],
    schema_version: u32,
) -> Result<ValidatedSupportArchive, ClientError> {
    let expected_names: &[&str] = match schema_version {
        SUPPORT_BUNDLE_SCHEMA_VERSION => &SUPPORT_ENTRY_NAMES,
        PREVIOUS_SUPPORT_BUNDLE_SCHEMA_VERSION => &SUPPORT_ENTRY_NAMES_V2,
        SUPPORT_BUNDLE_SCHEMA_VERSION_V3 => &SUPPORT_ENTRY_NAMES_V3,
        SUPPORT_BUNDLE_SCHEMA_VERSION_V4 => &SUPPORT_ENTRY_NAMES_V4,
        SUPPORT_BUNDLE_SCHEMA_VERSION_V5 => &SUPPORT_ENTRY_NAMES_V5,
        SUPPORT_BUNDLE_SCHEMA_VERSION_V6 => &SUPPORT_ENTRY_NAMES_V6,
        SUPPORT_BUNDLE_SCHEMA_VERSION_V7 => &SUPPORT_ENTRY_NAMES_V7,
        SUPPORT_BUNDLE_SCHEMA_VERSION_V8 => &SUPPORT_ENTRY_NAMES_V8,
        CURRENT_SUPPORT_BUNDLE_SCHEMA_VERSION => &SUPPORT_ENTRY_NAMES_V9,
        _ => return Err(ClientError::InvalidSupportBundle),
    };
    let mut zip = zip::ZipArchive::new(Cursor::new(archive))
        .map_err(|_| ClientError::InvalidSupportBundle)?;
    if zip.len() != expected_names.len() {
        return Err(ClientError::InvalidSupportBundle);
    }
    let maximum =
        u64::try_from(MAX_SUPPORT_ENTRY_BYTES).map_err(|_| ClientError::InvalidSupportBundle)?;
    let mut entries = std::collections::BTreeMap::new();
    for (index, expected_name) in expected_names.iter().copied().enumerate() {
        let mut entry = zip
            .by_index(index)
            .map_err(|_| ClientError::InvalidSupportBundle)?;
        if entry
            .name()
            .map_err(|_| ClientError::InvalidSupportBundle)?
            != expected_name
            || entry.is_dir()
            || entry.compression() != CompressionMethod::Stored
            || entry.size() > maximum
        {
            return Err(ClientError::InvalidSupportBundle);
        }
        let mut bounded = entry.by_ref().take(maximum.saturating_add(1));
        let mut contents = Vec::new();
        bounded
            .read_to_end(&mut contents)
            .map_err(|_| ClientError::InvalidSupportBundle)?;
        if contents.len() > MAX_SUPPORT_ENTRY_BYTES {
            return Err(ClientError::InvalidSupportBundle);
        }
        entries.insert(expected_name, contents);
    }
    let diagnostics: SupportDiagnosticsQuick =
        decode_support_entry(&entries, "diagnostics/quick.json")?;
    let health: SupportHealth = decode_support_entry(&entries, "health.json")?;
    let (operations, terminal_operations) = if matches!(
        schema_version,
        SUPPORT_BUNDLE_SCHEMA_VERSION_V4
            | SUPPORT_BUNDLE_SCHEMA_VERSION_V5
            | SUPPORT_BUNDLE_SCHEMA_VERSION_V6
            | SUPPORT_BUNDLE_SCHEMA_VERSION_V7
            | SUPPORT_BUNDLE_SCHEMA_VERSION_V8
            | CURRENT_SUPPORT_BUNDLE_SCHEMA_VERSION
    ) {
        let operations: SupportOperationsV4 =
            decode_support_entry(&entries, "operations-summary.json")?;
        (operations.current, operations.recent_terminal)
    } else {
        (
            decode_support_entry(&entries, "operations-summary.json")?,
            Vec::new(),
        )
    };
    let manifest: SupportManifest = decode_support_entry(&entries, "manifest.json")?;
    let redaction: RedactionReport = decode_support_entry(&entries, "redaction-report.json")?;
    let inventory = if matches!(
        schema_version,
        SUPPORT_BUNDLE_SCHEMA_VERSION_V4
            | SUPPORT_BUNDLE_SCHEMA_VERSION_V5
            | SUPPORT_BUNDLE_SCHEMA_VERSION_V6
            | SUPPORT_BUNDLE_SCHEMA_VERSION_V7
            | SUPPORT_BUNDLE_SCHEMA_VERSION_V8
            | CURRENT_SUPPORT_BUNDLE_SCHEMA_VERSION
    ) {
        Some(decode_support_entry(&entries, "inventory.json")?)
    } else {
        None
    };
    let telemetry = if schema_version != SUPPORT_BUNDLE_SCHEMA_VERSION {
        Some(decode_support_entry(&entries, "telemetry.json")?)
    } else {
        None
    };
    validate_support_semantics(
        &entries,
        &SupportDocumentSet {
            diagnostics: &diagnostics,
            health: &health,
            operations: &operations,
            manifest: &manifest,
            redaction: &redaction,
            telemetry: telemetry.as_ref(),
            inventory: inventory.as_ref(),
        },
    )?;
    let canonical = build_support_bundle_for_schema(
        &SupportBundleInput {
            protocol_version: manifest.protocol_version,
            operating_system: manifest.operating_system,
            architecture: manifest.architecture,
            health,
            diagnostics,
            operations,
            terminal_operations: terminal_operations.clone(),
            inventory: inventory.clone(),
            telemetry: telemetry.clone(),
        },
        if schema_version == SUPPORT_BUNDLE_SCHEMA_VERSION {
            SupportBundleSchema::V1
        } else if schema_version == PREVIOUS_SUPPORT_BUNDLE_SCHEMA_VERSION {
            SupportBundleSchema::V2
        } else if schema_version == SUPPORT_BUNDLE_SCHEMA_VERSION_V3 {
            SupportBundleSchema::V3
        } else if schema_version == SUPPORT_BUNDLE_SCHEMA_VERSION_V4 {
            SupportBundleSchema::V4
        } else if schema_version == SUPPORT_BUNDLE_SCHEMA_VERSION_V5 {
            SupportBundleSchema::V5
        } else if schema_version == SUPPORT_BUNDLE_SCHEMA_VERSION_V6 {
            SupportBundleSchema::V6
        } else if schema_version == SUPPORT_BUNDLE_SCHEMA_VERSION_V7 {
            SupportBundleSchema::V7
        } else if schema_version == SUPPORT_BUNDLE_SCHEMA_VERSION_V8 {
            SupportBundleSchema::V8
        } else {
            SupportBundleSchema::V9
        },
    )
    .map_err(|_| ClientError::InvalidSupportBundle)?;
    if canonical.archive() != archive {
        return Err(ClientError::InvalidSupportBundle);
    }
    Ok(ValidatedSupportArchive {
        telemetry,
        inventory,
        terminal_operations,
    })
}

fn decode_support_entry<T: serde::de::DeserializeOwned>(
    entries: &std::collections::BTreeMap<&str, Vec<u8>>,
    name: &str,
) -> Result<T, ClientError> {
    serde_json::from_slice(entries.get(name).ok_or(ClientError::InvalidSupportBundle)?)
        .map_err(|_| ClientError::InvalidSupportBundle)
}

struct SupportDocumentSet<'a> {
    diagnostics: &'a SupportDiagnosticsQuick,
    health: &'a SupportHealth,
    operations: &'a SupportOperations,
    manifest: &'a SupportManifest,
    redaction: &'a RedactionReport,
    telemetry: Option<&'a TelemetrySnapshot>,
    inventory: Option<&'a SupportInventory>,
}

fn validate_support_semantics(
    entries: &std::collections::BTreeMap<&str, Vec<u8>>,
    documents: &SupportDocumentSet<'_>,
) -> Result<(), ClientError> {
    let SupportDocumentSet {
        diagnostics,
        health,
        operations,
        manifest,
        redaction,
        telemetry,
        inventory,
    } = documents;
    let schema_version = manifest.schema_version;
    let expected_omissions = if schema_version == SUPPORT_BUNDLE_SCHEMA_VERSION {
        rootlight_observability::OMITTED_DATA_CLASSES.as_slice()
    } else if matches!(
        schema_version,
        PREVIOUS_SUPPORT_BUNDLE_SCHEMA_VERSION | SUPPORT_BUNDLE_SCHEMA_VERSION_V3
    ) {
        rootlight_observability::OMITTED_DATA_CLASSES_V2.as_slice()
    } else if schema_version == SUPPORT_BUNDLE_SCHEMA_VERSION_V4 {
        rootlight_observability::OMITTED_DATA_CLASSES_V4.as_slice()
    } else if schema_version == SUPPORT_BUNDLE_SCHEMA_VERSION_V5 {
        rootlight_observability::OMITTED_DATA_CLASSES_V5.as_slice()
    } else if matches!(
        schema_version,
        SUPPORT_BUNDLE_SCHEMA_VERSION_V6
            | SUPPORT_BUNDLE_SCHEMA_VERSION_V7
            | SUPPORT_BUNDLE_SCHEMA_VERSION_V8
            | CURRENT_SUPPORT_BUNDLE_SCHEMA_VERSION
    ) {
        rootlight_observability::OMITTED_DATA_CLASSES_V6.as_slice()
    } else {
        return Err(ClientError::InvalidSupportBundle);
    };
    if diagnostics.schema_version != SUPPORT_BUNDLE_SCHEMA_VERSION
        || health.catalog_schema_version == 0
        || health.endpoint_schema_version == 0
        || operations
            .queued
            .checked_add(operations.running)
            .and_then(|count| count.checked_add(operations.cancelling))
            .is_none()
        || manifest.contains_source
        || redaction.schema_version != schema_version
        || redaction.contains_source
        || redaction.omitted_data_classes
            != expected_omissions
                .iter()
                .map(|value| (*value).to_owned())
                .collect::<Vec<_>>()
        || (schema_version == SUPPORT_BUNDLE_SCHEMA_VERSION && telemetry.is_some())
        || (schema_version != SUPPORT_BUNDLE_SCHEMA_VERSION && telemetry.is_none())
        || matches!(
            schema_version,
            SUPPORT_BUNDLE_SCHEMA_VERSION_V4
                | SUPPORT_BUNDLE_SCHEMA_VERSION_V5
                | SUPPORT_BUNDLE_SCHEMA_VERSION_V6
                | SUPPORT_BUNDLE_SCHEMA_VERSION_V7
                | SUPPORT_BUNDLE_SCHEMA_VERSION_V8
                | CURRENT_SUPPORT_BUNDLE_SCHEMA_VERSION
        ) != inventory.is_some()
    {
        return Err(ClientError::InvalidSupportBundle);
    }
    if let Some(telemetry) = telemetry {
        validate_telemetry_snapshot(telemetry, schema_version)?;
    }
    let expected_manifest_names: &[&str] = match schema_version {
        SUPPORT_BUNDLE_SCHEMA_VERSION => &[
            "diagnostics/quick.json",
            "health.json",
            "operations-summary.json",
            "redaction-report.json",
        ],
        SUPPORT_BUNDLE_SCHEMA_VERSION_V4
        | SUPPORT_BUNDLE_SCHEMA_VERSION_V5
        | SUPPORT_BUNDLE_SCHEMA_VERSION_V6
        | SUPPORT_BUNDLE_SCHEMA_VERSION_V7
        | SUPPORT_BUNDLE_SCHEMA_VERSION_V8
        | CURRENT_SUPPORT_BUNDLE_SCHEMA_VERSION => &[
            "diagnostics/quick.json",
            "health.json",
            "inventory.json",
            "operations-summary.json",
            "redaction-report.json",
            "telemetry.json",
        ],
        _ => &[
            "diagnostics/quick.json",
            "health.json",
            "operations-summary.json",
            "redaction-report.json",
            "telemetry.json",
        ],
    };
    if manifest.entries.len() != expected_manifest_names.len() {
        return Err(ClientError::InvalidSupportBundle);
    }
    for (record, expected_name) in manifest
        .entries
        .iter()
        .zip(expected_manifest_names.iter().copied())
    {
        let bytes = entries
            .get(expected_name)
            .ok_or(ClientError::InvalidSupportBundle)?;
        if record.name != expected_name
            || record.bytes
                != u64::try_from(bytes.len()).map_err(|_| ClientError::InvalidSupportBundle)?
            || record.sha256 != hex_sha256(bytes)?
        {
            return Err(ClientError::InvalidSupportBundle);
        }
    }
    Ok(())
}

fn validate_telemetry_snapshot(
    telemetry: &TelemetrySnapshot,
    support_schema_version: u32,
) -> Result<(), ClientError> {
    let log_capacity =
        u32::try_from(RECENT_LOG_CAPACITY).map_err(|_| ClientError::InvalidSupportBundle)?;
    let trace_capacity =
        u32::try_from(RECENT_TRACE_CAPACITY).map_err(|_| ClientError::InvalidSupportBundle)?;
    if telemetry.schema_version != TELEMETRY_SCHEMA_VERSION
        || telemetry.log_capacity != log_capacity
        || telemetry.trace_capacity != trace_capacity
        || telemetry.logs.len() > RECENT_LOG_CAPACITY
        || telemetry.traces.len() > RECENT_TRACE_CAPACITY
        || telemetry.metrics.schema_version != TELEMETRY_SCHEMA_VERSION
        || telemetry.metrics.ipc_requests.len()
            != expected_control_methods(support_schema_version).len()
        || !sequences_increase(&telemetry.logs, |record| record.sequence)
        || !sequences_increase(&telemetry.traces, |span| span.sequence)
    {
        return Err(ClientError::InvalidSupportBundle);
    }
    for (metric, method) in telemetry.metrics.ipc_requests.iter().zip(
        expected_control_methods(support_schema_version)
            .iter()
            .copied(),
    ) {
        let bucket_total = metric
            .duration_us
            .bucket_counts
            .iter()
            .try_fold(0_u64, |total, count| total.checked_add(*count))
            .ok_or(ClientError::InvalidSupportBundle)?;
        let outcome_total = [
            metric.succeeded_total,
            metric.rejected_total,
            metric.timed_out_total,
            metric.cancelled_total,
            metric.failed_total,
            metric.abandoned_total,
        ]
        .into_iter()
        .try_fold(0_u64, |total, count| total.checked_add(count))
        .ok_or(ClientError::InvalidSupportBundle)?;
        if metric.method != method
            || metric.duration_us.upper_bounds_us != DURATION_BUCKET_UPPER_US
            || bucket_total != metric.duration_us.count
            || outcome_total != metric.duration_us.count
        {
            return Err(ClientError::InvalidSupportBundle);
        }
    }
    Ok(())
}

fn expected_control_methods(schema_version: u32) -> &'static [ControlMethod] {
    const V2_METHODS: &[ControlMethod] = &[
        ControlMethod::Unknown,
        ControlMethod::Health,
        ControlMethod::DiagnosticsQuick,
        ControlMethod::SupportBundle,
        ControlMethod::OperationSubmit,
        ControlMethod::OperationStatus,
        ControlMethod::OperationCancel,
        ControlMethod::OperationLeaseRenew,
    ];
    if schema_version == PREVIOUS_SUPPORT_BUNDLE_SCHEMA_VERSION {
        V2_METHODS
    } else {
        &ControlMethod::ALL
    }
}

fn sequences_increase<T>(records: &[T], sequence: impl Fn(&T) -> u64) -> bool {
    records
        .windows(2)
        .all(|pair| sequence(&pair[0]) < sequence(&pair[1]))
}

fn hex_sha256(bytes: &[u8]) -> Result<String, ClientError> {
    use std::fmt::Write as _;

    let digest: [u8; 32] = Sha256::digest(bytes);
    let mut encoded = String::with_capacity(64);
    for byte in digest {
        write!(&mut encoded, "{byte:02x}").map_err(|_| ClientError::InvalidSupportBundle)?;
    }
    Ok(encoded)
}

fn parse_daemon_lifecycle(value: i32) -> Result<DaemonLifecycle, ClientError> {
    match daemon::DaemonLifecycle::try_from(value)
        .map_err(|_| ClientError::InvalidDaemonLifecycle)?
    {
        daemon::DaemonLifecycle::Starting => Ok(DaemonLifecycle::Starting),
        daemon::DaemonLifecycle::Ready => Ok(DaemonLifecycle::Ready),
        daemon::DaemonLifecycle::Draining => Ok(DaemonLifecycle::Draining),
        daemon::DaemonLifecycle::Faulted => Ok(DaemonLifecycle::Faulted),
        daemon::DaemonLifecycle::Stopped => Ok(DaemonLifecycle::Stopped),
        daemon::DaemonLifecycle::Unspecified => Err(ClientError::InvalidDaemonLifecycle),
    }
}

fn parse_operation_status_for_minor(
    status: Option<daemon::OperationStatus>,
    selected_protocol_minor: u32,
) -> Result<OperationStatus, ClientError> {
    let status = status.ok_or(ClientError::MissingOperation)?;
    let operation = parse_operation(status.operation)?;
    let state = daemon::OperationState::try_from(status.state)
        .map_err(|_| ClientError::InvalidOperationState)?;
    let state = match state {
        daemon::OperationState::Queued => OperationState::Queued,
        daemon::OperationState::Running => OperationState::Running,
        daemon::OperationState::Cancelling => OperationState::Cancelling,
        daemon::OperationState::Succeeded => OperationState::Succeeded,
        daemon::OperationState::Failed => OperationState::Failed,
        daemon::OperationState::Interrupted => OperationState::Interrupted,
        daemon::OperationState::Cancelled => OperationState::Cancelled,
        daemon::OperationState::Unspecified => return Err(ClientError::InvalidOperationState),
    };
    let kind = match daemon::OperationKind::try_from(status.kind)
        .map_err(|_| ClientError::InvalidOperationKind)?
    {
        daemon::OperationKind::ControlProbe => OperationKind::ControlProbe,
        daemon::OperationKind::RepositoryIndex => OperationKind::RepositoryIndex,
        daemon::OperationKind::Recovery => OperationKind::Recovery,
        daemon::OperationKind::Unspecified => return Err(ClientError::InvalidOperationKind),
    };
    let stage = match daemon::OperationStage::try_from(status.stage)
        .map_err(|_| ClientError::InvalidOperationStage)?
    {
        daemon::OperationStage::Accepted => OperationStage::Accepted,
        daemon::OperationStage::Executing => OperationStage::Executing,
        daemon::OperationStage::Cleanup => OperationStage::Cleanup,
        daemon::OperationStage::Unspecified => return Err(ClientError::InvalidOperationStage),
    };
    let recovery_class = match daemon::RecoveryClass::try_from(status.recovery_class)
        .map_err(|_| ClientError::InvalidRecoveryClass)?
    {
        daemon::RecoveryClass::NotApplicable => RecoveryClass::NotApplicable,
        daemon::RecoveryClass::InterruptedByRestart => RecoveryClass::InterruptedByRestart,
        daemon::RecoveryClass::DeadlineElapsed => RecoveryClass::DeadlineElapsed,
        daemon::RecoveryClass::LeaseExpired => RecoveryClass::LeaseExpired,
        daemon::RecoveryClass::Unspecified => return Err(ClientError::InvalidRecoveryClass),
    };
    let error = status
        .error
        .map(|error| parse_public_error_for_minor(error, selected_protocol_minor))
        .transpose()?;
    if (state == OperationState::Failed) != error.is_some()
        || error
            .as_ref()
            .and_then(PublicError::operation)
            .is_some_and(|error_operation| error_operation != operation)
        || (state == OperationState::Interrupted)
            == (recovery_class == RecoveryClass::NotApplicable)
        || status.deadline_unix_ms == Some(0)
        || status.lease_expires_unix_ms == Some(0)
        || status.detached == status.lease_expires_unix_ms.is_some()
        || (status.total_units != 0 && status.completed_units > status.total_units)
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let plan_hash: [u8; 32] = status
        .plan_hash
        .try_into()
        .map_err(|_| ClientError::InvalidPlanHash)?;
    Ok(OperationStatus {
        operation,
        state,
        revision: status.revision,
        completed_units: status.completed_units,
        total_units: status.total_units,
        error,
        kind,
        stage,
        plan_hash,
        detached: status.detached,
        cancellation_requested: status.cancellation_requested,
        deadline_unix_ms: status.deadline_unix_ms,
        lease_expires_unix_ms: status.lease_expires_unix_ms,
        recovery_class,
    })
}

fn parse_operation(operation: Option<common::OperationId>) -> Result<OperationId, ClientError> {
    let bytes: [u8; 16] = operation
        .ok_or(ClientError::MissingOperation)?
        .value
        .try_into()
        .map_err(|_| ClientError::InvalidIdentifier)?;
    Ok(OperationId::from_bytes(bytes))
}

fn operation_to_wire(operation: OperationId) -> common::OperationId {
    common::OperationId {
        value: operation.as_bytes().to_vec(),
    }
}

#[cfg(test)]
fn parse_expected_operation_status(
    status: Option<daemon::OperationStatus>,
    expected: OperationId,
) -> Result<OperationStatus, ClientError> {
    parse_expected_operation_status_for_minor(status, expected, CURRENT_PROTOCOL_MINOR)
}

fn parse_expected_operation_status_for_minor(
    status: Option<daemon::OperationStatus>,
    expected: OperationId,
    selected_protocol_minor: u32,
) -> Result<OperationStatus, ClientError> {
    let status = parse_operation_status_for_minor(status, selected_protocol_minor)?;
    if status.operation != expected {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(status)
}

const fn first_slice_schema() -> common::ContractVersion {
    common::ContractVersion { major: 1, minor: 0 }
}

fn require_first_slice_response_schema(
    schema: Option<common::ContractVersion>,
) -> Result<(), ClientError> {
    if schema == Some(first_slice_schema()) {
        Ok(())
    } else {
        Err(ClientError::InvalidResponseSchema)
    }
}

fn build_repository_index_request(
    root: &str,
    operation: OperationId,
    detached: bool,
    mode: RepositoryIndexMode,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if root.is_empty() || root.len() > 4096 || root.as_bytes().contains(&0) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(daemon::request_envelope::Request::RepositoryIndex(
        daemon::RepositoryIndexRequest {
            schema_version: Some(first_slice_schema()),
            root: root.to_owned(),
            operation: Some(operation_to_wire(operation)),
            detached,
            mode: match mode {
                RepositoryIndexMode::Auto => {
                    daemon::RepositoryIndexMode::RepositoryIndexAuto as i32
                }
                RepositoryIndexMode::Structural => {
                    daemon::RepositoryIndexMode::RepositoryIndexStructural as i32
                }
                RepositoryIndexMode::Deep => {
                    daemon::RepositoryIndexMode::RepositoryIndexDeep as i32
                }
                RepositoryIndexMode::Rebuild => {
                    daemon::RepositoryIndexMode::RepositoryIndexRebuild as i32
                }
            },
        },
    ))
}

fn build_repository_operation_status_request(
    operation: OperationId,
    action: RepositoryOperationAction,
    wait_ms: Option<u32>,
    after_revision: Option<u64>,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if wait_ms.is_some_and(|wait| wait > 30_000) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(
        daemon::request_envelope::Request::RepositoryOperationStatus(
            daemon::RepositoryOperationStatusRequest {
                schema_version: Some(first_slice_schema()),
                operation: Some(operation_to_wire(operation)),
                action: match action {
                    RepositoryOperationAction::Get => {
                        daemon::RepositoryOperationAction::RepositoryOperationGet as i32
                    }
                    RepositoryOperationAction::Cancel => {
                        daemon::RepositoryOperationAction::RepositoryOperationCancel as i32
                    }
                },
                wait_ms,
                after_revision,
            },
        ),
    )
}

fn operation_status_request_options(wait_ms: Option<u32>) -> Result<RequestOptions, ClientError> {
    let wait = Duration::from_millis(u64::from(wait_ms.unwrap_or(0)));
    if wait < DEFAULT_REQUEST_TIMEOUT {
        return Ok(RequestOptions::new());
    }
    let timeout = wait
        .checked_add(Duration::from_millis(250))
        .unwrap_or(RequestTimeout::MAXIMUM)
        .min(RequestTimeout::MAXIMUM);
    Ok(RequestOptions::new().with_timeout(RequestTimeout::new(timeout)?))
}

#[expect(
    clippy::too_many_arguments,
    reason = "the wire request carries independent repository, query, filter, and page dimensions"
)]
fn build_code_locate_request(
    repository: RepositoryId,
    generation: GenerationSelector,
    query: &str,
    mode: LocateMode,
    languages: &[String],
    path_prefixes: &[String],
    maximum_results: u32,
    page_offset: u64,
) -> Result<daemon::request_envelope::Request, ClientError> {
    build_code_locate_request_with_kinds(
        repository,
        generation,
        query,
        mode,
        languages,
        path_prefixes,
        None,
        maximum_results,
        page_offset,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "the wire request carries independent repository, query, filter, and page dimensions"
)]
fn build_code_locate_request_with_kinds(
    repository: RepositoryId,
    generation: GenerationSelector,
    query: &str,
    mode: LocateMode,
    languages: &[String],
    path_prefixes: &[String],
    kinds: Option<&[String]>,
    maximum_results: u32,
    page_offset: u64,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if query.is_empty()
        || query.len() > 2048
        || !(1..=200).contains(&maximum_results)
        || !valid_language_filter(languages)
        || !valid_path_filter(path_prefixes)
        || kinds.is_some_and(|kinds| !rootlight_protocol::valid_code_locate_kind_filter(kinds))
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(daemon::request_envelope::Request::CodeLocate(
        daemon::CodeLocateRequest {
            schema_version: Some(first_slice_schema()),
            repository: Some(repository_to_wire(repository)),
            generation: Some(generation_selector_to_wire(generation)),
            query: query.to_owned(),
            mode: locate_mode_to_wire(mode) as i32,
            maximum_results,
            page_offset,
            languages: languages.to_vec(),
            path_prefixes: path_prefixes.to_vec(),
            kind_filter: kinds.map(|kinds| daemon::CodeLocateKindFilter {
                kinds: kinds.to_vec(),
            }),
        },
    ))
}

fn valid_path_filter(paths: &[String]) -> bool {
    paths.len() <= 256
        && paths.windows(2).all(|pair| pair[0] < pair[1])
        && paths.iter().all(|path| {
            !path.is_empty()
                && path.len() <= 8_192
                && !path.starts_with('/')
                && !path
                    .bytes()
                    .any(|byte| matches!(byte, b'\0' | b'\\' | b':'))
                && path
                    .split('/')
                    .all(|segment| !segment.is_empty() && !matches!(segment, "." | ".."))
        })
}

fn valid_language_filter(languages: &[String]) -> bool {
    languages.len() <= MAX_CODE_LOCATE_LANGUAGES
        && languages.windows(2).all(|pair| pair[0] < pair[1])
        && languages.iter().all(|language| {
            !language.is_empty()
                && language.len() <= MAX_CODE_LOCATE_LANGUAGE_BYTES
                && language.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'_' | b'-' | b'.' | b'+' | b'#')
                })
        })
}

fn build_symbol_explain_request(
    repository: RepositoryId,
    generation: GenerationSelector,
    symbols: &[SymbolId],
    projection: &SymbolExplainProjection,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if symbols.is_empty()
        || symbols.len() > 16
        || symbols
            .iter()
            .enumerate()
            .any(|(index, symbol)| symbols[..index].contains(symbol))
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if projection.sections.len() > 10
        || projection
            .sections
            .iter()
            .any(|section| section.is_empty() || section.len() > 32)
        || projection
            .relation_sample_limit
            .is_some_and(|limit| limit > MAX_SYMBOL_RELATION_SAMPLES_PER_KIND)
        || projection
            .source_preview_lines
            .is_some_and(|lines| lines > 40)
        || !matches!(
            projection.include_provenance.as_str(),
            "none" | "compact" | "full"
        )
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(daemon::request_envelope::Request::SymbolExplain(
        daemon::SymbolExplainRequest {
            schema_version: Some(first_slice_schema()),
            repository: Some(repository_to_wire(repository)),
            generation: Some(generation_selector_to_wire(generation)),
            symbols: symbols.iter().copied().map(symbol_to_wire).collect(),
            sections: projection.sections.clone(),
            relation_sample_limit: projection.relation_sample_limit.map(u32::from),
            source_preview_lines: projection.source_preview_lines.map(u32::from),
            include_provenance: projection.include_provenance.clone(),
        },
    ))
}

fn build_source_read_request(
    repository: RepositoryId,
    generation: GenerationSelector,
    references: &[SourceReference],
    projection: SourceReadOptions,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if references.is_empty()
        || references.len() > 32
        || references.iter().enumerate().any(|(index, reference)| {
            reference.repository != repository
                || matches!(
                    generation,
                    GenerationSelector::Generation(selected)
                        if reference.generation != selected
                )
                || references[..index].contains(reference)
        })
        || references
            .windows(2)
            .any(|pair| pair[0].generation != pair[1].generation)
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(daemon::request_envelope::Request::SourceRead(
        daemon::SourceReadRequest {
            schema_version: Some(first_slice_schema()),
            repository: Some(repository_to_wire(repository)),
            generation: Some(generation_selector_to_wire(generation)),
            references: references.iter().map(source_reference_to_wire).collect(),
            context_lines_before: u32::from(projection.context_lines_before),
            context_lines_after: u32::from(projection.context_lines_after),
            merge_overlaps: projection.merge_overlaps,
            include_line_numbers: Some(projection.include_line_numbers),
            maximum_text_bytes_per_chunk: None,
            encoding: match projection.encoding {
                SourceEncoding::Utf8 => daemon::SourceReadEncoding::Utf8 as i32,
                SourceEncoding::Bytes => daemon::SourceReadEncoding::Bytes as i32,
            },
        },
    ))
}

fn build_repository_list_request(
    max_results: Option<u32>,
    query: Option<&str>,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if max_results.is_some_and(|max| !(1..=1000).contains(&max)) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if query.is_some_and(|query| query.len() > 2048 || query.as_bytes().contains(&0)) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(daemon::request_envelope::Request::RepositoryList(
        daemon::RepositoryListRequest {
            max_results,
            query: query.map(str::to_owned),
        },
    ))
}

fn normalize_repository_catalog_query(query: Option<&str>) -> Result<Option<String>, ClientError> {
    let Some(query) = query else {
        return Ok(None);
    };
    if query.chars().count() > MAX_REPOSITORY_CATALOG_QUERY_CHARS || query.as_bytes().contains(&0) {
        return Err(ClientError::InvalidRepositoryCatalogRequest);
    }
    let normalized = canonical_case_fold(query);
    if normalized.len() > MAX_REPOSITORY_CATALOG_QUERY_BYTES {
        return Err(ClientError::InvalidRepositoryCatalogRequest);
    }
    Ok((!normalized.is_empty()).then_some(normalized))
}

fn validate_repository_catalog_sort_key(bytes: &[u8]) -> Result<(), ClientError> {
    if !(MIN_REPOSITORY_CATALOG_SORT_KEY_BYTES..=MAX_REPOSITORY_CATALOG_SORT_KEY_BYTES)
        .contains(&bytes.len())
    {
        return Err(ClientError::InvalidRepositoryCatalogRequest);
    }
    let length_bytes: [u8; 2] = bytes
        .get(..2)
        .ok_or(ClientError::InvalidRepositoryCatalogRequest)?
        .try_into()
        .map_err(|_| ClientError::InvalidRepositoryCatalogRequest)?;
    let name_len = usize::from(u16::from_le_bytes(length_bytes));
    if name_len > MAX_REPOSITORY_CATALOG_QUERY_BYTES || bytes.len() != 2 + name_len + 16 {
        return Err(ClientError::InvalidRepositoryCatalogRequest);
    }
    let name_bytes = bytes
        .get(2..2 + name_len)
        .ok_or(ClientError::InvalidRepositoryCatalogRequest)?;
    let name = std::str::from_utf8(name_bytes)
        .map_err(|_| ClientError::InvalidRepositoryCatalogRequest)?;
    let canonical = canonical_case_fold(name);
    if canonical != name
        || name
            .chars()
            .any(|character| character.is_control() || matches!(character, '/' | '\\'))
    {
        return Err(ClientError::InvalidRepositoryCatalogRequest);
    }
    Ok(())
}

fn build_repository_catalog_page_request(
    request: &RepositoryCatalogPageRequest,
) -> daemon::request_envelope::Request {
    daemon::request_envelope::Request::RepositoryCatalogPage(daemon::RepositoryCatalogPageRequest {
        page_size: u32::from(request.page_size),
        normalized_query: request.normalized_query.clone(),
        states: request
            .states
            .iter()
            .flatten()
            .map(|state| state.as_wire_label().to_owned())
            .collect(),
        snapshot: request.snapshot_id.map(repository_catalog_snapshot_to_wire),
        after: request
            .after
            .as_ref()
            .map(repository_catalog_sort_key_to_wire),
        sort_version: REPOSITORY_CATALOG_SORT_VERSION,
        states_present: request.states.is_some(),
    })
}

fn build_repository_rename_request(
    repository: RepositoryId,
    alias: &str,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if !repository_catalog_label_is_safe(alias, false) {
        return Err(ClientError::InvalidRepositoryCatalogRequest);
    }
    Ok(
        daemon::request_envelope::Request::RepositoryCatalogMutation(
            daemon::RepositoryCatalogMutationRequest {
                repository: Some(repository_to_wire(repository)),
                mutation: Some(
                    daemon::repository_catalog_mutation_request::Mutation::Alias(alias.to_owned()),
                ),
            },
        ),
    )
}

fn build_repository_delete_request(repository: RepositoryId) -> daemon::request_envelope::Request {
    daemon::request_envelope::Request::RepositoryCatalogMutation(
        daemon::RepositoryCatalogMutationRequest {
            repository: Some(repository_to_wire(repository)),
            mutation: Some(
                daemon::repository_catalog_mutation_request::Mutation::Delete(
                    daemon::RepositoryCatalogDelete {},
                ),
            ),
        },
    )
}

fn build_repository_status_request(
    request: RepositoryStatusRequest,
) -> daemon::request_envelope::Request {
    daemon::request_envelope::Request::RepositoryStatus(daemon::RepositoryStatusRequest {
        repository: Some(repository_to_wire(request.repository)),
        generation: Some(generation_selector_to_wire(request.generation)),
        coverage_detail: request.coverage_detail.as_wire_label().to_owned(),
        include_operations: request.include_operations,
        require_freshness: request.require_freshness.as_wire_label().to_owned(),
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "each argument is one bounded relationships query dimension"
)]
fn build_symbol_relationships_request(
    repository: RepositoryId,
    generation: GenerationSelector,
    seeds: &[SymbolId],
    relations: &[String],
    direction: Option<&str>,
    min_confidence: Option<u16>,
    max_results: Option<u16>,
    page_offset: u64,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if seeds.is_empty()
        || seeds.len() > 64
        || seeds
            .iter()
            .enumerate()
            .any(|(index, seed)| seeds[..index].contains(seed))
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if relations.is_empty()
        || relations.len() > 16
        || relations.iter().any(|relation| {
            relation.is_empty() || relation.len() > 32 || relation.as_bytes().contains(&0)
        })
        || relations
            .iter()
            .enumerate()
            .any(|(index, relation)| relations[..index].contains(relation))
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if direction.is_some_and(|direction| {
        direction.is_empty() || direction.len() > 16 || direction.as_bytes().contains(&0)
    }) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if min_confidence.is_some_and(|confidence| confidence > 1_000) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if max_results.is_some_and(|max| !(1..=500).contains(&max)) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(daemon::request_envelope::Request::SymbolRelationships(
        daemon::SymbolRelationshipsRequest {
            schema_version: Some(first_slice_schema()),
            repository: Some(repository_to_wire(repository)),
            generation: Some(generation_selector_to_wire(generation)),
            seeds: seeds.iter().copied().map(symbol_to_wire).collect(),
            relations: relations.to_vec(),
            direction: direction.map(str::to_owned),
            min_confidence: min_confidence.map(u32::from),
            // Pin the decoder's page size instead of inheriting a peer's
            // potentially different default for an omitted optional field.
            max_results: Some(u32::from(
                max_results.unwrap_or(DEFAULT_RELATIONSHIP_RESULTS),
            )),
            page_offset,
        },
    ))
}

fn repository_to_wire(repository: RepositoryId) -> common::RepositoryId {
    common::RepositoryId {
        value: repository.as_bytes().to_vec(),
    }
}

fn repository_catalog_snapshot_to_wire(
    snapshot: RepositoryCatalogSnapshotId,
) -> daemon::RepositoryCatalogSnapshotId {
    daemon::RepositoryCatalogSnapshotId {
        value: snapshot.as_bytes().to_vec(),
    }
}

fn repository_catalog_sort_key_to_wire(
    sort_key: &RepositoryCatalogSortKey,
) -> daemon::RepositoryCatalogSortKey {
    daemon::RepositoryCatalogSortKey {
        value: sort_key.as_bytes().to_vec(),
    }
}

fn generation_to_wire(generation: GenerationId) -> common::GenerationId {
    common::GenerationId {
        value: generation.as_bytes().to_vec(),
    }
}

fn symbol_to_wire(symbol: SymbolId) -> common::SymbolId {
    common::SymbolId {
        value: symbol.as_bytes().to_vec(),
    }
}

fn file_to_wire(file: FileId) -> common::FileId {
    common::FileId {
        value: file.as_bytes().to_vec(),
    }
}

fn content_hash_to_wire(content_hash: ContentHash) -> common::ContentHash {
    common::ContentHash {
        value: content_hash.as_bytes().to_vec(),
    }
}

fn generation_selector_to_wire(selector: GenerationSelector) -> daemon::GenerationSelector {
    daemon::GenerationSelector {
        selector: Some(match selector {
            GenerationSelector::Active => daemon::generation_selector::Selector::Active(true),
            GenerationSelector::Generation(generation) => {
                daemon::generation_selector::Selector::Generation(generation_to_wire(generation))
            }
        }),
    }
}

const fn locate_mode_to_wire(mode: LocateMode) -> daemon::FirstSliceLocateMode {
    match mode {
        LocateMode::Exact => daemon::FirstSliceLocateMode::FirstSliceLocateExact,
        LocateMode::Prefix => daemon::FirstSliceLocateMode::FirstSliceLocatePrefix,
        LocateMode::Text => daemon::FirstSliceLocateMode::FirstSliceLocateText,
        LocateMode::SafeRegex => daemon::FirstSliceLocateMode::FirstSliceLocateSafeRegex,
        LocateMode::Glob => daemon::FirstSliceLocateMode::FirstSliceLocateGlob,
    }
}

fn source_reference_to_wire(reference: &SourceReference) -> daemon::FirstSliceSourceRef {
    daemon::FirstSliceSourceRef {
        repository: Some(repository_to_wire(reference.repository)),
        generation: Some(generation_to_wire(reference.generation)),
        file: Some(file_to_wire(reference.file)),
        start_byte: reference.start_byte,
        end_byte: reference.end_byte,
        content_hash: Some(content_hash_to_wire(reference.content_hash)),
        start_line: reference.start_line,
        end_line: reference.end_line,
    }
}

#[cfg(test)]
fn parse_repository_index(
    response: daemon::RepositoryIndexResponse,
    expected_operation: OperationId,
) -> Result<RepositoryIndex, ClientError> {
    parse_repository_index_for_minor(response, expected_operation, CURRENT_PROTOCOL_MINOR)
}

fn parse_repository_index_for_minor(
    response: daemon::RepositoryIndexResponse,
    expected_operation: OperationId,
    selected_protocol_minor: u32,
) -> Result<RepositoryIndex, ClientError> {
    require_first_slice_response_schema(response.schema_version)?;
    let operation = parse_operation(response.operation)?;
    let state = parse_operation_state(response.state)?;
    let mode = match daemon::RepositoryIndexMode::try_from(response.mode)
        .map_err(|_| ClientError::InvalidResponseCorrelation)?
    {
        daemon::RepositoryIndexMode::RepositoryIndexStructural => RepositoryIndexMode::Structural,
        daemon::RepositoryIndexMode::RepositoryIndexDeep => RepositoryIndexMode::Deep,
        daemon::RepositoryIndexMode::RepositoryIndexRebuild if selected_protocol_minor >= 16 => {
            RepositoryIndexMode::Rebuild
        }
        daemon::RepositoryIndexMode::RepositoryIndexRebuild => {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        daemon::RepositoryIndexMode::RepositoryIndexAuto
        | daemon::RepositoryIndexMode::Unspecified => {
            return Err(ClientError::InvalidResponseCorrelation);
        }
    };
    let selected_analysis_mode =
        match daemon::RepositoryIndexAnalysisMode::try_from(response.selected_analysis_mode)
            .map_err(|_| ClientError::InvalidResponseCorrelation)?
        {
            daemon::RepositoryIndexAnalysisMode::Unspecified => None,
            daemon::RepositoryIndexAnalysisMode::RepositoryIndexAnalysisStructural
                if selected_protocol_minor >= 16 =>
            {
                Some(RepositoryIndexAnalysisMode::Structural)
            }
            daemon::RepositoryIndexAnalysisMode::RepositoryIndexAnalysisDeep
                if selected_protocol_minor >= 16 =>
            {
                Some(RepositoryIndexAnalysisMode::Deep)
            }
            daemon::RepositoryIndexAnalysisMode::RepositoryIndexAnalysisStructural
            | daemon::RepositoryIndexAnalysisMode::RepositoryIndexAnalysisDeep => {
                return Err(ClientError::InvalidResponseCorrelation);
            }
        };
    let published_generation = response
        .published_generation
        .map(parse_generation)
        .transpose()?;
    let semantic_operation = response
        .semantic_operation
        .map(|operation| parse_operation(Some(operation)))
        .transpose()?;
    let parent_generation = response
        .parent_generation
        .map(parse_generation)
        .transpose()?;
    let diagnostics = parse_repository_index_diagnostics(response.diagnostics)?;
    if operation != expected_operation
        || !rootlight_protocol::valid_repository_index_source_counts(
            response.discovered_inputs,
            response.indexed_files,
            response.extracted_files,
        )
        || (response.extracted_files != 0
            && selected_protocol_minor < rootlight_protocol::EXTRACTED_SOURCE_COUNTS_PROTOCOL_MINOR)
        || semantic_operation == Some(operation)
        || semantic_operation.is_some() && state != OperationState::Succeeded
        || (mode == RepositoryIndexMode::Rebuild) != selected_analysis_mode.is_some()
        || parent_generation.is_some() && parent_generation == published_generation
        || state != OperationState::Succeeded && !diagnostics.is_empty()
        || match state {
            OperationState::Succeeded => published_generation.is_none(),
            OperationState::Queued
            | OperationState::Running
            | OperationState::Cancelling
            | OperationState::Failed
            | OperationState::Interrupted
            | OperationState::Cancelled => published_generation.is_some(),
        }
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(RepositoryIndex {
        repository: parse_repository(
            response
                .repository
                .ok_or(ClientError::InvalidResponseCorrelation)?,
        )?,
        operation,
        semantic_operation,
        state,
        revision: response.revision,
        mode,
        selected_analysis_mode,
        parent_generation,
        published_generation,
        discovered_inputs: response.discovered_inputs,
        indexed_files: response.indexed_files,
        extracted_files: response.extracted_files,
        entities: response.entities,
        elapsed_micros: response.elapsed_micros,
        estimated_disk_bytes: response.estimated_disk_bytes,
        diagnostics,
    })
}

fn parse_repository_index_diagnostics(
    diagnostics: Vec<daemon::RepositoryIndexDiagnostic>,
) -> Result<Vec<RepositoryIndexDiagnostic>, ClientError> {
    if !rootlight_protocol::valid_repository_index_diagnostics(&diagnostics) {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut parsed = Vec::new();
    parsed
        .try_reserve_exact(diagnostics.len())
        .map_err(|_| ClientError::InvalidResponseCorrelation)?;
    parsed.extend(
        diagnostics
            .into_iter()
            .map(|diagnostic| RepositoryIndexDiagnostic {
                code: diagnostic.code,
                message: diagnostic.message,
            }),
    );
    Ok(parsed)
}

#[cfg(test)]
fn parse_repository_operation_status(
    response: daemon::RepositoryOperationStatusResponse,
    expected_operation: OperationId,
) -> Result<RepositoryOperationStatus, ClientError> {
    parse_repository_operation_status_for_minor(
        response,
        expected_operation,
        CURRENT_PROTOCOL_MINOR,
    )
}

fn parse_repository_operation_status_for_minor(
    response: daemon::RepositoryOperationStatusResponse,
    expected_operation: OperationId,
    selected_protocol_minor: u32,
) -> Result<RepositoryOperationStatus, ClientError> {
    parse_repository_operation_status_with_completion_for_minor(
        response,
        expected_operation,
        selected_protocol_minor,
    )
    .map(|(status, _)| status)
}

fn parse_repository_operation_status_with_completion_for_minor(
    response: daemon::RepositoryOperationStatusResponse,
    expected_operation: OperationId,
    selected_protocol_minor: u32,
) -> Result<(RepositoryOperationStatus, Option<RepositoryIndexCompletion>), ClientError> {
    require_first_slice_response_schema(response.schema_version)?;
    let evidence_wire = RepositoryOperationEvidenceWire::from(&response);
    let operation = parse_expected_operation_status_for_minor(
        response.operation,
        expected_operation,
        selected_protocol_minor,
    )?;
    if !matches!(
        operation.kind,
        OperationKind::RepositoryIndex | OperationKind::Recovery
    ) {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let published_generation = response
        .published_generation
        .map(parse_generation)
        .transpose()?;
    let semantic_operation = response
        .semantic_operation
        .map(|operation| parse_operation(Some(operation)))
        .transpose()?;
    let planning = parse_repository_operation_planning(
        response.planning,
        operation.kind,
        operation.state,
        selected_protocol_minor,
    )?;
    let evidence = parse_repository_operation_evidence(
        operation.kind,
        operation.state,
        evidence_wire,
        selected_protocol_minor,
    )?;
    if let (Some(planning), Some(evidence)) = (&planning, &evidence)
        && (planning.build_strategy != evidence.build_strategy
            || planning.fallback_reason != evidence.fallback_reason
            || evidence.invalidated_units > planning.estimated_analysis_units
            || evidence.rebuilt_files > planning.estimated_files
            || evidence.rebuilt_facts > planning.estimated_facts
            || evidence.newly_written_bytes > planning.estimated_durable_bytes)
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let index_stage =
        parse_repository_index_stage(response.index_stage, operation.state, operation.stage)?;
    let coherent = match (operation.kind, operation.state) {
        (
            OperationKind::RepositoryIndex,
            OperationState::Queued | OperationState::Running | OperationState::Cancelling,
        ) => {
            published_generation.is_none()
                && semantic_operation.is_none()
                && evidence.is_none()
                && index_stage != "complete"
        }
        (OperationKind::RepositoryIndex, OperationState::Succeeded) => {
            published_generation.is_some()
                && semantic_operation != Some(expected_operation)
                && response.retry_after_ms.is_none()
                && index_stage == "complete"
        }
        (
            OperationKind::RepositoryIndex,
            OperationState::Failed | OperationState::Interrupted | OperationState::Cancelled,
        ) => {
            published_generation.is_none()
                && semantic_operation.is_none()
                && evidence.is_none()
                && response.retry_after_ms.is_none()
        }
        (
            OperationKind::Recovery,
            OperationState::Queued | OperationState::Running | OperationState::Cancelling,
        ) => {
            published_generation.is_none()
                && semantic_operation.is_none()
                && evidence.is_none()
                && index_stage != "complete"
        }
        (OperationKind::Recovery, OperationState::Succeeded) => {
            published_generation.is_none()
                && semantic_operation.is_none()
                && evidence.is_none()
                && response.retry_after_ms.is_none()
                && index_stage == "complete"
        }
        (
            OperationKind::Recovery,
            OperationState::Failed | OperationState::Interrupted | OperationState::Cancelled,
        ) => {
            published_generation.is_none()
                && semantic_operation.is_none()
                && evidence.is_none()
                && response.retry_after_ms.is_none()
        }
        (OperationKind::ControlProbe, _) => false,
    };
    if !coherent {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let completion = response
        .index_completion
        .map(|completion| {
            parse_repository_index_completion(completion, &operation, selected_protocol_minor)
        })
        .transpose()?;
    let status = RepositoryOperationStatus {
        operation,
        published_generation,
        semantic_operation,
        started_unix_ms: response.started_unix_ms,
        peak_rss_bytes: response.peak_rss_bytes,
        written_bytes: response.written_bytes,
        files_examined: response.files_examined,
        bytes_examined: response.bytes_examined,
        index_stage,
        retry_after_ms: response.retry_after_ms,
        evidence,
        planning,
    };
    Ok((status, completion))
}

fn parse_repository_index_completion(
    completion: daemon::RepositoryIndexCompletion,
    operation: &OperationStatus,
    selected_protocol_minor: u32,
) -> Result<RepositoryIndexCompletion, ClientError> {
    if selected_protocol_minor < rootlight_protocol::INDEX_COMPLETION_SUMMARY_PROTOCOL_MINOR
        || operation.kind != OperationKind::RepositoryIndex
        || operation.state != OperationState::Succeeded
        || !rootlight_protocol::valid_repository_index_source_counts(
            completion.discovered_inputs,
            completion.indexed_files,
            completion.extracted_files,
        )
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(RepositoryIndexCompletion {
        repository: parse_repository(
            completion
                .repository
                .ok_or(ClientError::InvalidResponseCorrelation)?,
        )?,
        discovered_inputs: completion.discovered_inputs,
        indexed_files: completion.indexed_files,
        extracted_files: completion.extracted_files,
        entities: completion.entities,
        elapsed_micros: completion.elapsed_micros,
        diagnostics: parse_repository_index_diagnostics(completion.diagnostics)?,
    })
}

#[derive(Clone)]
struct RepositoryOperationEvidenceWire {
    build_strategy: i32,
    fallback_reason: Option<i32>,
    invalidated_units: u64,
    changed_inputs: u64,
    changed_files: u64,
    reused_files: u64,
    rebuilt_files: u64,
    reused_facts: u64,
    rebuilt_facts: u64,
    referenced_bytes: u64,
    newly_written_bytes: u64,
    reserved_memory_bytes: u64,
    owned_memory_bytes: u64,
    retained_durable_bytes: u64,
    invalidation_trace_json: Option<Vec<u8>>,
    fact_work: Option<daemon::RepositoryIncrementalFactWorkEvidence>,
}

impl From<&daemon::RepositoryOperationStatusResponse> for RepositoryOperationEvidenceWire {
    fn from(response: &daemon::RepositoryOperationStatusResponse) -> Self {
        Self {
            build_strategy: response.build_strategy,
            fallback_reason: response.fallback_reason,
            invalidated_units: response.invalidated_units,
            changed_inputs: response.changed_inputs,
            changed_files: response.changed_files,
            reused_files: response.reused_files,
            rebuilt_files: response.rebuilt_files,
            reused_facts: response.reused_facts,
            rebuilt_facts: response.rebuilt_facts,
            referenced_bytes: response.referenced_bytes,
            newly_written_bytes: response.newly_written_bytes,
            reserved_memory_bytes: response.reserved_memory_bytes,
            owned_memory_bytes: response.owned_memory_bytes,
            retained_durable_bytes: response.retained_durable_bytes,
            invalidation_trace_json: response.invalidation_trace_json.clone(),
            fact_work: response.fact_work.clone(),
        }
    }
}

fn parse_repository_operation_planning(
    response: Option<daemon::RepositoryOperationPlanning>,
    kind: OperationKind,
    state: OperationState,
    selected_protocol_minor: u32,
) -> Result<Option<RepositoryOperationPlanning>, ClientError> {
    let Some(response) = response else {
        return Ok(None);
    };
    if selected_protocol_minor < REPOSITORY_OPERATION_PLANNING_PROTOCOL_MINOR
        || kind != OperationKind::RepositoryIndex
        || state == OperationState::Queued
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let build_strategy =
        parse_repository_build_strategy(response.build_strategy, selected_protocol_minor)?;
    let fallback_reason = parse_repository_fallback_reason(response.fallback_reason)?;
    if (build_strategy == RepositoryBuildStrategy::ConservativeRepositoryRebuild)
        != fallback_reason.is_some()
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let keys = response
        .dependency_keys
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    let samples = keys
        .samples
        .into_iter()
        .map(parse_repository_planning_dependency_key)
        .collect::<Result<Vec<_>, _>>()?;
    let sample_count =
        u64::try_from(samples.len()).map_err(|_| ClientError::InvalidResponseCorrelation)?;
    if samples.len() > MAX_REPOSITORY_PLANNING_DEPENDENCY_KEYS
        || sample_count > keys.total
        || keys.complete != (sample_count == keys.total)
        || !samples.windows(2).all(|pair| pair[0] < pair[1])
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(Some(RepositoryOperationPlanning {
        build_strategy,
        fallback_reason,
        estimated_analysis_units: response.estimated_analysis_units,
        estimated_files: response.estimated_files,
        estimated_facts: response.estimated_facts,
        estimated_cost_units: response.estimated_cost_units,
        estimated_durable_bytes: response.estimated_durable_bytes,
        dependency_keys: RepositoryPlanningDependencyKeys {
            total: keys.total,
            samples,
            complete: keys.complete,
        },
    }))
}

fn parse_repository_planning_dependency_key(
    key: daemon::RepositoryPlanningDependencyKey,
) -> Result<RepositoryPlanningDependencyKey, ClientError> {
    use daemon::repository_planning_dependency_key::Subject;

    let kind = daemon::RepositoryPlanningDependencyKind::try_from(key.kind)
        .map_err(|_| ClientError::InvalidResponseCorrelation)?;
    match (kind, key.subject) {
        (
            daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencyFileContent,
            Some(Subject::File(file)),
        ) => Ok(RepositoryPlanningDependencyKey::FileContent(parse_file(
            Some(file),
        )?)),
        (
            daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencyFilePath,
            Some(Subject::File(file)),
        ) => Ok(RepositoryPlanningDependencyKey::FilePath(parse_file(Some(
            file,
        ))?)),
        (
            daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencyFileParserRoute,
            Some(Subject::File(file)),
        ) => Ok(RepositoryPlanningDependencyKey::FileParserRoute(parse_file(
            Some(file),
        )?)),
        (
            daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencyPublicSurface,
            Some(Subject::Fact(fact)),
        ) => Ok(RepositoryPlanningDependencyKey::PublicSurface(
            parse_planning_fact(fact)?,
        )),
        (
            daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencyBodySummary,
            Some(Subject::Fact(fact)),
        ) => Ok(RepositoryPlanningDependencyKey::BodySummary(
            parse_planning_fact(fact)?,
        )),
        (
            daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencyImportSet,
            Some(Subject::Fact(fact)),
        ) => Ok(RepositoryPlanningDependencyKey::ImportSet(
            parse_planning_fact(fact)?,
        )),
        (
            daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencyBuildTarget,
            Some(Subject::Fact(fact)),
        ) => Ok(RepositoryPlanningDependencyKey::BuildTarget(
            parse_planning_fact(fact)?,
        )),
        (
            daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencyCompilerOptions,
            Some(Subject::Fact(fact)),
        ) => Ok(RepositoryPlanningDependencyKey::CompilerOptions(
            parse_planning_fact(fact)?,
        )),
        (
            daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencyDependencyVersion,
            Some(Subject::Fact(fact)),
        ) => Ok(RepositoryPlanningDependencyKey::DependencyVersion(
            parse_planning_fact(fact)?,
        )),
        (
            daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencyGrammarVersion,
            Some(Subject::Fact(fact)),
        ) => Ok(RepositoryPlanningDependencyKey::GrammarVersion(
            parse_planning_fact(fact)?,
        )),
        (
            daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencyAdapterVersion,
            Some(Subject::Fact(fact)),
        ) => Ok(RepositoryPlanningDependencyKey::AdapterVersion(
            parse_planning_fact(fact)?,
        )),
        (
            daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencyResolverVersion,
            None,
        ) => Ok(RepositoryPlanningDependencyKey::ResolverVersion),
        (
            daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencyConfigurationRevision,
            None,
        ) => Ok(RepositoryPlanningDependencyKey::ConfigurationRevision),
        (
            daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencySearchRevision,
            None,
        ) => Ok(RepositoryPlanningDependencyKey::SearchRevision),
        (
            daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencyDerivedPlan,
            Some(Subject::Fact(fact)),
        ) => Ok(RepositoryPlanningDependencyKey::DerivedPlan(
            parse_planning_fact(fact)?,
        )),
        _ => Err(ClientError::InvalidResponseCorrelation),
    }
}

fn parse_planning_fact(fact: common::AnalysisUnitId) -> Result<FactId, ClientError> {
    let bytes: [u8; 20] = fact
        .value
        .try_into()
        .map_err(|_| ClientError::InvalidIdentifier)?;
    Ok(FactId::from_bytes(bytes))
}

fn parse_repository_build_strategy(
    strategy: i32,
    selected_protocol_minor: u32,
) -> Result<RepositoryBuildStrategy, ClientError> {
    match daemon::RepositoryBuildStrategy::try_from(strategy)
        .map_err(|_| ClientError::InvalidResponseCorrelation)?
    {
        daemon::RepositoryBuildStrategy::RepositoryBuildInitial => {
            Ok(RepositoryBuildStrategy::Initial)
        }
        daemon::RepositoryBuildStrategy::RepositoryBuildDependencyDirected => {
            Ok(RepositoryBuildStrategy::DependencyDirected)
        }
        daemon::RepositoryBuildStrategy::RepositoryBuildConservativeRepositoryRebuild => {
            Ok(RepositoryBuildStrategy::ConservativeRepositoryRebuild)
        }
        daemon::RepositoryBuildStrategy::RepositoryBuildRetainedGeneration => {
            Ok(RepositoryBuildStrategy::RetainedGeneration)
        }
        daemon::RepositoryBuildStrategy::RepositoryBuildCleanRebuild
            if selected_protocol_minor >= 16 =>
        {
            Ok(RepositoryBuildStrategy::CleanRebuild)
        }
        daemon::RepositoryBuildStrategy::RepositoryBuildCleanRebuild
        | daemon::RepositoryBuildStrategy::Unspecified => {
            Err(ClientError::InvalidResponseCorrelation)
        }
    }
}

fn parse_repository_fallback_reason(
    reason: Option<i32>,
) -> Result<Option<RepositoryFallbackReason>, ClientError> {
    reason
        .map(|reason| {
            match daemon::RepositoryFallbackReason::try_from(reason)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?
            {
                daemon::RepositoryFallbackReason::RepositoryFallbackMissingDependencyDeclaration => {
                    Ok(RepositoryFallbackReason::MissingDependencyDeclaration)
                }
                daemon::RepositoryFallbackReason::RepositoryFallbackClosureWorkExceeded => {
                    Ok(RepositoryFallbackReason::ClosureWorkExceeded)
                }
                daemon::RepositoryFallbackReason::Unspecified => {
                    Err(ClientError::InvalidResponseCorrelation)
                }
            }
        })
        .transpose()
}

fn parse_repository_operation_evidence(
    kind: OperationKind,
    state: OperationState,
    response: RepositoryOperationEvidenceWire,
    selected_protocol_minor: u32,
) -> Result<Option<RepositoryOperationEvidence>, ClientError> {
    if selected_protocol_minor < GROUPED_FACT_WORK_PROTOCOL_MINOR && response.fact_work.is_some() {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let counters = [
        response.invalidated_units,
        response.changed_inputs,
        response.changed_files,
        response.reused_files,
        response.rebuilt_files,
        response.reused_facts,
        response.rebuilt_facts,
        response.referenced_bytes,
        response.newly_written_bytes,
        response.reserved_memory_bytes,
        response.owned_memory_bytes,
        response.retained_durable_bytes,
    ];
    if response.build_strategy == daemon::RepositoryBuildStrategy::Unspecified as i32 {
        return if response.fallback_reason.is_none()
            && response.invalidation_trace_json.is_none()
            && response.fact_work.is_none()
            && counters.iter().all(|counter| *counter == 0)
        {
            Ok(None)
        } else {
            Err(ClientError::InvalidResponseCorrelation)
        };
    }
    if kind != OperationKind::RepositoryIndex || state != OperationState::Succeeded {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let build_strategy =
        parse_repository_build_strategy(response.build_strategy, selected_protocol_minor)?;
    let fallback_reason = parse_repository_fallback_reason(response.fallback_reason)?;
    if (build_strategy == RepositoryBuildStrategy::ConservativeRepositoryRebuild)
        != fallback_reason.is_some()
        || build_strategy == RepositoryBuildStrategy::RetainedGeneration
            && (response.rebuilt_files != 0
                || response.rebuilt_facts != 0
                || response.owned_memory_bytes != 0)
        || build_strategy == RepositoryBuildStrategy::CleanRebuild
            && (response.reused_files != 0 || response.reused_facts != 0)
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let fact_work = response
        .fact_work
        .map(|fact_work| {
            parse_repository_incremental_fact_work(
                fact_work,
                response.reused_facts,
                response.rebuilt_facts,
                build_strategy,
                fallback_reason,
            )
        })
        .transpose()?;
    Ok(Some(RepositoryOperationEvidence {
        build_strategy,
        fallback_reason,
        invalidated_units: response.invalidated_units,
        changed_inputs: response.changed_inputs,
        changed_files: response.changed_files,
        reused_files: response.reused_files,
        rebuilt_files: response.rebuilt_files,
        reused_facts: response.reused_facts,
        rebuilt_facts: response.rebuilt_facts,
        referenced_bytes: response.referenced_bytes,
        newly_written_bytes: response.newly_written_bytes,
        reserved_memory_bytes: response.reserved_memory_bytes,
        owned_memory_bytes: response.owned_memory_bytes,
        retained_durable_bytes: response.retained_durable_bytes,
        invalidation_trace_json: response.invalidation_trace_json,
        fact_work,
    }))
}

fn parse_repository_incremental_fact_work(
    response: daemon::RepositoryIncrementalFactWorkEvidence,
    reused_facts: u64,
    rebuilt_facts: u64,
    build_strategy: RepositoryBuildStrategy,
    fallback_reason: Option<RepositoryFallbackReason>,
) -> Result<RepositoryIncrementalFactWorkEvidence, ClientError> {
    let planned = response
        .planned
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    let normalized = response
        .normalized
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    validate_fact_work_collection(planned.groups.len(), planned.total_groups, planned.complete)?;
    validate_fact_work_collection(
        normalized.groups.len(),
        normalized.total_groups,
        normalized.complete,
    )?;

    let planned_groups = planned
        .groups
        .into_iter()
        .map(parse_planned_fact_work_group)
        .collect::<Result<Vec<_>, _>>()?;
    let normalized_groups = normalized
        .groups
        .into_iter()
        .map(parse_normalized_fact_work_group)
        .collect::<Result<Vec<_>, _>>()?;
    if !planned_groups.windows(2).all(|pair| {
        (
            pair[0].disposition,
            pair[0].domain,
            pair[0].provider_pass.as_str(),
            pair[0].cause,
        ) < (
            pair[1].disposition,
            pair[1].domain,
            pair[1].provider_pass.as_str(),
            pair[1].cause,
        )
    }) || !normalized_groups.windows(2).all(|pair| {
        (
            pair[0].disposition,
            pair[0].domain,
            pair[0].provider_pass.as_str(),
            pair[0].cause,
        ) < (
            pair[1].disposition,
            pair[1].domain,
            pair[1].provider_pass.as_str(),
            pair[1].cause,
        )
    }) {
        return Err(ClientError::InvalidResponseCorrelation);
    }

    let provider_passes = planned_groups
        .iter()
        .map(|group| group.provider_pass.as_str())
        .chain(
            normalized_groups
                .iter()
                .map(|group| group.provider_pass.as_str()),
        )
        .collect::<BTreeSet<_>>();
    if provider_passes.len() > MAX_REPOSITORY_FACT_WORK_PROVIDER_PASSES {
        return Err(ClientError::InvalidResponseCorrelation);
    }

    let retained_reused_facts =
        sum_normalized_fact_work(&normalized_groups, RepositoryFactWorkDisposition::Reuse)?;
    let retained_rebuilt_facts =
        sum_normalized_fact_work(&normalized_groups, RepositoryFactWorkDisposition::Rebuild)?;
    if normalized.complete {
        if retained_reused_facts != reused_facts || retained_rebuilt_facts != rebuilt_facts {
            return Err(ClientError::InvalidResponseCorrelation);
        }
    } else if retained_reused_facts > reused_facts || retained_rebuilt_facts > rebuilt_facts {
        return Err(ClientError::InvalidResponseCorrelation);
    }

    match build_strategy {
        RepositoryBuildStrategy::Initial => {
            if fallback_reason.is_some()
                || reused_facts != 0
                || planned_groups.iter().any(|group| {
                    group.disposition != RepositoryFactWorkDisposition::Rebuild
                        || group.cause != RepositoryFactWorkCause::InitialGeneration
                })
                || normalized_groups
                    .iter()
                    .any(|group| group.disposition != RepositoryFactWorkDisposition::Rebuild)
            {
                return Err(ClientError::InvalidResponseCorrelation);
            }
        }
        RepositoryBuildStrategy::DependencyDirected => {
            if fallback_reason.is_some()
                || planned_groups.iter().any(|group| {
                    group.disposition == RepositoryFactWorkDisposition::Rebuild
                        && group.cause != RepositoryFactWorkCause::DependencyClosure
                })
            {
                return Err(ClientError::InvalidResponseCorrelation);
            }
        }
        RepositoryBuildStrategy::ConservativeRepositoryRebuild => {
            if fallback_reason.is_none()
                || reused_facts != 0
                || planned_groups.iter().any(|group| {
                    group.disposition != RepositoryFactWorkDisposition::Rebuild
                        || group.cause != RepositoryFactWorkCause::ConservativeFallback
                })
                || normalized_groups
                    .iter()
                    .any(|group| group.disposition != RepositoryFactWorkDisposition::Rebuild)
            {
                return Err(ClientError::InvalidResponseCorrelation);
            }
        }
        RepositoryBuildStrategy::RetainedGeneration => {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        RepositoryBuildStrategy::CleanRebuild => {
            if fallback_reason.is_some()
                || reused_facts != 0
                || planned_groups.iter().any(|group| {
                    group.disposition != RepositoryFactWorkDisposition::Rebuild
                        || group.cause != RepositoryFactWorkCause::UserRequestedCleanRebuild
                })
                || normalized_groups
                    .iter()
                    .any(|group| group.disposition != RepositoryFactWorkDisposition::Rebuild)
            {
                return Err(ClientError::InvalidResponseCorrelation);
            }
        }
    }

    Ok(RepositoryIncrementalFactWorkEvidence {
        planned: RepositoryPlannedFactWorkCollection {
            groups: planned_groups,
            total_groups: planned.total_groups,
            complete: planned.complete,
        },
        normalized: RepositoryNormalizedFactWorkCollection {
            groups: normalized_groups,
            total_groups: normalized.total_groups,
            complete: normalized.complete,
        },
    })
}

fn validate_fact_work_collection(
    retained_groups: usize,
    total_groups: u64,
    complete: bool,
) -> Result<(), ClientError> {
    let retained_groups =
        u64::try_from(retained_groups).map_err(|_| ClientError::InvalidResponseCorrelation)?;
    if retained_groups > MAX_REPOSITORY_FACT_WORK_GROUPS as u64
        || retained_groups > total_groups
        || complete != (retained_groups == total_groups)
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(())
}

fn parse_planned_fact_work_group(
    group: daemon::RepositoryPlannedFactWorkGroup,
) -> Result<RepositoryPlannedFactWorkGroup, ClientError> {
    let disposition = parse_fact_work_disposition(group.disposition)?;
    let cause = parse_fact_work_cause(group.cause)?;
    validate_fact_work_cause(disposition, cause, false)?;
    if !valid_fact_work_provider_pass(&group.provider_pass) {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(RepositoryPlannedFactWorkGroup {
        disposition,
        domain: parse_planned_fact_domain(group.domain)?,
        provider_pass: group.provider_pass,
        cause,
        affected_files: parse_affected_files(group.affected_files)?,
        affected_analysis_units: parse_affected_analysis_units(group.affected_analysis_units)?,
    })
}

fn parse_normalized_fact_work_group(
    group: daemon::RepositoryNormalizedFactWorkGroup,
) -> Result<RepositoryNormalizedFactWorkGroup, ClientError> {
    let disposition = parse_fact_work_disposition(group.disposition)?;
    let cause = parse_fact_work_cause(group.cause)?;
    validate_fact_work_cause(disposition, cause, true)?;
    if group.fact_count == 0 || !valid_fact_work_provider_pass(&group.provider_pass) {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(RepositoryNormalizedFactWorkGroup {
        disposition,
        domain: parse_normalized_fact_domain(group.domain)?,
        provider_pass: group.provider_pass,
        cause,
        fact_count: group.fact_count,
        affected_files: parse_affected_files(group.affected_files)?,
        affected_analysis_units: parse_affected_analysis_units(group.affected_analysis_units)?,
    })
}

fn parse_affected_files(
    affected: Option<daemon::RepositoryAffectedFileIds>,
) -> Result<RepositoryAffectedFileIds, ClientError> {
    let affected = affected.ok_or(ClientError::InvalidResponseCorrelation)?;
    let samples = affected
        .samples
        .into_iter()
        .map(|sample| parse_file(Some(sample)))
        .collect::<Result<Vec<_>, _>>()?;
    validate_affected_ids(affected.total, &samples, affected.complete)?;
    Ok(RepositoryAffectedFileIds {
        total: affected.total,
        samples,
        complete: affected.complete,
    })
}

fn parse_affected_analysis_units(
    affected: Option<daemon::RepositoryAffectedAnalysisUnitIds>,
) -> Result<RepositoryAffectedAnalysisUnitIds, ClientError> {
    let affected = affected.ok_or(ClientError::InvalidResponseCorrelation)?;
    let samples = affected
        .samples
        .into_iter()
        .map(|sample| {
            let bytes: [u8; 20] = sample
                .value
                .try_into()
                .map_err(|_| ClientError::InvalidResponseCorrelation)?;
            Ok(FactId::from_bytes(bytes))
        })
        .collect::<Result<Vec<_>, ClientError>>()?;
    validate_affected_ids(affected.total, &samples, affected.complete)?;
    Ok(RepositoryAffectedAnalysisUnitIds {
        total: affected.total,
        samples,
        complete: affected.complete,
    })
}

fn validate_affected_ids<Id: Ord>(
    total: u64,
    samples: &[Id],
    complete: bool,
) -> Result<(), ClientError> {
    let sample_count =
        u64::try_from(samples.len()).map_err(|_| ClientError::InvalidResponseCorrelation)?;
    if samples.len() > MAX_REPOSITORY_FACT_WORK_ID_SAMPLES
        || !samples.windows(2).all(|pair| pair[0] < pair[1])
        || sample_count > total
        || complete != (sample_count == total)
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(())
}

fn valid_fact_work_provider_pass(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_REPOSITORY_FACT_WORK_PROVIDER_PASS_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+'))
}

fn validate_fact_work_cause(
    disposition: RepositoryFactWorkDisposition,
    cause: RepositoryFactWorkCause,
    normalized: bool,
) -> Result<(), ClientError> {
    if matches!(
        (disposition, cause, normalized),
        (
            RepositoryFactWorkDisposition::Reuse,
            RepositoryFactWorkCause::CompleteDependencyMatch,
            _
        ) | (
            RepositoryFactWorkDisposition::Rebuild,
            RepositoryFactWorkCause::InitialGeneration
                | RepositoryFactWorkCause::DependencyClosure
                | RepositoryFactWorkCause::ConservativeFallback
                | RepositoryFactWorkCause::UserRequestedCleanRebuild,
            false
        ) | (
            RepositoryFactWorkDisposition::Rebuild,
            RepositoryFactWorkCause::GenerationBoundLowering | RepositoryFactWorkCause::Resolution,
            true
        )
    ) {
        Ok(())
    } else {
        Err(ClientError::InvalidResponseCorrelation)
    }
}

fn sum_normalized_fact_work(
    groups: &[RepositoryNormalizedFactWorkGroup],
    disposition: RepositoryFactWorkDisposition,
) -> Result<u64, ClientError> {
    groups
        .iter()
        .filter(|group| group.disposition == disposition)
        .try_fold(0_u64, |total, group| {
            total
                .checked_add(group.fact_count)
                .ok_or(ClientError::InvalidResponseCorrelation)
        })
}

fn parse_fact_work_disposition(
    disposition: i32,
) -> Result<RepositoryFactWorkDisposition, ClientError> {
    match daemon::RepositoryFactWorkDisposition::try_from(disposition)
        .map_err(|_| ClientError::InvalidResponseCorrelation)?
    {
        daemon::RepositoryFactWorkDisposition::RepositoryFactWorkRebuild => {
            Ok(RepositoryFactWorkDisposition::Rebuild)
        }
        daemon::RepositoryFactWorkDisposition::RepositoryFactWorkReuse => {
            Ok(RepositoryFactWorkDisposition::Reuse)
        }
        daemon::RepositoryFactWorkDisposition::Unspecified => {
            Err(ClientError::InvalidResponseCorrelation)
        }
    }
}

fn parse_fact_work_cause(cause: i32) -> Result<RepositoryFactWorkCause, ClientError> {
    match daemon::RepositoryFactWorkCause::try_from(cause)
        .map_err(|_| ClientError::InvalidResponseCorrelation)?
    {
        daemon::RepositoryFactWorkCause::RepositoryFactWorkInitialGeneration => {
            Ok(RepositoryFactWorkCause::InitialGeneration)
        }
        daemon::RepositoryFactWorkCause::RepositoryFactWorkDependencyClosure => {
            Ok(RepositoryFactWorkCause::DependencyClosure)
        }
        daemon::RepositoryFactWorkCause::RepositoryFactWorkCompleteDependencyMatch => {
            Ok(RepositoryFactWorkCause::CompleteDependencyMatch)
        }
        daemon::RepositoryFactWorkCause::RepositoryFactWorkConservativeFallback => {
            Ok(RepositoryFactWorkCause::ConservativeFallback)
        }
        daemon::RepositoryFactWorkCause::RepositoryFactWorkGenerationBoundLowering => {
            Ok(RepositoryFactWorkCause::GenerationBoundLowering)
        }
        daemon::RepositoryFactWorkCause::RepositoryFactWorkResolution => {
            Ok(RepositoryFactWorkCause::Resolution)
        }
        daemon::RepositoryFactWorkCause::RepositoryFactWorkUserRequestedCleanRebuild => {
            Ok(RepositoryFactWorkCause::UserRequestedCleanRebuild)
        }
        daemon::RepositoryFactWorkCause::Unspecified => {
            Err(ClientError::InvalidResponseCorrelation)
        }
    }
}

fn parse_planned_fact_domain(domain: i32) -> Result<RepositoryPlannedFactDomain, ClientError> {
    match daemon::RepositoryPlannedFactDomain::try_from(domain)
        .map_err(|_| ClientError::InvalidResponseCorrelation)?
    {
        daemon::RepositoryPlannedFactDomain::RepositoryPlannedFactSyntax => {
            Ok(RepositoryPlannedFactDomain::Syntax)
        }
        daemon::RepositoryPlannedFactDomain::RepositoryPlannedFactPublicSurface => {
            Ok(RepositoryPlannedFactDomain::PublicSurface)
        }
        daemon::RepositoryPlannedFactDomain::RepositoryPlannedFactBody => {
            Ok(RepositoryPlannedFactDomain::Body)
        }
        daemon::RepositoryPlannedFactDomain::RepositoryPlannedFactResolution => {
            Ok(RepositoryPlannedFactDomain::Resolution)
        }
        daemon::RepositoryPlannedFactDomain::RepositoryPlannedFactSearch => {
            Ok(RepositoryPlannedFactDomain::Search)
        }
        daemon::RepositoryPlannedFactDomain::RepositoryPlannedFactDerivedGraph => {
            Ok(RepositoryPlannedFactDomain::DerivedGraph)
        }
        daemon::RepositoryPlannedFactDomain::RepositoryPlannedFactTests => {
            Ok(RepositoryPlannedFactDomain::Tests)
        }
        daemon::RepositoryPlannedFactDomain::RepositoryPlannedFactServices => {
            Ok(RepositoryPlannedFactDomain::Services)
        }
        daemon::RepositoryPlannedFactDomain::RepositoryPlannedFactHistory => {
            Ok(RepositoryPlannedFactDomain::History)
        }
        daemon::RepositoryPlannedFactDomain::Unspecified => {
            Err(ClientError::InvalidResponseCorrelation)
        }
    }
}

fn parse_normalized_fact_domain(
    domain: i32,
) -> Result<RepositoryNormalizedFactDomain, ClientError> {
    match daemon::RepositoryNormalizedFactDomain::try_from(domain)
        .map_err(|_| ClientError::InvalidResponseCorrelation)?
    {
        daemon::RepositoryNormalizedFactDomain::RepositoryNormalizedFactFiles => {
            Ok(RepositoryNormalizedFactDomain::Files)
        }
        daemon::RepositoryNormalizedFactDomain::RepositoryNormalizedFactEntities => {
            Ok(RepositoryNormalizedFactDomain::Entities)
        }
        daemon::RepositoryNormalizedFactDomain::RepositoryNormalizedFactOccurrences => {
            Ok(RepositoryNormalizedFactDomain::Occurrences)
        }
        daemon::RepositoryNormalizedFactDomain::RepositoryNormalizedFactRelations => {
            Ok(RepositoryNormalizedFactDomain::Relations)
        }
        daemon::RepositoryNormalizedFactDomain::RepositoryNormalizedFactProvenance => {
            Ok(RepositoryNormalizedFactDomain::Provenance)
        }
        daemon::RepositoryNormalizedFactDomain::RepositoryNormalizedFactSourceMappings => {
            Ok(RepositoryNormalizedFactDomain::SourceMappings)
        }
        daemon::RepositoryNormalizedFactDomain::RepositoryNormalizedFactDiagnostics => {
            Ok(RepositoryNormalizedFactDomain::Diagnostics)
        }
        daemon::RepositoryNormalizedFactDomain::RepositoryNormalizedFactExtensions => {
            Ok(RepositoryNormalizedFactDomain::Extensions)
        }
        daemon::RepositoryNormalizedFactDomain::Unspecified => {
            Err(ClientError::InvalidResponseCorrelation)
        }
    }
}

fn parse_repository_index_stage(
    stage: String,
    legacy_state: OperationState,
    legacy_stage: OperationStage,
) -> Result<String, ClientError> {
    if stage.is_empty() {
        if legacy_state == OperationState::Succeeded {
            return Ok("complete".to_owned());
        }
        return Ok(match legacy_stage {
            OperationStage::Accepted => "discovery",
            OperationStage::Executing => "analysis",
            OperationStage::Cleanup => "persistence",
        }
        .to_owned());
    }
    if matches!(
        stage.as_str(),
        "queued"
            | "cancelling"
            | "recovery"
            | "discovery"
            | "snapshot"
            | "analysis"
            | "merge"
            | "persistence"
            | "search"
            | "publication"
            | "complete"
    ) {
        Ok(stage)
    } else {
        Err(ClientError::InvalidResponseCorrelation)
    }
}

fn parse_repository_list(
    response: daemon::RepositoryListResponse,
    max_results: Option<u32>,
) -> Result<RepositoryList, ClientError> {
    let mut repositories = Vec::with_capacity(response.repositories.len());
    for entry in response.repositories {
        let repository_id =
            parse_repository(entry.repository.ok_or(ClientError::InvalidIdentifier)?)?;
        let active_generation = parse_generation(
            entry
                .active_generation
                .ok_or(ClientError::InvalidIdentifier)?,
        )?;
        repositories.push(RepositoryListEntry {
            repository_id,
            active_generation,
            languages: entry.languages,
            structural_freshness: entry.structural_freshness,
            semantic_freshness: entry.semantic_freshness,
            state: entry.state,
        });
    }
    // The daemon bounds the list; a longer reply is a correlation failure.
    if let Some(max) = max_results
        && repositories.len() > usize::try_from(max).unwrap_or(usize::MAX)
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(RepositoryList { repositories })
}

fn parse_repository_catalog_page(
    response: daemon::RepositoryCatalogPageResponse,
    request: &RepositoryCatalogPageRequest,
) -> Result<RepositoryCatalogPage, ClientError> {
    if response.sort_version != REPOSITORY_CATALOG_SORT_VERSION
        || response.repositories.len() > usize::from(request.page_size)
        || response.truncated != response.next_after.is_some()
        || (response.truncated && response.repositories.len() != usize::from(request.page_size))
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let snapshot_id = parse_repository_catalog_snapshot(
        response
            .snapshot
            .ok_or(ClientError::InvalidResponseCorrelation)?,
    )?;
    if request
        .snapshot_id
        .is_some_and(|expected| expected != snapshot_id)
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let next_after = response
        .next_after
        .map(|key| RepositoryCatalogSortKey::from_bytes(&key.value))
        .transpose()
        .map_err(|_| ClientError::InvalidResponseCorrelation)?;

    let mut repositories = Vec::new();
    repositories
        .try_reserve_exact(response.repositories.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    let mut repository_ids = std::collections::BTreeSet::new();
    let mut previous_order: Option<(String, RepositoryId)> = None;
    for entry in response.repositories {
        let parsed = parse_repository_catalog_entry(entry)?;
        if !repository_catalog_entry_matches_request(&parsed, request) {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        let order = (
            normalize_repository_catalog_display_name(&parsed.display_name)?,
            parsed.repository_id,
        );
        if !repository_ids.insert(parsed.repository_id)
            || previous_order
                .as_ref()
                .is_some_and(|previous| previous >= &order)
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        previous_order = Some(order);
        repositories.push(parsed);
    }

    if let Some(after) = request.after.as_ref()
        && let Some(first) = repositories.first()
    {
        let first_key = repository_catalog_sort_key_for_entry(first)?;
        if compare_repository_catalog_sort_keys(&first_key, after)? != std::cmp::Ordering::Greater {
            return Err(ClientError::InvalidResponseCorrelation);
        }
    }
    if let Some(next) = next_after.as_ref() {
        let last = repositories
            .last()
            .ok_or(ClientError::InvalidResponseCorrelation)?;
        if repository_catalog_sort_key_for_entry(last)?.as_bytes() != next.as_bytes() {
            return Err(ClientError::InvalidResponseCorrelation);
        }
    }
    if let Some(total_count) = response.total_count {
        let page_rows = u64::try_from(repositories.len())
            .map_err(|_| ClientError::InvalidResponseCorrelation)?;
        if total_count < page_rows
            || (request.after.is_none()
                && ((!response.truncated && total_count != page_rows)
                    || (response.truncated && total_count <= page_rows)))
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
    }

    Ok(RepositoryCatalogPage {
        repositories,
        snapshot_id,
        next_after,
        total_count: response.total_count,
        truncated: response.truncated,
        sort_version: response.sort_version,
    })
}

fn repository_catalog_entry_matches_request(
    entry: &RepositoryCatalogEntry,
    request: &RepositoryCatalogPageRequest,
) -> bool {
    if let Some(states) = request.states.as_ref()
        && !states.contains(&entry.state)
    {
        return false;
    }
    let Some(query) = request.normalized_query.as_deref() else {
        return true;
    };
    normalize_repository_catalog_display_name(&entry.display_name)
        .is_ok_and(|display_name| display_name.contains(query))
        || entry.alias.as_deref().is_some_and(|alias| {
            normalize_repository_catalog_display_name(alias)
                .is_ok_and(|alias| alias.contains(query))
        })
        || entry
            .root_path
            .as_deref()
            .is_some_and(|root_path| canonical_case_fold(root_path).contains(query))
        || entry.repository_id.to_string().contains(query)
}

fn parse_repository_catalog_snapshot(
    snapshot: daemon::RepositoryCatalogSnapshotId,
) -> Result<RepositoryCatalogSnapshotId, ClientError> {
    let bytes: [u8; 32] = snapshot
        .value
        .try_into()
        .map_err(|_| ClientError::InvalidResponseCorrelation)?;
    Ok(RepositoryCatalogSnapshotId::from_bytes(bytes))
}

fn parse_repository_catalog_entry(
    entry: daemon::RepositoryCatalogEntry,
) -> Result<RepositoryCatalogEntry, ClientError> {
    let repository_id = parse_repository(entry.repository.ok_or(ClientError::InvalidIdentifier)?)?;
    let active_generation = entry.active_generation.map(parse_generation).transpose()?;
    if !repository_catalog_label_is_safe(&entry.display_name, false)
        || entry
            .alias
            .as_deref()
            .is_some_and(|alias| !repository_catalog_label_is_safe(alias, false))
        || entry.root_path.as_deref().is_some_and(|root_path| {
            root_path.is_empty()
                || root_path.len() > MAX_REPOSITORY_CATALOG_ROOT_PATH_BYTES
                || root_path.chars().any(char::is_control)
        })
        || (active_generation.is_some() && entry.generation_count == 0)
        || entry.languages.len() > MAX_REPOSITORY_CATALOG_LANGUAGES
        || entry.coverage.len() > MAX_REPOSITORY_CATALOG_LANGUAGES
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let state = parse_repository_catalog_state(&entry.state)?;
    let structural_freshness = parse_repository_catalog_freshness(&entry.structural_freshness)?;
    let semantic_freshness = parse_repository_catalog_freshness(&entry.semantic_freshness)?;
    if !entry.languages.windows(2).all(|pair| pair[0] < pair[1])
        || entry.languages.iter().any(|language| {
            language.is_empty()
                || language.len() > MAX_REPOSITORY_CATALOG_LANGUAGE_BYTES
                || language.chars().any(char::is_control)
        })
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut coverage = Vec::new();
    coverage
        .try_reserve_exact(entry.coverage.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for item in entry.coverage {
        if item.language.is_empty()
            || item.language.len() > MAX_REPOSITORY_CATALOG_LANGUAGE_BYTES
            || item.language.chars().any(char::is_control)
            || !matches!(
                item.tier.as_str(),
                "tier_a" | "tier_b" | "tier_c" | "tier_d"
            )
            || !matches!(
                item.status.as_str(),
                "complete" | "bounded" | "sampled" | "unknown"
            )
            || item.indexed_files > item.discovered_files
            || coverage
                .last()
                .is_some_and(|previous: &RepositoryCoverageEntry| {
                    previous.language >= item.language
                })
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        coverage.push(RepositoryCoverageEntry {
            language: item.language,
            tier: item.tier,
            status: item.status,
            discovered_files: item.discovered_files,
            indexed_files: item.indexed_files,
        });
    }
    if entry.languages.len() != coverage.len()
        || entry
            .languages
            .iter()
            .zip(&coverage)
            .any(|(language, item)| language != &item.language)
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(RepositoryCatalogEntry {
        repository_id,
        display_name: entry.display_name,
        alias: entry.alias,
        root_path: entry.root_path,
        active_generation,
        generation_count: entry.generation_count,
        state,
        languages: entry.languages,
        structural_freshness,
        semantic_freshness,
        coverage,
    })
}

fn parse_repository_catalog_mutation(
    response: daemon::RepositoryCatalogMutationResponse,
    expected_repository: RepositoryId,
    expected_alias: Option<&str>,
    expected_deleted: bool,
) -> Result<(), ClientError> {
    let repository = parse_repository(
        response
            .repository
            .ok_or(ClientError::InvalidResponseCorrelation)?,
    )?;
    if repository != expected_repository
        || response.deleted != expected_deleted
        || response.alias.as_deref() != expected_alias
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(())
}

fn parse_repository_catalog_state(value: &str) -> Result<RepositoryCatalogState, ClientError> {
    match value {
        "ready" => Ok(RepositoryCatalogState::Ready),
        "indexing" => Ok(RepositoryCatalogState::Indexing),
        "degraded" => Ok(RepositoryCatalogState::Degraded),
        "corrupt" => Ok(RepositoryCatalogState::Corrupt),
        "migration_required" => Ok(RepositoryCatalogState::MigrationRequired),
        "rebuild_required" => Ok(RepositoryCatalogState::RebuildRequired),
        _ => Err(ClientError::InvalidResponseCorrelation),
    }
}

fn parse_repository_catalog_freshness(
    value: &str,
) -> Result<RepositoryCatalogFreshness, ClientError> {
    match value {
        "current" => Ok(RepositoryCatalogFreshness::Current),
        "superseded" => Ok(RepositoryCatalogFreshness::Superseded),
        "stale" => Ok(RepositoryCatalogFreshness::Stale),
        _ => Err(ClientError::InvalidResponseCorrelation),
    }
}

fn repository_catalog_label_is_safe(value: &str, allow_empty: bool) -> bool {
    (allow_empty || !value.is_empty())
        && value.len() <= MAX_REPOSITORY_CATALOG_LABEL_BYTES
        && !value
            .chars()
            .any(|character| character.is_control() || matches!(character, '/' | '\\'))
}

fn normalize_repository_catalog_display_name(value: &str) -> Result<String, ClientError> {
    let normalized = canonical_case_fold(value);
    if normalized.len() > MAX_REPOSITORY_CATALOG_QUERY_BYTES {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(normalized)
}

fn repository_catalog_sort_key_for_entry(
    entry: &RepositoryCatalogEntry,
) -> Result<RepositoryCatalogSortKey, ClientError> {
    let normalized = normalize_repository_catalog_display_name(&entry.display_name)?;
    let name_len =
        u16::try_from(normalized.len()).map_err(|_| ClientError::InvalidResponseCorrelation)?;
    let mut bytes = Vec::with_capacity(2 + normalized.len() + 16);
    bytes.extend_from_slice(&name_len.to_le_bytes());
    bytes.extend_from_slice(normalized.as_bytes());
    bytes.extend_from_slice(entry.repository_id.as_bytes());
    RepositoryCatalogSortKey::from_bytes(&bytes)
        .map_err(|_| ClientError::InvalidResponseCorrelation)
}

fn compare_repository_catalog_sort_keys(
    left: &RepositoryCatalogSortKey,
    right: &RepositoryCatalogSortKey,
) -> Result<std::cmp::Ordering, ClientError> {
    let left = repository_catalog_sort_key_parts(left.as_bytes())?;
    let right = repository_catalog_sort_key_parts(right.as_bytes())?;
    Ok(left.cmp(&right))
}

fn repository_catalog_sort_key_parts(bytes: &[u8]) -> Result<(&str, &[u8]), ClientError> {
    validate_repository_catalog_sort_key(bytes)
        .map_err(|_| ClientError::InvalidResponseCorrelation)?;
    let length_bytes: [u8; 2] = bytes
        .get(..2)
        .ok_or(ClientError::InvalidResponseCorrelation)?
        .try_into()
        .map_err(|_| ClientError::InvalidResponseCorrelation)?;
    let name_len = usize::from(u16::from_le_bytes(length_bytes));
    let name = std::str::from_utf8(
        bytes
            .get(2..2 + name_len)
            .ok_or(ClientError::InvalidResponseCorrelation)?,
    )
    .map_err(|_| ClientError::InvalidResponseCorrelation)?;
    let repository = bytes
        .get(2 + name_len..)
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    Ok((name, repository))
}

fn parse_repository_status(
    response: daemon::RepositoryStatusResponse,
    request: RepositoryStatusRequest,
    selected_protocol_minor: u32,
) -> Result<RepositoryStatus, ClientError> {
    let repository_id =
        parse_repository(response.repository.ok_or(ClientError::InvalidIdentifier)?)?;
    if repository_id != request.repository
        || response.coverage_detail != request.coverage_detail.as_wire_label()
        || (!request.include_operations && !response.operations.is_empty())
        || response.operations.len() > 100
        || response.display_name.is_empty()
        || response.display_name.len() > 256
        || !safe_repository_label(&response.display_name)
        || response.alias.as_deref().is_some_and(|alias| {
            alias.is_empty() || alias.len() > 256 || !safe_repository_label(alias)
        })
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let active_generation = parse_generation(
        response
            .active_generation
            .ok_or(ClientError::InvalidIdentifier)?,
    )?;
    let resolved_generation = match response.resolved_generation {
        Some(generation) => parse_generation(generation)?,
        None if request.generation == GenerationSelector::Active => active_generation,
        None => return Err(ClientError::InvalidResponseCorrelation),
    };
    let selector_matches = match request.generation {
        GenerationSelector::Active => resolved_generation == active_generation,
        GenerationSelector::Generation(selected) => resolved_generation == selected,
    };
    if !selector_matches {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let parent_generation = response
        .parent_generation
        .map(parse_generation)
        .transpose()?;
    let active_parent_generation = response
        .active_parent_generation
        .map(parse_generation)
        .transpose()?;
    if parent_generation == Some(resolved_generation)
        || active_parent_generation == Some(active_generation)
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let logical_snapshot = match (
        response.logical_snapshot_schema_version.as_ref(),
        response.logical_snapshot_hash.clone(),
    ) {
        (None, None) => None,
        (Some(_), Some(_)) if selected_protocol_minor <= 15 => {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        (Some(version), Some(hash)) if version.major == 1 && version.minor == 0 => {
            Some(LogicalSnapshotIdentity {
                schema_version: "1.0".to_owned(),
                hash: parse_content_hash(Some(hash))?,
            })
        }
        _ => return Err(ClientError::InvalidResponseCorrelation),
    };
    let coverage = response
        .coverage
        .into_iter()
        .map(|entry| RepositoryCoverageEntry {
            language: entry.language,
            tier: entry.tier,
            status: entry.status,
            discovered_files: entry.discovered_files,
            indexed_files: entry.indexed_files,
        })
        .collect();
    let publication_state = match response.publication_state.as_str() {
        "published" if resolved_generation == active_generation => "published",
        "retained" if resolved_generation != active_generation => "retained",
        _ => return Err(ClientError::InvalidResponseCorrelation),
    };
    let operations = response
        .operations
        .into_iter()
        .map(|operation| {
            let operation_id = parse_operation(operation.operation)?;
            let kind = match daemon::OperationKind::try_from(operation.kind)
                .map_err(|_| ClientError::InvalidOperationKind)?
            {
                daemon::OperationKind::RepositoryIndex => OperationKind::RepositoryIndex,
                daemon::OperationKind::Recovery => OperationKind::Recovery,
                daemon::OperationKind::ControlProbe | daemon::OperationKind::Unspecified => {
                    return Err(ClientError::InvalidResponseCorrelation);
                }
            };
            let state = parse_operation_state(operation.state)?;
            if operation.total_units != 0 && operation.completed_units > operation.total_units {
                return Err(ClientError::InvalidResponseCorrelation);
            }
            Ok(RepositoryStatusOperation {
                operation: operation_id,
                kind,
                state,
                completed_units: operation.completed_units,
                total_units: operation.total_units,
                owned_by_client: operation.owned_by_client,
                started_unix_ms: operation.started_unix_ms,
            })
        })
        .collect::<Result<Vec<_>, ClientError>>()?;
    Ok(RepositoryStatus {
        repository_id,
        display_name: response.display_name,
        alias: response.alias,
        resolved_generation,
        active_generation,
        parent_generation,
        active_parent_generation,
        active_structural_freshness: response.active_structural_freshness,
        active_semantic_freshness: response.active_semantic_freshness,
        structural_freshness: response.structural_freshness,
        semantic_freshness: response.semantic_freshness,
        state: response.state,
        publication_state: publication_state.to_owned(),
        retained_durable_bytes: response.retained_durable_bytes,
        logical_snapshot,
        coverage,
        operations,
    })
}

fn safe_repository_label(value: &str) -> bool {
    !value
        .chars()
        .any(|character| character.is_control() || matches!(character, '/' | '\\'))
}

fn parse_symbol_relationships(
    response: daemon::SymbolRelationshipsResponse,
    repository: RepositoryId,
    selector: GenerationSelector,
    seeds: &[SymbolId],
    max_results: Option<u16>,
    page_offset: u64,
) -> Result<SymbolRelationships, ClientError> {
    require_first_slice_response_schema(response.schema_version)?;
    let execution_completeness = parse_result_completeness(
        response.completeness,
        Some(response.truncated),
        response.next_page_offset.is_some(),
    )?;
    let context = parse_query_context(response.context, repository, selector)?;
    let mut groups = Vec::new();
    groups
        .try_reserve_exact(response.groups.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    let mut returned_edges = 0_u64;
    for group in response.groups {
        let seed = parse_symbol(group.seed)?;
        if !seeds.contains(&seed)
            || group.relation.is_empty()
            || group.relation.len() > 32
            || group.direction.is_empty()
            || group.direction.len() > 16
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        let mut items = Vec::new();
        items
            .try_reserve_exact(group.items.len())
            .map_err(|_| ClientError::ResponseAllocationFailed)?;
        for item in group.items {
            let symbol = parse_symbol(item.symbol)?;
            if item.confidence > 1_000 {
                return Err(ClientError::InvalidResponseCorrelation);
            }
            let mut source_refs = Vec::new();
            source_refs
                .try_reserve_exact(item.source_refs.len())
                .map_err(|_| ClientError::ResponseAllocationFailed)?;
            for source in item.source_refs {
                source_refs.push(parse_source_reference(source, &context)?);
            }
            items.push(RelationshipTarget {
                symbol,
                confidence: u16::try_from(item.confidence)
                    .map_err(|_| ClientError::InvalidResponseCorrelation)?,
                source_refs,
            });
        }
        let item_count =
            u64::try_from(items.len()).map_err(|_| ClientError::InvalidResponseCorrelation)?;
        if item_count > group.total_count {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        returned_edges = returned_edges
            .checked_add(item_count)
            .ok_or(ClientError::InvalidResponseCorrelation)?;
        groups.push(RelationshipGroup {
            seed,
            relation: group.relation,
            direction: group.direction,
            items,
            total_count: group.total_count,
        });
    }
    let returned_end = page_offset
        .checked_add(returned_edges)
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    if returned_edges != response.returned_edges
        || returned_edges > u64::from(max_results.unwrap_or(DEFAULT_RELATIONSHIP_RESULTS))
        || response.returned_edges > response.total_edges
        || (!response.truncated
            && (response.next_page_offset.is_some() || returned_end != response.total_edges))
        || response.next_page_offset.is_some_and(|next| {
            !response.truncated || next != returned_end || next >= response.total_edges
        })
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(SymbolRelationships {
        context,
        groups,
        returned_edges: response.returned_edges,
        total_edges: response.total_edges,
        exact: response.exact,
        truncated: response.truncated,
        next_page_offset: response.next_page_offset,
        execution_completeness,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "each argument is one bounded flow trace dimension"
)]
fn build_flow_trace_request(
    repository: RepositoryId,
    generation: GenerationSelector,
    from: SymbolId,
    to: Option<SymbolId>,
    relations: &[String],
    direction: Option<&str>,
    max_depth: Option<u8>,
    max_paths: Option<u16>,
    min_confidence: Option<u16>,
    cross_repository: bool,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if relations.is_empty()
        || relations.len() > 16
        || relations.iter().any(|relation| {
            relation.is_empty() || relation.len() > 32 || relation.as_bytes().contains(&0)
        })
        || relations
            .iter()
            .enumerate()
            .any(|(index, relation)| relations[..index].contains(relation))
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if direction.is_some_and(|direction| {
        direction.is_empty() || direction.len() > 16 || direction.as_bytes().contains(&0)
    }) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if max_depth.is_some_and(|depth| !(1..=8).contains(&depth)) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if max_paths.is_some_and(|paths| !(1..=100).contains(&paths)) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if min_confidence.is_some_and(|confidence| confidence > 1_000) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(daemon::request_envelope::Request::FlowTrace(
        daemon::FlowTraceRequest {
            schema_version: Some(first_slice_schema()),
            repository: Some(repository_to_wire(repository)),
            generation: Some(generation_selector_to_wire(generation)),
            from: Some(symbol_to_wire(from)),
            to: to.map(symbol_to_wire),
            relations: relations.to_vec(),
            direction: direction.map(str::to_owned),
            max_depth: max_depth.map(u32::from),
            max_paths: max_paths.map(u32::from),
            min_confidence: min_confidence.map(u32::from),
            cross_repository,
        },
    ))
}

fn parse_flow_trace(
    response: daemon::FlowTraceResponse,
    repository: RepositoryId,
    selector: GenerationSelector,
    from: SymbolId,
    to: Option<SymbolId>,
) -> Result<FlowTrace, ClientError> {
    require_first_slice_response_schema(response.schema_version)?;
    let legacy_truncated = response
        .frontier
        .as_ref()
        .is_some_and(|frontier| frontier.truncated);
    let execution_completeness =
        parse_result_completeness(response.completeness, Some(legacy_truncated), false)?;
    let context = parse_query_context(response.context, repository, selector)?;
    let wire_frontier = response
        .frontier
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    let wire_projection = response
        .projection
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    if response.paths.len() > 100
        || wire_projection.relations.is_empty()
        || wire_projection.relations.len() > 16
        || wire_projection.min_confidence > 1_000
        || wire_frontier.reached_nodes < 1
        || wire_frontier.unresolved_boundaries > wire_frontier.reached_nodes
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut paths = Vec::new();
    paths
        .try_reserve_exact(response.paths.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for path in response.paths {
        if !(2..=9).contains(&path.nodes.len())
            || !(1..=8).contains(&path.edges.len())
            || path.nodes.len() != path.edges.len() + 1
            || path.confidence > 1_000
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        let mut nodes = Vec::new();
        nodes
            .try_reserve_exact(path.nodes.len())
            .map_err(|_| ClientError::ResponseAllocationFailed)?;
        for node in path.nodes {
            nodes.push(parse_symbol(Some(node))?);
        }
        if nodes.first() != Some(&from) {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        if to.is_some_and(|target| nodes.last() != Some(&target)) {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        let mut edges = Vec::new();
        edges
            .try_reserve_exact(path.edges.len())
            .map_err(|_| ClientError::ResponseAllocationFailed)?;
        for edge in path.edges {
            if edge.kind.is_empty() || edge.kind.len() > 32 || edge.confidence > 1_000 {
                return Err(ClientError::InvalidResponseCorrelation);
            }
            let mut source_refs = Vec::new();
            source_refs
                .try_reserve_exact(edge.source_refs.len())
                .map_err(|_| ClientError::ResponseAllocationFailed)?;
            for source in edge.source_refs {
                source_refs.push(parse_source_reference(source, &context)?);
            }
            edges.push(FlowTraceEdge {
                kind: edge.kind,
                confidence: u16::try_from(edge.confidence)
                    .map_err(|_| ClientError::InvalidResponseCorrelation)?,
                source_refs,
            });
        }
        paths.push(FlowTracePath {
            confidence: u16::try_from(path.confidence)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
            nodes,
            edges,
            cyclic: path.cyclic,
        });
    }
    let mut relations = Vec::new();
    relations
        .try_reserve_exact(wire_projection.relations.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for relation in wire_projection.relations {
        if relation.is_empty() || relation.len() > 32 {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        relations.push(relation);
    }
    Ok(FlowTrace {
        context,
        paths,
        frontier: FlowTraceFrontier {
            reached_nodes: wire_frontier.reached_nodes,
            examined_edges: wire_frontier.examined_edges,
            truncated: wire_frontier.truncated,
            unresolved_boundaries: wire_frontier.unresolved_boundaries,
        },
        projection: FlowTraceProjection {
            relations,
            min_confidence: u16::try_from(wire_projection.min_confidence)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
        },
        execution_completeness,
    })
}

fn analysis_scope_to_wire(
    scope: Option<&AnalysisScope>,
) -> Result<Option<daemon::FirstSliceAnalysisScope>, ClientError> {
    let selector = match scope {
        None => return Ok(None),
        Some(AnalysisScope::Paths(paths)) => {
            if paths.is_empty()
                || paths.len() > 256
                || paths.iter().any(|path| {
                    path.is_empty() || path.len() > 8_192 || path.as_bytes().contains(&0)
                })
            {
                return Err(ClientError::InvalidFirstSliceRequest);
            }
            daemon::first_slice_analysis_scope::Selector::Paths(
                daemon::FirstSlicePathAnalysisScope {
                    paths: paths.clone(),
                },
            )
        }
        Some(AnalysisScope::Packages(packages)) => {
            if packages.is_empty()
                || packages.len() > 256
                || packages.iter().any(|package| {
                    package.is_empty() || package.len() > 512 || package.as_bytes().contains(&0)
                })
            {
                return Err(ClientError::InvalidFirstSliceRequest);
            }
            daemon::first_slice_analysis_scope::Selector::Packages(
                daemon::FirstSlicePackageAnalysisScope {
                    packages: packages.clone(),
                },
            )
        }
        Some(AnalysisScope::BuildTargets(targets)) => {
            if targets.is_empty()
                || targets.len() > 256
                || targets.iter().any(|target| {
                    target.is_empty() || target.len() > 512 || target.as_bytes().contains(&0)
                })
            {
                return Err(ClientError::InvalidFirstSliceRequest);
            }
            daemon::first_slice_analysis_scope::Selector::BuildTargets(
                daemon::FirstSliceBuildTargetAnalysisScope {
                    build_targets: targets.clone(),
                },
            )
        }
        Some(AnalysisScope::Symbols(symbols)) => {
            if symbols.is_empty()
                || symbols.len() > 64
                || symbols
                    .iter()
                    .enumerate()
                    .any(|(index, symbol)| symbols[..index].contains(symbol))
            {
                return Err(ClientError::InvalidFirstSliceRequest);
            }
            daemon::first_slice_analysis_scope::Selector::Symbols(
                daemon::FirstSliceSymbolAnalysisScope {
                    symbols: symbols.iter().copied().map(symbol_to_wire).collect(),
                },
            )
        }
    };
    Ok(Some(daemon::FirstSliceAnalysisScope {
        selector: Some(selector),
    }))
}

fn build_architecture_cycles_request(
    repository: RepositoryId,
    generation: GenerationSelector,
    relations: &[String],
    min_size: Option<u8>,
    max_cycles: Option<u16>,
    include_self_cycles: Option<bool>,
    contract: &ArchitectureCyclesOptions,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if relations.is_empty()
        || relations.len() > 8
        || relations.iter().any(|relation| {
            relation.is_empty() || relation.len() > 32 || relation.as_bytes().contains(&0)
        })
        || relations
            .iter()
            .enumerate()
            .any(|(index, relation)| relations[..index].contains(relation))
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if min_size.is_some_and(|size| !(2..=64).contains(&size)) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if max_cycles.is_some_and(|max| !(1..=200).contains(&max)) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if !matches!(
        contract.level.as_str(),
        "symbol" | "module" | "package" | "build_target" | "service"
    ) || !matches!(
        contract.rank_by.as_str(),
        "size" | "edge_weight" | "change_risk" | "break_cost"
    ) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(daemon::request_envelope::Request::ArchitectureCycles(
        daemon::ArchitectureCyclesRequest {
            schema_version: Some(first_slice_schema()),
            repository: Some(repository_to_wire(repository)),
            generation: Some(generation_selector_to_wire(generation)),
            relations: relations.to_vec(),
            min_size: min_size.map(u32::from),
            max_cycles: max_cycles.map(u32::from),
            include_self_cycles,
            scope: analysis_scope_to_wire(contract.scope.as_ref())?,
            level: Some(contract.level.clone()),
            rank_by: Some(contract.rank_by.clone()),
        },
    ))
}

fn parse_architecture_cycles(
    response: daemon::ArchitectureCyclesResponse,
    repository: RepositoryId,
    selector: GenerationSelector,
    relations: &[String],
    contract: &ArchitectureCyclesOptions,
) -> Result<ArchitectureCycles, ClientError> {
    require_first_slice_response_schema(response.schema_version)?;
    let execution_completeness = parse_result_completeness(response.completeness, None, false)?;
    let context = parse_query_context(response.context, repository, selector)?;
    let wire_projection = response
        .projection
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    if response.components.len() > 200
        || response.cycles.len() > 200
        || response.break_candidates.len() > 200
        || wire_projection.relations.is_empty()
        || wire_projection.relations.len() > 8
        || wire_projection.min_confidence > 1_000
        || !matches!(
            wire_projection.level.as_str(),
            "symbol" | "module" | "package" | "build_target" | "service"
        )
        || !matches!(
            wire_projection.rank_by.as_str(),
            "size" | "edge_weight" | "change_risk" | "break_cost"
        )
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    // The served projection must echo exactly the requested relation families,
    // independent of ordering.
    if wire_projection.relations.len() != relations.len()
        || wire_projection
            .relations
            .iter()
            .any(|relation| !relations.contains(relation))
        || wire_projection.level != contract.level
        || wire_projection.rank_by != contract.rank_by
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut components = Vec::new();
    components
        .try_reserve_exact(response.components.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for component in response.components {
        if component.size < 1
            || usize::try_from(component.size).is_ok_and(|size| component.members.len() != size)
            || component.break_cost > 1_000
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        let mut members = Vec::new();
        members
            .try_reserve_exact(component.members.len())
            .map_err(|_| ClientError::ResponseAllocationFailed)?;
        for member in component.members {
            members.push(parse_symbol(Some(member))?);
        }
        components.push(CycleComponent {
            size: component.size,
            members,
            internal_edges: component.internal_edges,
            edge_weight: component.edge_weight,
            change_risk: component.change_risk,
            break_cost: u16::try_from(component.break_cost)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
        });
    }
    let mut cycles = Vec::new();
    cycles
        .try_reserve_exact(response.cycles.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for cycle in response.cycles {
        if cycle.nodes.len() < 2 || cycle.confidence > 1_000 || cycle.edge_evidence.len() > 64 {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        let mut nodes = Vec::new();
        nodes
            .try_reserve_exact(cycle.nodes.len())
            .map_err(|_| ClientError::ResponseAllocationFailed)?;
        for node in cycle.nodes {
            nodes.push(parse_symbol(Some(node))?);
        }
        if nodes.first() != nodes.last() {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        let mut edge_evidence = Vec::new();
        edge_evidence
            .try_reserve_exact(cycle.edge_evidence.len())
            .map_err(|_| ClientError::ResponseAllocationFailed)?;
        for source in cycle.edge_evidence {
            edge_evidence.push(parse_source_reference(source, &context)?);
        }
        cycles.push(Cycle {
            nodes,
            edge_evidence,
            confidence: u16::try_from(cycle.confidence)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
        });
    }
    let mut break_candidates = Vec::new();
    break_candidates
        .try_reserve_exact(response.break_candidates.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for candidate in response.break_candidates {
        if candidate.kind.is_empty()
            || candidate.kind.len() > 32
            || candidate.break_cost > 1_000
            || candidate.source_refs.len() > 8
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        let from = parse_symbol(candidate.from)?;
        let to = parse_symbol(candidate.to)?;
        let mut source_refs = Vec::new();
        source_refs
            .try_reserve_exact(candidate.source_refs.len())
            .map_err(|_| ClientError::ResponseAllocationFailed)?;
        for source in candidate.source_refs {
            source_refs.push(parse_source_reference(source, &context)?);
        }
        break_candidates.push(CycleBreakCandidate {
            from,
            to,
            kind: candidate.kind,
            break_cost: u16::try_from(candidate.break_cost)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
            source_refs,
        });
    }
    let mut projection_relations = Vec::new();
    projection_relations
        .try_reserve_exact(wire_projection.relations.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for relation in wire_projection.relations {
        if relation.is_empty() || relation.len() > 32 {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        projection_relations.push(relation);
    }
    Ok(ArchitectureCycles {
        context,
        components,
        cycles,
        break_candidates,
        projection: CycleProjection {
            relations: projection_relations,
            min_confidence: u16::try_from(wire_projection.min_confidence)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
            level: wire_projection.level,
            rank_by: wire_projection.rank_by,
            omitted_nodes: wire_projection.omitted_nodes,
        },
        execution_completeness,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "the helper mirrors the stable public request shape while the contract carries additive options"
)]
fn build_code_dead_request(
    repository: RepositoryId,
    generation: GenerationSelector,
    entry_point_policy: Option<&str>,
    include_exported: Option<bool>,
    include_tests: Option<bool>,
    min_confidence: Option<u16>,
    max_candidates: Option<u16>,
    contract: &CodeDeadOptions,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if entry_point_policy.is_some_and(|policy| {
        policy.is_empty() || policy.len() > 32 || policy.as_bytes().contains(&0)
    }) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if min_confidence.is_some_and(|confidence| confidence > 1_000) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if max_candidates.is_some_and(|max| !(1..=500).contains(&max)) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if contract.explicit_entry_points.len() > 64
        || contract
            .explicit_entry_points
            .iter()
            .enumerate()
            .any(|(index, symbol)| contract.explicit_entry_points[..index].contains(symbol))
        || (entry_point_policy == Some("explicit")) == contract.explicit_entry_points.is_empty()
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(daemon::request_envelope::Request::CodeDead(
        daemon::CodeDeadRequest {
            schema_version: Some(first_slice_schema()),
            repository: Some(repository_to_wire(repository)),
            generation: Some(generation_selector_to_wire(generation)),
            entry_point_policy: entry_point_policy.map(str::to_owned),
            include_exported,
            include_tests,
            min_confidence: min_confidence.map(u32::from),
            max_candidates: max_candidates.map(u32::from),
            explicit_entry_points: contract
                .explicit_entry_points
                .iter()
                .copied()
                .map(symbol_to_wire)
                .collect(),
            scope: analysis_scope_to_wire(contract.scope.as_ref())?,
        },
    ))
}

fn parse_code_dead(
    response: daemon::CodeDeadResponse,
    repository: RepositoryId,
    selector: GenerationSelector,
    expected_policy: &str,
    contract: &CodeDeadOptions,
) -> Result<CodeDead, ClientError> {
    require_first_slice_response_schema(response.schema_version)?;
    let execution_completeness = parse_result_completeness(response.completeness, None, false)?;
    let context = parse_query_context(response.context, repository, selector)?;
    let wire_entry_points = response
        .entry_points
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    if response.candidates.len() > 500
        || response.blind_spots.len() > 32
        || response.false_positive_controls.len() > 32
        || response.coverage_caveats.len() > 32
        || wire_entry_points.policy.is_empty()
        || wire_entry_points.policy.len() > 32
        || wire_entry_points.entry_symbols.len() > 64
        || wire_entry_points.policy != expected_policy
        || usize::try_from(wire_entry_points.entry_point_count)
            .is_ok_and(|count| count < wire_entry_points.entry_symbols.len())
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut candidates = Vec::new();
    candidates
        .try_reserve_exact(response.candidates.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for candidate in response.candidates {
        if candidate.classification.is_empty()
            || candidate.classification.len() > MAX_CODE_DEAD_CLASSIFICATION_BYTES
            || candidate.confidence > 1_000
            || candidate.why.is_empty()
            || candidate.why.len() > 16
            || candidate.suppressions_checked.len() > 16
            || candidate.uncertainty.len() > 16
            || candidate.source_refs.len() > 8
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        let symbol_id = parse_symbol(candidate.symbol_id)?;
        let mut source_refs = Vec::new();
        source_refs
            .try_reserve_exact(candidate.source_refs.len())
            .map_err(|_| ClientError::ResponseAllocationFailed)?;
        for source in candidate.source_refs {
            source_refs.push(parse_source_reference(source, &context)?);
        }
        let reachability = candidate
            .reachability
            .ok_or(ClientError::InvalidResponseCorrelation)?;
        candidates.push(CodeDeadCandidate {
            symbol_id,
            classification: candidate.classification,
            confidence: u16::try_from(candidate.confidence)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
            why: candidate.why,
            suppressions_checked: candidate.suppressions_checked,
            reachability: CodeDeadReachabilitySummary {
                reached_from_entry_points: reachability.reached_from_entry_points,
                incoming_edges: reachability.incoming_edges,
                strongest_incoming_confidence: u16::try_from(
                    reachability.strongest_incoming_confidence,
                )
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
            },
            uncertainty: candidate.uncertainty,
            source_refs,
        });
    }
    let mut blind_spots = Vec::new();
    blind_spots
        .try_reserve_exact(response.blind_spots.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for spot in response.blind_spots {
        if spot.category.is_empty() || spot.category.len() > 256 {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        blind_spots.push(CodeDeadBlindSpot {
            category: spot.category,
            affected_count: spot.affected_count,
        });
    }
    let mut false_positive_controls = Vec::new();
    false_positive_controls
        .try_reserve_exact(response.false_positive_controls.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for rule in response.false_positive_controls {
        if rule.rule.is_empty() || rule.rule.len() > 256 {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        false_positive_controls.push(CodeDeadSuppressionRule {
            rule: rule.rule,
            suppressed_count: rule.suppressed_count,
        });
    }
    let mut entry_symbols = Vec::new();
    entry_symbols
        .try_reserve_exact(wire_entry_points.entry_symbols.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for symbol in wire_entry_points.entry_symbols {
        let symbol = parse_symbol(Some(symbol))?;
        if entry_symbols.contains(&symbol) {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        entry_symbols.push(symbol);
    }
    if expected_policy == "explicit"
        && (usize::try_from(wire_entry_points.entry_point_count)
            .is_ok_and(|count| count != entry_symbols.len())
            || entry_symbols.len() != contract.explicit_entry_points.len()
            || entry_symbols
                .iter()
                .any(|symbol| !contract.explicit_entry_points.contains(symbol)))
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    if response
        .coverage_caveats
        .iter()
        .any(|caveat| caveat.is_empty() || caveat.len() > 256 || caveat.as_bytes().contains(&0))
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(CodeDead {
        context,
        candidates,
        entry_points: CodeDeadEntryPointSummary {
            policy: wire_entry_points.policy,
            entry_point_count: wire_entry_points.entry_point_count,
            entry_symbols,
            complete: wire_entry_points.complete,
        },
        blind_spots,
        false_positive_controls,
        coverage_caveats: response.coverage_caveats,
        execution_completeness,
    })
}

fn build_architecture_overview_request(
    repository: RepositoryId,
    generation: GenerationSelector,
    views: &[String],
    max_components: Option<u16>,
    include_edges: Option<bool>,
    min_confidence: Option<u16>,
    contract: &ArchitectureOverviewOptions,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if views.len() > 8
        || views
            .iter()
            .any(|view| view.is_empty() || view.len() > 32 || view.as_bytes().contains(&0))
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if min_confidence.is_some_and(|confidence| confidence > 1_000) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if max_components.is_some_and(|max| !(1..=250).contains(&max)) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if !matches!(
        contract.detail.as_str(),
        "summary" | "standard" | "detailed"
    ) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(daemon::request_envelope::Request::ArchitectureOverview(
        daemon::ArchitectureOverviewRequest {
            schema_version: Some(first_slice_schema()),
            repository: Some(repository_to_wire(repository)),
            generation: Some(generation_selector_to_wire(generation)),
            views: views.to_vec(),
            max_components: max_components.map(u32::from),
            include_edges,
            min_confidence: min_confidence.map(u32::from),
            scope: analysis_scope_to_wire(contract.scope.as_ref())?,
            detail: Some(contract.detail.clone()),
        },
    ))
}

fn parse_architecture_overview(
    response: daemon::ArchitectureOverviewResponse,
    repository: RepositoryId,
    selector: GenerationSelector,
    requested_views: &[String],
) -> Result<ArchitectureOverview, ClientError> {
    require_first_slice_response_schema(response.schema_version)?;
    let execution_completeness = parse_result_completeness(response.completeness, None, false)?;
    let context = parse_query_context(response.context, repository, selector)?;
    if response.components.len() > 250
        || response.connections.len() > 1_000
        || response.hotspots.len() > 250
        || response.communities.len() > 250
        || response.views.len() > 8
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut components = Vec::new();
    components
        .try_reserve_exact(response.components.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for component in response.components {
        if component.id.is_empty()
            || component.id.len() > 512
            || component.kind.is_empty()
            || component.kind.len() > 64
            || component.name.is_empty()
            || component.name.len() > 1_024
            || component.responsibility_evidence.len() > 16
            || component.source_refs.len() > 16
            || component.confidence > 1_000
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        let mut source_refs = Vec::new();
        source_refs
            .try_reserve_exact(component.source_refs.len())
            .map_err(|_| ClientError::ResponseAllocationFailed)?;
        for source in component.source_refs {
            source_refs.push(parse_source_reference(source, &context)?);
        }
        components.push(ArchitectureOverviewComponent {
            id: component.id,
            kind: component.kind,
            name: component.name,
            symbol_count: component.symbol_count,
            file_count: component.file_count,
            responsibility_evidence: component.responsibility_evidence,
            source_refs,
            confidence: u16::try_from(component.confidence)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
        });
    }
    let mut connections = Vec::new();
    connections
        .try_reserve_exact(response.connections.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for connection in response.connections {
        if connection.from.is_empty()
            || connection.from.len() > 512
            || connection.to.is_empty()
            || connection.to.len() > 512
            || connection.kind.is_empty()
            || connection.kind.len() > 32
            || connection.confidence > 1_000
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        connections.push(ArchitectureOverviewConnection {
            from: connection.from,
            to: connection.to,
            kind: connection.kind,
            weight: connection.weight,
            confidence: u16::try_from(connection.confidence)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
        });
    }
    let mut hotspots = Vec::new();
    hotspots
        .try_reserve_exact(response.hotspots.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for hotspot in response.hotspots {
        if hotspot.component_id.is_empty()
            || hotspot.component_id.len() > 512
            || hotspot.score > 1_000
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        hotspots.push(ArchitectureOverviewHotspot {
            component_id: hotspot.component_id,
            fan_in: hotspot.fan_in,
            fan_out: hotspot.fan_out,
            change_frequency: hotspot.change_frequency,
            complexity: hotspot.complexity,
            ownership_signal: hotspot.ownership_signal,
            test_signal: hotspot.test_signal,
            score: u16::try_from(hotspot.score)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
        });
    }
    let component_ids: BTreeSet<&str> = components
        .iter()
        .map(|component| component.id.as_str())
        .collect();
    let mut communities = Vec::new();
    communities
        .try_reserve_exact(response.communities.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for community in response.communities {
        let unique_members: BTreeSet<&str> = community.members.iter().map(String::as_str).collect();
        if community.id.is_empty()
            || community.id.len() > 512
            || community.members.is_empty()
            || community.members.len() > 250
            || unique_members.len() != community.members.len()
            || unique_members.iter().any(|member| {
                member.is_empty() || member.len() > 512 || !component_ids.contains(member)
            })
            || community.ownership_truth
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        communities.push(ArchitectureOverviewCommunity {
            id: community.id,
            members: community.members,
            internal_connection_weight: community.internal_connection_weight,
            ownership_truth: false,
        });
    }
    let mut views = Vec::new();
    views
        .try_reserve_exact(response.views.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for view in response.views {
        if view.view.is_empty()
            || view.view.len() > 32
            || view.algorithm_version.is_empty()
            || view.algorithm_version.len() > 128
            || view.parameters.len() > 16
            || view.parameters.iter().any(|(key, value)| {
                key.is_empty()
                    || key.len() > 128
                    || value.is_empty()
                    || value.len() > 512
                    || key.as_bytes().contains(&0)
                    || value.as_bytes().contains(&0)
            })
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        views.push(ArchitectureOverviewDerivedView {
            view: view.view,
            algorithm_version: view.algorithm_version,
            parameters: view.parameters.into_iter().collect(),
        });
    }
    let requested_views: BTreeSet<&str> = requested_views.iter().map(String::as_str).collect();
    let response_views: BTreeSet<&str> = views.iter().map(|view| view.view.as_str()).collect();
    if response_views.len() != views.len()
        || !response_views.is_subset(&requested_views)
        || (execution_completeness.state == ResultCompletenessState::Complete
            && requested_views != response_views)
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    if connections.iter().any(|connection| {
        !component_ids.contains(connection.from.as_str())
            || !component_ids.contains(connection.to.as_str())
    }) || hotspots
        .iter()
        .any(|hotspot| !component_ids.contains(hotspot.component_id.as_str()))
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(ArchitectureOverview {
        context,
        components,
        connections,
        hotspots,
        communities,
        views,
        execution_completeness,
    })
}

fn build_tests_select_request(
    repository: RepositoryId,
    generation: GenerationSelector,
    seeds: &[SymbolId],
    test_kinds: &[String],
    max_tests: Option<u16>,
    include_commands: Option<bool>,
    filters: &TestsSelectFilters,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if (seeds.is_empty()
        && filters.seed_paths.is_empty()
        && filters.seed_build_targets.is_empty()
        && filters.change_working_tree.is_none()
        && filters.change_revision_range.is_none())
        || seeds.len() > 64
        || filters.seed_paths.len() > 256
        || filters.seed_build_targets.len() > 128
        || filters.frameworks.len() > 32
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if test_kinds.len() > 6
        || test_kinds
            .iter()
            .any(|kind| kind.is_empty() || kind.len() > 32 || kind.as_bytes().contains(&0))
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if max_tests.is_some_and(|max| !(1..=500).contains(&max)) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if filters
        .seed_paths
        .iter()
        .any(|value| value.is_empty() || value.len() > 8_192 || value.as_bytes().contains(&0))
        || filters
            .seed_build_targets
            .iter()
            .any(|value| value.is_empty() || value.len() > 512 || value.as_bytes().contains(&0))
        || filters
            .frameworks
            .iter()
            .any(|value| value.is_empty() || value.len() > 256 || value.as_bytes().contains(&0))
        || filters
            .max_total_ms
            .is_some_and(|value| value == 0 || value > 3_600_000)
        || filters.max_slow_tests.is_some_and(|value| value > 500)
        || filters
            .change_working_tree
            .as_deref()
            .is_some_and(|value| !matches!(value, "unstaged" | "staged" | "all"))
        || filters.change_revision_range.as_ref().is_some_and(|value| {
            value.is_empty() || value.len() > 512 || value.as_bytes().contains(&0)
        })
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(daemon::request_envelope::Request::TestsSelect(
        daemon::TestsSelectRequest {
            schema_version: Some(first_slice_schema()),
            repository: Some(repository_to_wire(repository)),
            generation: Some(generation_selector_to_wire(generation)),
            seeds: seeds.iter().copied().map(symbol_to_wire).collect(),
            test_kinds: test_kinds.to_vec(),
            max_tests: max_tests.map(u32::from),
            include_commands,
            seed_paths: filters.seed_paths.clone(),
            seed_build_targets: filters.seed_build_targets.clone(),
            frameworks: filters.frameworks.clone(),
            max_total_ms: filters.max_total_ms,
            max_slow_tests: filters.max_slow_tests.map(u32::from),
            change_working_tree: filters.change_working_tree.clone(),
            change_revision_range: filters.change_revision_range.clone(),
        },
    ))
}

fn parse_tests_select(
    response: daemon::TestsSelectResponse,
    repository: RepositoryId,
    selector: GenerationSelector,
) -> Result<TestsSelect, ClientError> {
    require_first_slice_response_schema(response.schema_version)?;
    let execution_completeness = parse_result_completeness(response.completeness, None, false)?;
    let context = parse_query_context(response.context, repository, selector)?;
    let Some(strategy) = response.coverage_strategy else {
        return Err(ClientError::InvalidResponseCorrelation);
    };
    if response.tests.len() > 500 || response.gaps.len() > 128 {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut tests = Vec::new();
    tests
        .try_reserve_exact(response.tests.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for test in response.tests {
        if test.test_id.is_empty()
            || test.test_id.len() > 512
            || test.kind.is_empty()
            || test.kind.len() > 32
            || test.framework.is_empty()
            || test.framework.len() > 256
            || test
                .path
                .as_ref()
                .is_some_and(|path| path.is_empty() || path.len() > 8_192)
            || test.score > 1_000
            || test.why.is_empty()
            || test.why.len() > 8
            || test
                .why
                .iter()
                .any(|reason| reason.is_empty() || reason.len() > 128)
            || test
                .command_hint
                .as_ref()
                .is_some_and(|hint| hint.is_empty() || hint.len() > 1_024)
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        tests.push(TestsSelectRankedTest {
            test_id: test.test_id,
            kind: test.kind,
            framework: test.framework,
            path: test.path,
            score: u16::try_from(test.score)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
            why: test.why,
            estimated_cost_ms: test.estimated_cost_ms,
            command_hint: test.command_hint,
        });
    }
    let mut gaps = Vec::new();
    gaps.try_reserve_exact(response.gaps.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for gap in response.gaps {
        if gap.scope.is_empty()
            || gap.scope.len() > 512
            || gap.reason.is_empty()
            || gap.reason.len() > 128
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        gaps.push(TestsSelectGap {
            scope: gap.scope,
            reason: gap.reason,
        });
    }
    Ok(TestsSelect {
        context,
        tests,
        coverage_strategy: TestsSelectCoverageStrategy {
            direct_edges: strategy.direct_edges,
            transitive_signals: strategy.transitive_signals,
            history_signals: strategy.history_signals,
            build_target_signals: strategy.build_target_signals,
            file_colocation_signals: strategy.file_colocation_signals,
        },
        gaps,
        execution_completeness,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "each argument is one bounded change impact dimension"
)]
fn build_change_impact_request(
    repository: RepositoryId,
    generation: GenerationSelector,
    changed_symbols: &[SymbolId],
    changed_paths: &[String],
    max_depth: Option<u8>,
    min_confidence: Option<u16>,
    include_tests: Option<bool>,
    max_dependents: Option<u16>,
    impact_options: &ChangeImpactOptions,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if changed_symbols.is_empty()
        && changed_paths.is_empty()
        && impact_options.working_tree.is_none()
        && impact_options.revision_range.is_none()
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if changed_symbols.len() > 256
        || changed_paths.len() > 1_000
        || impact_options.scope_paths.len() > 256
        || impact_options.scope_packages.len() > 128
        || impact_options.scope_services.len() > 64
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if changed_paths
        .iter()
        .any(|path| path.is_empty() || path.len() > 8_192 || path.as_bytes().contains(&0))
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if max_depth.is_some_and(|depth| !(1..=8).contains(&depth)) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if min_confidence.is_some_and(|confidence| confidence > 1_000) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if max_dependents.is_some_and(|max| !(1..=500).contains(&max)) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if impact_options
        .working_tree
        .as_deref()
        .is_some_and(|value| !matches!(value, "unstaged" | "staged" | "all"))
        || impact_options.revision_range.as_ref().is_some_and(|value| {
            value.is_empty() || value.len() > 512 || value.as_bytes().contains(&0)
        })
        || impact_options
            .scope_paths
            .iter()
            .any(|value| value.is_empty() || value.len() > 8_192 || value.as_bytes().contains(&0))
        || impact_options
            .scope_packages
            .iter()
            .any(|value| value.is_empty() || value.len() > 512 || value.as_bytes().contains(&0))
        || impact_options
            .scope_services
            .iter()
            .any(|value| value.is_empty() || value.len() > 512 || value.as_bytes().contains(&0))
        || !matches!(
            impact_options.relation_policy.as_str(),
            "" | "standard" | "conservative" | "direct_only"
        )
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(daemon::request_envelope::Request::ChangeImpact(
        daemon::ChangeImpactRequest {
            schema_version: Some(first_slice_schema()),
            repository: Some(repository_to_wire(repository)),
            generation: Some(generation_selector_to_wire(generation)),
            changed_symbols: changed_symbols
                .iter()
                .copied()
                .map(symbol_to_wire)
                .collect(),
            changed_paths: changed_paths.to_vec(),
            max_depth: max_depth.map(u32::from),
            min_confidence: min_confidence.map(u32::from),
            include_tests,
            max_dependents: max_dependents.map(u32::from),
            working_tree: impact_options.working_tree.clone(),
            revision_range: impact_options.revision_range.clone(),
            scope_paths: impact_options.scope_paths.clone(),
            scope_packages: impact_options.scope_packages.clone(),
            scope_services: impact_options.scope_services.clone(),
            relation_policy: if impact_options.relation_policy.is_empty() {
                "standard".to_owned()
            } else {
                impact_options.relation_policy.clone()
            },
            include_history: impact_options.include_history,
        },
    ))
}

fn parse_change_impact(
    response: daemon::ChangeImpactResponse,
    repository: RepositoryId,
    selector: GenerationSelector,
    include_history: bool,
) -> Result<ChangeImpact, ClientError> {
    require_first_slice_response_schema(response.schema_version)?;
    let execution_completeness = parse_result_completeness(response.completeness, None, false)?;
    let context = parse_query_context(response.context, repository, selector)?;
    let wire_risk = response
        .risk_summary
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    if (response.resolved_changes.is_empty()
        && !valid_empty_change_impact_fallback(
            &execution_completeness,
            &response.impacted,
            &response.service_impacts,
            &response.tests,
            &wire_risk,
            include_history,
        ))
        || response.resolved_changes.len() > 1_256
        || response.impacted.len() > 1_256
        || response.tests.len() > 500
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut resolved_changes = Vec::new();
    resolved_changes
        .try_reserve_exact(response.resolved_changes.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for change in response.resolved_changes {
        if change.classification.is_empty()
            || change.classification.len() > 32
            || change
                .kind
                .as_ref()
                .is_some_and(|kind| kind.is_empty() || kind.len() > 32)
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        let symbol_id = match change.symbol_id {
            Some(symbol) => Some(parse_symbol(Some(symbol))?),
            None => None,
        };
        let file_id = match change.file_id {
            Some(file) => Some(parse_file(Some(file))?),
            None => None,
        };
        resolved_changes.push(ChangeImpactResolvedChange {
            symbol_id,
            file_id,
            classification: change.classification,
            kind: change.kind,
        });
    }
    let mut impacted = Vec::new();
    impacted
        .try_reserve_exact(response.impacted.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for group in response.impacted {
        if group.dependents.len() > 500 {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        let source_index = usize::try_from(group.source_index)
            .map_err(|_| ClientError::InvalidResponseCorrelation)?;
        if source_index >= resolved_changes.len() {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        let mut dependents = Vec::new();
        dependents
            .try_reserve_exact(group.dependents.len())
            .map_err(|_| ClientError::ResponseAllocationFailed)?;
        for entry in group.dependents {
            if entry.kind.is_empty()
                || entry.kind.len() > 32
                || !(1..=8).contains(&entry.distance)
                || entry.confidence > 1_000
                || entry.via.is_empty()
                || entry.via.len() > 16
                || entry
                    .via
                    .iter()
                    .any(|predicate| predicate.is_empty() || predicate.len() > 128)
            {
                return Err(ClientError::InvalidResponseCorrelation);
            }
            dependents.push(ChangeImpactEntry {
                symbol_id: parse_symbol(entry.symbol_id)?,
                kind: entry.kind,
                distance: u8::try_from(entry.distance)
                    .map_err(|_| ClientError::InvalidResponseCorrelation)?,
                confidence: u16::try_from(entry.confidence)
                    .map_err(|_| ClientError::InvalidResponseCorrelation)?,
                via: entry.via,
                is_public: entry.is_public,
            });
        }
        impacted.push(ChangeImpactGroup {
            source_index: u16::try_from(source_index)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
            dependents,
        });
    }
    let mut tests = Vec::new();
    tests
        .try_reserve_exact(response.tests.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for test in response.tests {
        if test.test_id.is_empty()
            || test.test_id.len() > 512
            || test.relevance > 1_000
            || test.why.is_empty()
            || test.why.len() > 8
            || test
                .why
                .iter()
                .any(|reason| reason.is_empty() || reason.len() > 128)
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        tests.push(ChangeImpactTest {
            test_id: test.test_id,
            relevance: u16::try_from(test.relevance)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
            why: test.why,
            estimated_cost_ms: test.estimated_cost_ms,
        });
    }
    if wire_risk.level.is_empty()
        || wire_risk.level.len() > 32
        || wire_risk.reasons.len() > 16
        || wire_risk
            .reasons
            .iter()
            .any(|reason| reason.is_empty() || reason.len() > 128)
        || wire_risk.coverage.is_empty()
        || wire_risk.coverage.len() > 32
        || wire_risk.fanout > 100_000
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut service_impacts = Vec::new();
    service_impacts
        .try_reserve_exact(response.service_impacts.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for impact in response.service_impacts {
        if impact.target.is_empty()
            || impact.target.len() > 512
            || impact.kind.is_empty()
            || impact.kind.len() > 64
            || impact.confidence > 1_000
            || impact.reason.is_empty()
            || impact.reason.len() > 128
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        service_impacts.push(ChangeImpactServiceImpact {
            target: impact.target,
            kind: impact.kind,
            confidence: u16::try_from(impact.confidence)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
            reason: impact.reason,
        });
    }
    Ok(ChangeImpact {
        context,
        resolved_changes,
        impacted,
        service_impacts,
        tests,
        risk_summary: ChangeImpactRiskSummary {
            level: wire_risk.level,
            reasons: wire_risk.reasons,
            coverage: wire_risk.coverage,
            breaking_surface: wire_risk.breaking_surface,
            fanout: wire_risk.fanout,
            dynamic_blind_spots: wire_risk.dynamic_blind_spots,
        },
        execution_completeness,
    })
}

fn valid_empty_change_impact_fallback(
    completeness: &ResultCompleteness,
    impacted: &[daemon::FirstSliceImpactGroup],
    service_impacts: &[daemon::FirstSliceServiceImpact],
    tests: &[daemon::FirstSliceChangeImpactTest],
    risk: &daemon::FirstSliceImpactRiskSummary,
    include_history: bool,
) -> bool {
    let expected_reasons: &[&str] = if include_history {
        &[
            "no_measured_impact",
            "dynamic_dispatch_blind_spot",
            "history_signal_unavailable",
            "impact_coverage_incomplete",
        ]
    } else {
        &[
            "no_measured_impact",
            "dynamic_dispatch_blind_spot",
            "impact_coverage_incomplete",
        ]
    };
    completeness.state == ResultCompletenessState::Truncated
        && completeness.continuation == ContinuationAvailability::Unavailable
        && !completeness.limiting_resources.is_empty()
        && !completeness.guidance.is_empty()
        && impacted.is_empty()
        && service_impacts.is_empty()
        && tests.is_empty()
        && risk.level == "none"
        && risk.coverage == "bounded"
        && !risk.breaking_surface
        && risk.fanout == 0
        && risk.dynamic_blind_spots
        && risk
            .reasons
            .iter()
            .map(String::as_str)
            .eq(expected_reasons.iter().copied())
}

fn build_plan_change_request(
    repository: RepositoryId,
    generation: GenerationSelector,
    objective: &str,
    objective_text: &str,
    target_symbols: &[SymbolId],
    target_files: &[FileId],
    max_steps: Option<u8>,
) -> Result<daemon::request_envelope::Request, ClientError> {
    build_plan_change_request_with_context(
        repository,
        generation,
        objective,
        objective_text,
        target_symbols,
        target_files,
        &[],
        None,
        max_steps,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "change context and constraints are independent bounded transport dimensions"
)]
fn build_plan_change_request_with_context(
    repository: RepositoryId,
    generation: GenerationSelector,
    objective: &str,
    objective_text: &str,
    target_symbols: &[SymbolId],
    target_files: &[FileId],
    constraints: &[String],
    change_context: Option<&PlanChangeContext>,
    max_steps: Option<u8>,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if objective.is_empty() || objective.len() > 32 {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if objective_text.is_empty() || objective_text.chars().count() > 4_096 {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if target_symbols.is_empty() && target_files.is_empty() {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if target_symbols.len() > 64 || target_files.len() > 64 {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if max_steps.is_some_and(|steps| !(1..=100).contains(&steps)) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if constraints.len() > 32
        || constraints
            .iter()
            .any(|constraint| constraint.is_empty() || constraint.chars().count() > 1_024)
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if change_context.is_some_and(|context| {
        context.symbol_ids.len() > 256
            || context.paths.len() > 1_000
            || context
                .paths
                .iter()
                .any(|path| path.is_empty() || path.len() > 8_192)
    }) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(daemon::request_envelope::Request::PlanChange(
        daemon::PlanChangeRequest {
            schema_version: Some(first_slice_schema()),
            repository: Some(repository_to_wire(repository)),
            generation: Some(generation_selector_to_wire(generation)),
            objective: objective.to_owned(),
            objective_text: objective_text.to_owned(),
            target_symbols: target_symbols.iter().copied().map(symbol_to_wire).collect(),
            target_files: target_files.iter().copied().map(file_to_wire).collect(),
            max_steps: max_steps.map(u32::from),
            constraints: constraints.to_vec(),
            change_context: change_context.map(|context| daemon::FirstSlicePlanChangeContext {
                working_tree: context.working_tree.clone(),
                revision_range: context.revision_range.clone(),
                symbol_ids: context
                    .symbol_ids
                    .iter()
                    .copied()
                    .map(symbol_to_wire)
                    .collect(),
                paths: context.paths.clone(),
            }),
        },
    ))
}

fn parse_plan_change(
    response: daemon::PlanChangeResponse,
    repository: RepositoryId,
    selector: GenerationSelector,
) -> Result<PlanChange, ClientError> {
    require_first_slice_response_schema(response.schema_version)?;
    let execution_completeness = parse_result_completeness(response.completeness, None, false)?;
    let context = parse_query_context(response.context, repository, selector)?;
    let wire_scope = response
        .affected_scope
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    let wire_pack = response
        .context_pack_request
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    if response.plan.is_empty()
        || response.plan.len() > 100
        || response.test_plan.len() > 500
        || response.open_decisions.len() > 16
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut plan = Vec::new();
    plan.try_reserve_exact(response.plan.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for step in response.plan {
        if !(1..=100).contains(&step.step)
            || step.action.is_empty()
            || step.action.len() > 1_024
            || step.targets.len() > 32
            || step.depends_on.len() > 32
            || step.depends_on.iter().any(|dep| !(1..=100).contains(dep))
            || step.risks.len() > 8
            || step
                .risks
                .iter()
                .any(|risk| risk.is_empty() || risk.len() > 128)
            || step
                .verification
                .as_ref()
                .is_some_and(|hint| hint.is_empty() || hint.len() > 1_024)
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        let mut targets = Vec::new();
        targets
            .try_reserve_exact(step.targets.len())
            .map_err(|_| ClientError::ResponseAllocationFailed)?;
        for symbol in step.targets {
            targets.push(parse_symbol(Some(symbol))?);
        }
        let mut depends_on = Vec::new();
        depends_on
            .try_reserve_exact(step.depends_on.len())
            .map_err(|_| ClientError::ResponseAllocationFailed)?;
        for dep in step.depends_on {
            depends_on
                .push(u8::try_from(dep).map_err(|_| ClientError::InvalidResponseCorrelation)?);
        }
        plan.push(PlanChangeStep {
            step: u8::try_from(step.step).map_err(|_| ClientError::InvalidResponseCorrelation)?,
            action: step.action,
            targets,
            depends_on,
            risks: step.risks,
            verification: step.verification,
        });
    }
    if wire_scope.affected_symbols > 100_000
        || wire_scope.affected_files > 100_000
        || wire_scope.risk_level.is_empty()
        || wire_scope.risk_level.len() > 32
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut test_plan = Vec::new();
    test_plan
        .try_reserve_exact(response.test_plan.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for test in response.test_plan {
        if test.test_id.is_empty()
            || test.test_id.len() > 512
            || test.relevance > 1_000
            || test.why.is_empty()
            || test.why.len() > 8
            || test
                .why
                .iter()
                .any(|reason| reason.is_empty() || reason.len() > 128)
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        test_plan.push(ChangeImpactTest {
            test_id: test.test_id,
            relevance: u16::try_from(test.relevance)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
            why: test.why,
            estimated_cost_ms: test.estimated_cost_ms,
        });
    }
    let mut open_decisions = Vec::new();
    open_decisions
        .try_reserve_exact(response.open_decisions.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for decision in response.open_decisions {
        if decision.question.is_empty()
            || decision.question.len() > 512
            || decision.recommended_default.is_empty()
            || decision.recommended_default.len() > 512
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        open_decisions.push(PlanChangeDecision {
            question: decision.question,
            recommended_default: decision.recommended_default,
        });
    }
    if wire_pack.symbols.len() > 64 || wire_pack.files.len() > 64 {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut symbols = Vec::new();
    symbols
        .try_reserve_exact(wire_pack.symbols.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for symbol in wire_pack.symbols {
        symbols.push(parse_symbol(Some(symbol))?);
    }
    let mut files = Vec::new();
    files
        .try_reserve_exact(wire_pack.files.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for file in wire_pack.files {
        files.push(parse_file(Some(file))?);
    }
    Ok(PlanChange {
        context,
        plan,
        affected_scope: PlanChangeImpactSummary {
            affected_symbols: wire_scope.affected_symbols,
            affected_files: wire_scope.affected_files,
            risk_level: wire_scope.risk_level,
            touches_public_surface: wire_scope.touches_public_surface,
        },
        test_plan,
        open_decisions,
        context_pack_request: PlanChangeContextPack { symbols, files },
        execution_completeness,
    })
}

fn build_history_compare_request(
    repository: RepositoryId,
    base: GenerationId,
    head: GenerationId,
    change_kinds: &[&str],
    max_results: Option<u16>,
) -> Result<daemon::request_envelope::Request, ClientError> {
    build_history_compare_request_with_scope(
        repository,
        &HistoryRevisionSelector::Generation(base),
        &HistoryRevisionSelector::Generation(head),
        &HistoryCompareScope::default(),
        change_kinds,
        false,
        max_results,
    )
}

fn build_history_compare_request_with_scope(
    repository: RepositoryId,
    base: &HistoryRevisionSelector,
    head: &HistoryRevisionSelector,
    scope: &HistoryCompareScope,
    change_kinds: &[&str],
    include_unchanged_context: bool,
    max_results: Option<u16>,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if change_kinds.len() > 8 {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    for kind in change_kinds {
        if kind.is_empty() || kind.len() > 32 {
            return Err(ClientError::InvalidFirstSliceRequest);
        }
    }
    if max_results.is_some_and(|results| !(1..=1_000).contains(&results)) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if scope.paths.len() > 256
        || scope.packages.len() > 128
        || scope.services.len() > 64
        || scope.symbols.len() > 256
        || scope.paths.iter().any(|value| value.is_empty())
        || scope.packages.iter().any(|value| value.is_empty())
        || scope.services.iter().any(|value| value.is_empty())
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(daemon::request_envelope::Request::HistoryCompare(
        daemon::HistoryCompareRequest {
            schema_version: Some(first_slice_schema()),
            repository: Some(repository_to_wire(repository)),
            base: Some(history_revision_selector_to_wire(base)?),
            head: Some(history_revision_selector_to_wire(head)?),
            change_kinds: change_kinds.iter().map(|kind| (*kind).to_owned()).collect(),
            max_results: max_results.map(u32::from),
            scope: Some(daemon::FirstSliceHistoryCompareScope {
                paths: scope.paths.clone(),
                packages: scope.packages.clone(),
                services: scope.services.clone(),
                symbols: scope.symbols.iter().copied().map(symbol_to_wire).collect(),
            }),
            include_unchanged_context,
        },
    ))
}

fn history_revision_selector_to_wire(
    selector: &HistoryRevisionSelector,
) -> Result<daemon::FirstSliceRevisionSelector, ClientError> {
    let selector = match selector {
        HistoryRevisionSelector::Generation(generation) => {
            daemon::first_slice_revision_selector::Selector::Generation(generation_to_wire(
                *generation,
            ))
        }
        HistoryRevisionSelector::Git(git) => {
            if git.is_empty()
                || git.len() > 512
                || git.starts_with('-')
                || git.bytes().any(|byte| byte == 0 || byte.is_ascii_control())
            {
                return Err(ClientError::InvalidFirstSliceRequest);
            }
            daemon::first_slice_revision_selector::Selector::Git(git.clone())
        }
    };
    Ok(daemon::FirstSliceRevisionSelector {
        selector: Some(selector),
    })
}

fn parse_history_compare(
    response: daemon::HistoryCompareResponse,
    repository: RepositoryId,
    expected_head: Option<GenerationId>,
) -> Result<HistoryCompare, ClientError> {
    require_first_slice_response_schema(response.schema_version)?;
    let execution_completeness = parse_result_completeness(response.completeness, None, false)?;
    let wire_states = response
        .matched_states
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    let wire_delta = response
        .architecture_delta
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    if response.changes.len() > 1_000
        || response.breaking_candidates.len() > 256
        || response.lineage.len() > 1_000
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    if wire_states.coverage.is_empty() || wire_states.coverage.len() > 32 {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let base_generation = parse_generation(
        wire_states
            .base_generation
            .ok_or(ClientError::InvalidResponseCorrelation)?,
    )?;
    let head_generation = parse_generation(
        wire_states
            .head_generation
            .ok_or(ClientError::InvalidResponseCorrelation)?,
    )?;
    if expected_head.is_some_and(|expected| expected != head_generation) {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let context = parse_query_context(
        response.context,
        repository,
        GenerationSelector::Generation(head_generation),
    )?;
    let mut changes = Vec::new();
    changes
        .try_reserve_exact(response.changes.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for change in response.changes {
        if change.kind.is_empty()
            || change.kind.len() > 32
            || change.entity_kind.is_empty()
            || change.entity_kind.len() > 32
            || change.significance > 1_000
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        changes.push(HistorySemanticChange {
            kind: change.kind,
            symbol_id: parse_symbol(change.symbol_id)?,
            entity_kind: change.entity_kind,
            breaking_candidate: change.breaking_candidate,
            significance: u16::try_from(change.significance)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
        });
    }
    if wire_delta.new_cross_service_edges > 10_000
        || wire_delta.removed_cross_service_edges > 10_000
        || wire_delta.new_boundaries > 10_000
        || wire_delta.removed_boundaries > 10_000
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut breaking_candidates = Vec::new();
    breaking_candidates
        .try_reserve_exact(response.breaking_candidates.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for candidate in response.breaking_candidates {
        if candidate.consumer_count > 100_000
            || candidate.reason.is_empty()
            || candidate.reason.len() > 128
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        breaking_candidates.push(HistoryBreakingCandidate {
            symbol_id: parse_symbol(candidate.symbol_id)?,
            consumer_count: candidate.consumer_count,
            is_public_surface: candidate.is_public_surface,
            reason: candidate.reason,
        });
    }
    let mut lineage = Vec::new();
    lineage
        .try_reserve_exact(response.lineage.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for lineage_match in response.lineage {
        if lineage_match.confidence > 1_000 {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        lineage.push(HistoryLineageMatch {
            base_symbol_id: parse_symbol(lineage_match.base_symbol_id)?,
            head_symbol_id: parse_symbol(lineage_match.head_symbol_id)?,
            confidence: u16::try_from(lineage_match.confidence)
                .map_err(|_| ClientError::InvalidResponseCorrelation)?,
            is_rename: lineage_match.is_rename,
        });
    }
    Ok(HistoryCompare {
        context,
        matched_states: HistoryMatchedStates {
            base_generation,
            head_generation,
            coverage: wire_states.coverage,
        },
        changes,
        architecture_delta: HistoryArchitectureDelta {
            new_cross_service_edges: wire_delta.new_cross_service_edges,
            removed_cross_service_edges: wire_delta.removed_cross_service_edges,
            new_boundaries: wire_delta.new_boundaries,
            removed_boundaries: wire_delta.removed_boundaries,
        },
        breaking_candidates,
        lineage,
        execution_completeness,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "each argument is one bounded advanced query dimension"
)]
fn build_advanced_query_request(
    repository: RepositoryId,
    generation: GenerationSelector,
    query_ast: &str,
    explain: Option<bool>,
    max_results: Option<u16>,
    max_depth: Option<u8>,
    cost_limit: Option<u64>,
    page_offset: u64,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if query_ast.is_empty() || query_ast.len() > 65_536 {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if max_results.is_some_and(|results| !(1..=1_000).contains(&results)) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    if max_depth.is_some_and(|depth| !(1..=5).contains(&depth)) {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(daemon::request_envelope::Request::AdvancedQuery(
        daemon::AdvancedQueryRequest {
            schema_version: Some(first_slice_schema()),
            repository: Some(repository_to_wire(repository)),
            generation: Some(generation_selector_to_wire(generation)),
            query_ast: query_ast.to_owned(),
            explain,
            max_results: max_results.map(u32::from),
            max_depth: max_depth.map(u32::from),
            cost_limit,
            page_offset,
        },
    ))
}

fn parse_advanced_query(
    response: daemon::AdvancedQueryResponse,
    repository: RepositoryId,
    selector: GenerationSelector,
    max_results: Option<u16>,
    page_offset: u64,
) -> Result<AdvancedQuery, ClientError> {
    require_first_slice_response_schema(response.schema_version)?;
    let legacy_truncated = matches!(response.completeness.as_str(), "paged" | "truncated");
    let execution_completeness = parse_result_completeness(
        response.result_completeness,
        Some(legacy_truncated),
        response.next_page_offset.is_some(),
    )?;
    let context = parse_query_context(response.context, repository, selector)?;
    if response.columns.is_empty() || response.columns.len() > 64 {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut columns = Vec::new();
    columns
        .try_reserve_exact(response.columns.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for column in response.columns {
        if column.name.is_empty()
            || column.name.len() > 256
            || column.column_type.is_empty()
            || column.column_type.len() > 32
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        columns.push(AdvancedColumn {
            name: column.name,
            column_type: column.column_type,
        });
    }
    if response.rows.len() > usize::from(max_results.unwrap_or(100)) {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let returned_rows =
        u64::try_from(response.rows.len()).map_err(|_| ClientError::InvalidResponseCorrelation)?;
    let returned_end = page_offset
        .checked_add(returned_rows)
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    let mut rows = Vec::new();
    rows.try_reserve_exact(response.rows.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for row in response.rows {
        let value: serde_json::Value =
            serde_json::from_str(&row).map_err(|_| ClientError::InvalidResponseCorrelation)?;
        rows.push(value);
    }
    let plan = match response.plan {
        Some(plan) => {
            if plan.estimated_cost > 10_000_000
                || plan.operators.len() > 64
                || plan.applied_limits.len() > 16
            {
                return Err(ClientError::InvalidResponseCorrelation);
            }
            Some(AdvancedPlan {
                estimated_cost: plan.estimated_cost,
                operators: plan.operators,
                applied_limits: plan.applied_limits,
            })
        }
        None => None,
    };
    if response.completeness.is_empty()
        || response.completeness.len() > 32
        || (response.completeness == "paged") != response.next_page_offset.is_some()
        || response
            .next_page_offset
            .is_some_and(|next| next != returned_end || next <= page_offset)
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(AdvancedQuery {
        context,
        columns,
        rows,
        plan,
        completeness: response.completeness,
        next_page_offset: response.next_page_offset,
        execution_completeness,
    })
}

#[cfg(test)]
fn parse_code_locate(
    response: daemon::CodeLocateResponse,
    repository: RepositoryId,
    selector: GenerationSelector,
    maximum_results: u32,
    page_offset: u64,
) -> Result<CodeLocate, ClientError> {
    parse_code_locate_for_minor(
        response,
        repository,
        selector,
        maximum_results,
        page_offset,
        CURRENT_PROTOCOL_MINOR,
    )
}

fn parse_code_locate_for_minor(
    response: daemon::CodeLocateResponse,
    repository: RepositoryId,
    selector: GenerationSelector,
    maximum_results: u32,
    page_offset: u64,
    selected_protocol_minor: u32,
) -> Result<CodeLocate, ClientError> {
    require_first_slice_response_schema(response.schema_version)?;
    let execution_completeness = parse_result_completeness(
        response.completeness,
        Some(response.truncated),
        response.next_page_offset.is_some(),
    )?;
    let context = parse_query_context(response.context, repository, selector)?;
    let returned_results =
        u64::try_from(response.hits.len()).map_err(|_| ClientError::InvalidResponseCorrelation)?;
    let returned_end = page_offset
        .checked_add(returned_results)
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    if response.hits.len()
        > usize::try_from(maximum_results).map_err(|_| ClientError::InvalidResponseCorrelation)?
        || response.matched_candidates < returned_end
        || !response.truncated && response.matched_candidates != returned_end
        || context.usage.results < returned_results
        || response.next_page_offset.is_some_and(|next| {
            !response.truncated || next != returned_end || next >= response.matched_candidates
        })
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut hits = Vec::new();
    hits.try_reserve_exact(response.hits.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for hit in response.hits {
        let file = parse_file(hit.file)?;
        let source = hit
            .source
            .map(|source| parse_source_reference(source, &context))
            .transpose()?;
        let symbol = hit
            .symbol
            .map(|symbol| parse_symbol(Some(symbol)))
            .transpose()?;
        if hit.score > 1_000
            || source.as_ref().is_some_and(|source| source.file != file)
            || hit.signature_truncated && hit.signature.is_none()
            || hit.signature.as_ref().is_some_and(|signature| {
                signature.is_empty()
                    || signature.len() > 4_096
                    || signature.as_bytes().contains(&0)
                    || symbol.is_none()
                    || source.is_none()
            })
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        let extracted_from = parse_extracted_from(hit.extracted_from, file, &context)?;
        if extracted_from.is_some() && source.is_none() {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        hits.push(LocateHit {
            extracted_from,
            signature: hit.signature,
            signature_truncated: hit.signature_truncated,
            symbol,
            file,
            identifier: hit.identifier,
            qualified_name: hit.qualified_name,
            path: hit.path,
            kind: hit.kind,
            language: hit.language,
            tier: parse_analysis_tier(hit.tier)?,
            generated: hit.generated,
            score: hit.score,
            source,
        });
    }
    let conditional_activity = parse_conditional_activity(
        response.conditional_activity,
        &context,
        hits.iter()
            .enumerate()
            .filter(|(_, hit)| conditional_language(&hit.language))
            .map(|(index, hit)| ConditionalActivitySubject {
                index,
                basis: if hit.symbol.is_some() {
                    ConditionalActivityBasis::DefinitionToken
                } else {
                    ConditionalActivityBasis::ReturnedRange
                },
                source: hit.source.as_ref(),
                start_byte: hit.source.as_ref().map_or(0, |source| source.start_byte),
                end_byte: hit.source.as_ref().map_or(0, |source| source.end_byte),
            }),
        hits.len(),
        200,
        selected_protocol_minor,
        &execution_completeness,
        response.next_page_offset.is_some(),
    )?;
    Ok(CodeLocate {
        context,
        hits,
        matched_candidates: response.matched_candidates,
        truncated: response.truncated,
        next_page_offset: response.next_page_offset,
        execution_completeness,
        conditional_activity,
    })
}

fn parse_symbol_explain(
    response: daemon::SymbolExplainResponse,
    repository: RepositoryId,
    selector: GenerationSelector,
    requested: &[SymbolId],
    relation_sample_limit: u8,
) -> Result<SymbolExplain, ClientError> {
    require_first_slice_response_schema(response.schema_version)?;
    let execution_completeness =
        parse_result_completeness(response.completeness, Some(response.truncated), false)?;
    let context = parse_query_context(response.context, repository, selector)?;
    let total = response
        .symbols
        .len()
        .checked_add(response.unresolved_symbols.len())
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    if total > requested.len() || (!response.truncated && total != requested.len()) {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut symbols = Vec::new();
    symbols
        .try_reserve_exact(response.symbols.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for explanation in response.symbols {
        let symbol = parse_symbol(explanation.symbol)?;
        let definition = parse_source_reference(
            explanation
                .definition
                .ok_or(ClientError::InvalidResponseCorrelation)?,
            &context,
        )?;
        if explanation.qualified_name.is_empty()
            || explanation.qualified_name.len() > 4_096
            || explanation
                .container
                .as_ref()
                .is_some_and(|value| value.len() > 4_096)
            || explanation
                .source_preview
                .as_ref()
                .is_some_and(|value| value.len() > 262_144)
            || explanation.relation_samples.len() > MAX_SYMBOL_RELATION_SAMPLES
            || explanation.section_gaps.len() > 10
            || explanation
                .section_gaps
                .iter()
                .any(|gap| gap.is_empty() || gap.len() > 256)
            || explanation
                .provenance_frontend_version
                .as_ref()
                .is_some_and(|value| value.is_empty() || value.len() > 256)
            || explanation
                .provenance_rule
                .as_ref()
                .is_some_and(|value| value.is_empty() || value.len() > 256)
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        // The request bounds each kind; the public projection separately bounds
        // the combined vector. Applying one kind's ceiling to the vector loses
        // otherwise valid multi-kind explanations.
        {
            let mut counts = BTreeMap::<&str, u8>::new();
            for sample in &explanation.relation_samples {
                let count = counts.entry(sample.kind.as_str()).or_default();
                if *count >= relation_sample_limit {
                    return Err(ClientError::InvalidResponseCorrelation);
                }
                *count += 1;
            }
        }
        let mut relation_samples = Vec::new();
        relation_samples
            .try_reserve_exact(explanation.relation_samples.len())
            .map_err(|_| ClientError::ResponseAllocationFailed)?;
        for sample in explanation.relation_samples {
            if sample.kind.is_empty()
                || sample.kind.len() > 256
                || !matches!(sample.direction.as_str(), "inbound" | "outbound")
                || sample.confidence > 1_000
                || sample.source_refs.len() > 8
            {
                return Err(ClientError::InvalidResponseCorrelation);
            }
            let target = sample
                .target
                .map(|target| parse_symbol(Some(target)))
                .transpose()?;
            let mut source_refs = Vec::new();
            source_refs
                .try_reserve_exact(sample.source_refs.len())
                .map_err(|_| ClientError::ResponseAllocationFailed)?;
            for source in sample.source_refs {
                source_refs.push(parse_source_reference(source, &context)?);
            }
            relation_samples.push(SymbolRelationSample {
                kind: sample.kind,
                direction: sample.direction,
                target,
                source_refs,
                confidence: u16::try_from(sample.confidence)
                    .map_err(|_| ClientError::InvalidResponseCorrelation)?,
            });
        }
        if explanation.confidence > 1_000
            || symbols
                .iter()
                .any(|prior: &SymbolExplanation| prior.symbol == symbol)
            || !requested.contains(&symbol)
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        symbols.push(SymbolExplanation {
            symbol,
            kind: explanation.kind,
            display_name: explanation.display_name,
            qualified_name: explanation.qualified_name,
            signature: explanation.signature,
            definition,
            outbound_exact: explanation.outbound_exact,
            outbound_candidates: explanation.outbound_candidates,
            inbound_exact: explanation.inbound_exact,
            inbound_candidates: explanation.inbound_candidates,
            references_exact: explanation.references_exact,
            container: explanation.container,
            relation_samples,
            source_preview: explanation.source_preview,
            section_gaps: explanation.section_gaps,
            provider: explanation.provider,
            evidence: explanation.evidence,
            language: explanation.language,
            tier: parse_analysis_tier(explanation.tier)?,
            confidence: explanation.confidence,
            provenance_frontend_version: explanation.provenance_frontend_version,
            provenance_rule: explanation.provenance_rule,
        });
    }
    let mut unresolved_symbols = Vec::new();
    unresolved_symbols
        .try_reserve_exact(response.unresolved_symbols.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for unresolved in response.unresolved_symbols {
        let unresolved = parse_symbol(Some(unresolved))?;
        if !requested.contains(&unresolved)
            || unresolved_symbols.contains(&unresolved)
            || symbols.iter().any(|resolved| resolved.symbol == unresolved)
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        unresolved_symbols.push(unresolved);
    }
    if !ids_form_subsequence(symbols.iter().map(|item| item.symbol), requested)
        || !ids_form_subsequence(unresolved_symbols.iter().copied(), requested)
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(SymbolExplain {
        context,
        symbols,
        unresolved_symbols,
        truncated: response.truncated,
        execution_completeness,
    })
}

#[cfg(test)]
fn parse_source_read(
    response: daemon::SourceReadResponse,
    repository: RepositoryId,
    selector: GenerationSelector,
    requested: &[SourceReference],
    projection: SourceReadOptions,
) -> Result<SourceRead, ClientError> {
    parse_source_read_for_minor(
        response,
        repository,
        selector,
        requested,
        projection,
        CURRENT_PROTOCOL_MINOR,
    )
}

fn parse_source_read_for_minor(
    response: daemon::SourceReadResponse,
    repository: RepositoryId,
    selector: GenerationSelector,
    requested: &[SourceReference],
    projection: SourceReadOptions,
    selected_protocol_minor: u32,
) -> Result<SourceRead, ClientError> {
    if response.total_text_bytes != 0 || response.prefix_truncated.is_some() {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    require_first_slice_response_schema(response.schema_version)?;
    let execution_completeness =
        parse_result_completeness(response.completeness, Some(response.truncated), false)?;
    let context = parse_query_context(response.context, repository, selector)?;
    let expected = if projection.merge_overlaps {
        merge_client_source_references(requested)?
    } else {
        requested.to_vec()
    };
    if context.generation
        != requested
            .first()
            .ok_or(ClientError::InvalidResponseCorrelation)?
            .generation
        || response.chunks.len() > expected.len()
        || (!response.truncated && response.chunks.len() != expected.len())
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut chunks = Vec::new();
    chunks
        .try_reserve_exact(response.chunks.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    let mut source_bytes = 0_u64;
    for (chunk, expected) in response.chunks.into_iter().zip(&expected) {
        let start_line = chunk.included_start_line;
        let end_line = chunk.included_end_line;
        let content = chunk.exact_content;
        let source = parse_source_reference(
            chunk
                .source
                .ok_or(ClientError::InvalidResponseCorrelation)?,
            &context,
        )?;
        let content_hash = parse_content_hash(chunk.content_hash)?;
        let length = chunk
            .end_byte
            .checked_sub(chunk.start_byte)
            .ok_or(ClientError::InvalidResponseCorrelation)?;
        if &source != expected
            || chunk.physical_encoding.is_some()
            || chunk.start_byte > source.start_byte
            || chunk.end_byte < source.end_byte
            || projection.context_lines_before == 0 && chunk.start_byte != source.start_byte
            || projection.context_lines_after == 0 && chunk.end_byte != source.end_byte
            || projection.include_line_numbers
                && (start_line.is_none()
                    || end_line.is_none()
                    || start_line > end_line
                    || start_line == Some(0))
            || !projection.include_line_numbers && (start_line.is_some() || end_line.is_some())
            || chunk.start_line != start_line.unwrap_or(0)
            || chunk.end_line != end_line.unwrap_or(0)
            || content_hash != source.content_hash
            || u64::try_from(content.len()).map_err(|_| ClientError::InvalidResponseCorrelation)?
                != length
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        let encoding = match daemon::SourceReadEncoding::try_from(chunk.encoding) {
            Ok(daemon::SourceReadEncoding::Utf8) if projection.encoding == SourceEncoding::Utf8 => {
                let decoded = std::str::from_utf8(&content)
                    .map_err(|_| ClientError::InvalidResponseCorrelation)?;
                if chunk.content != decoded {
                    return Err(ClientError::InvalidResponseCorrelation);
                }
                SourceEncoding::Utf8
            }
            Ok(daemon::SourceReadEncoding::Bytes)
                if projection.encoding == SourceEncoding::Bytes =>
            {
                if !chunk.content.is_empty() {
                    return Err(ClientError::InvalidResponseCorrelation);
                }
                SourceEncoding::Bytes
            }
            _ => return Err(ClientError::InvalidResponseCorrelation),
        };
        source_bytes = source_bytes
            .checked_add(length)
            .ok_or(ClientError::InvalidResponseCorrelation)?;
        let extracted_from = parse_extracted_from(chunk.extracted_from, source.file, &context)?;
        chunks.push(SourceChunk {
            extracted_from,
            source,
            path: chunk.path,
            start_byte: chunk.start_byte,
            end_byte: chunk.end_byte,
            start_line,
            end_line,
            content,
            encoding,
            content_hash,
            language: chunk.language,
            tier: parse_analysis_tier(chunk.tier)?,
            generated: chunk.generated,
        });
    }
    if source_bytes != response.total_source_bytes
        || source_bytes != context.usage.source_bytes
        || context.usage.results
            != u64::try_from(chunks.len()).map_err(|_| ClientError::InvalidResponseCorrelation)?
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let conditional_activity = parse_conditional_activity(
        response.conditional_activity,
        &context,
        chunks
            .iter()
            .enumerate()
            .filter(|(_, chunk)| conditional_language(&chunk.language))
            .map(|(index, chunk)| ConditionalActivitySubject {
                index,
                basis: ConditionalActivityBasis::ReturnedRange,
                source: Some(&chunk.source),
                start_byte: chunk.start_byte,
                end_byte: chunk.end_byte,
            }),
        chunks.len(),
        32,
        selected_protocol_minor,
        &execution_completeness,
        false,
    )?;
    let source_recovery = source_recovery::parse_source_recovery(
        response.source_recovery,
        chunks.iter().map(|chunk| chunk.source.file),
        selected_protocol_minor,
    )?;
    source_recovery::validate_recovery_coverage(
        &source_recovery,
        &context,
        chunks.iter().map(|chunk| chunk.tier),
    )?;
    Ok(SourceRead {
        context,
        chunks,
        source_recovery,
        total_source_bytes: response.total_source_bytes,
        truncated: response.truncated,
        execution_completeness,
        conditional_activity,
    })
}

fn conditional_language(language: &str) -> bool {
    matches!(language, "vba" | "visual-basic-classic")
}

struct ConditionalActivitySubject<'a> {
    index: usize,
    basis: ConditionalActivityBasis,
    source: Option<&'a SourceReference>,
    start_byte: u64,
    end_byte: u64,
}

#[expect(
    clippy::too_many_arguments,
    reason = "each argument is a distinct response admission bound"
)]
fn parse_conditional_activity<'a>(
    wire: Vec<daemon::ConditionalActivityAssessment>,
    context: &QueryContext,
    subjects: impl Iterator<Item = ConditionalActivitySubject<'a>>,
    returned_count: usize,
    maximum_assessments: usize,
    selected_protocol_minor: u32,
    completeness: &ResultCompleteness,
    has_continuation: bool,
) -> Result<Vec<ConditionalActivityAssessment>, ClientError> {
    let supported = selected_protocol_minor >= CONDITIONAL_ACTIVITY_PROTOCOL_MINOR;
    if wire.len() > maximum_assessments || (!supported && !wire.is_empty()) {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut assessments = Vec::new();
    assessments
        .try_reserve_exact(if supported {
            wire.len()
        } else {
            returned_count.min(maximum_assessments)
        })
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    let mut wire = wire.into_iter();
    for subject in subjects {
        if assessments.len() == maximum_assessments || supported && subject.source.is_none() {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        let result_index =
            u32::try_from(subject.index).map_err(|_| ClientError::InvalidResponseCorrelation)?;
        let assessment = if supported {
            let item = wire.next().ok_or(ClientError::InvalidResponseCorrelation)?;
            if item.result_index != result_index {
                return Err(ClientError::InvalidResponseCorrelation);
            }
            parse_conditional_activity_entry(item, context)?
        } else {
            // Legacy transport cannot authenticate a definition token or membership.
            let assessed_source_ref = if subject.basis == ConditionalActivityBasis::ReturnedRange {
                subject
                    .source
                    .map(|source| {
                        SourceReference::new(
                            source.repository,
                            source.generation,
                            source.file,
                            subject.start_byte..subject.end_byte,
                            source.content_hash,
                            None,
                        )
                    })
                    .transpose()?
            } else {
                None
            };
            ConditionalActivityAssessment {
                result_index,
                basis: subject.basis,
                activity: ConditionalActivityState::Unproven,
                assessed_source_ref,
                inventory: None,
                reason: Some(ConditionalActivityReason::TransportUnavailable),
            }
        };
        if assessment.basis != subject.basis {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        if let Some(assessed) = &assessment.assessed_source_ref {
            let returned = subject
                .source
                .ok_or(ClientError::InvalidResponseCorrelation)?;
            if !same_source_identity(assessed, returned)
                || assessed.start_byte < subject.start_byte
                || assessed.end_byte > subject.end_byte
                || assessment.basis == ConditionalActivityBasis::DefinitionToken
                    && assessed.start_byte == assessed.end_byte
                || assessment.basis == ConditionalActivityBasis::ReturnedRange
                    && (assessed.start_byte != subject.start_byte
                        || assessed.end_byte != subject.end_byte)
            {
                return Err(ClientError::InvalidResponseCorrelation);
            }
        } else if assessment.basis == ConditionalActivityBasis::ReturnedRange
            && subject.source.is_some()
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        if matches!(
            assessment.reason,
            Some(
                ConditionalActivityReason::MissingDefinition
                    | ConditionalActivityReason::AmbiguousDefinition
            )
        ) && assessment.basis != ConditionalActivityBasis::DefinitionToken
            || assessment.reason == Some(ConditionalActivityReason::ScanIncomplete)
                && (completeness.state != ResultCompletenessState::Truncated
                    || !completeness.limiting_resources.iter().any(|resource| {
                        matches!(
                            resource.kind,
                            LimitingResourceKind::Rows | LimitingResourceKind::MemoryBytes
                        )
                    })
                    || has_continuation)
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        assessments.push(assessment);
    }
    if wire.next().is_some() {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(assessments)
}

fn same_source_identity(left: &SourceReference, right: &SourceReference) -> bool {
    left.repository == right.repository
        && left.generation == right.generation
        && left.file == right.file
        && left.content_hash == right.content_hash
}

fn parse_conditional_activity_entry(
    wire: daemon::ConditionalActivityAssessment,
    context: &QueryContext,
) -> Result<ConditionalActivityAssessment, ClientError> {
    let basis = match daemon::ConditionalActivityBasis::try_from(wire.basis) {
        Ok(daemon::ConditionalActivityBasis::DefinitionToken) => {
            ConditionalActivityBasis::DefinitionToken
        }
        Ok(daemon::ConditionalActivityBasis::ReturnedRange) => {
            ConditionalActivityBasis::ReturnedRange
        }
        _ => return Err(ClientError::InvalidResponseCorrelation),
    };
    let activity = match daemon::ConditionalActivityState::try_from(wire.activity) {
        Ok(daemon::ConditionalActivityState::Active) => ConditionalActivityState::Active,
        Ok(daemon::ConditionalActivityState::Inactive) => ConditionalActivityState::Inactive,
        Ok(daemon::ConditionalActivityState::Unproven) => ConditionalActivityState::Unproven,
        _ => return Err(ClientError::InvalidResponseCorrelation),
    };
    let reason = wire
        .reason
        .map(
            |reason| match daemon::ConditionalActivityReason::try_from(reason) {
                Ok(daemon::ConditionalActivityReason::NoInventory) => {
                    Ok(ConditionalActivityReason::NoInventory)
                }
                Ok(daemon::ConditionalActivityReason::IncompleteInventory) => {
                    Ok(ConditionalActivityReason::IncompleteInventory)
                }
                Ok(daemon::ConditionalActivityReason::MissingDefinition) => {
                    Ok(ConditionalActivityReason::MissingDefinition)
                }
                Ok(daemon::ConditionalActivityReason::AmbiguousDefinition) => {
                    Ok(ConditionalActivityReason::AmbiguousDefinition)
                }
                Ok(daemon::ConditionalActivityReason::CrossScope) => {
                    Ok(ConditionalActivityReason::CrossScope)
                }
                Ok(daemon::ConditionalActivityReason::EmptyRange) => {
                    Ok(ConditionalActivityReason::EmptyRange)
                }
                Ok(daemon::ConditionalActivityReason::MembershipUnproven) => {
                    Ok(ConditionalActivityReason::MembershipUnproven)
                }
                Ok(daemon::ConditionalActivityReason::ScanIncomplete) => {
                    Ok(ConditionalActivityReason::ScanIncomplete)
                }
                Ok(daemon::ConditionalActivityReason::TransportUnavailable) => {
                    Ok(ConditionalActivityReason::TransportUnavailable)
                }
                _ => Err(ClientError::InvalidResponseCorrelation),
            },
        )
        .transpose()?;
    let assessed_source_ref = wire
        .assessed_source_ref
        .map(|source| parse_source_reference(source, context))
        .transpose()?;
    let inventory = wire
        .inventory
        .map(|inventory| {
            let scope = inventory
                .scope
                .ok_or(ClientError::InvalidResponseCorrelation)?;
            let source = assessed_source_ref
                .as_ref()
                .ok_or(ClientError::InvalidResponseCorrelation)?;
            if scope.start_byte >= scope.end_byte
                || source.start_byte == source.end_byte
                || scope.start_byte > source.start_byte
                || scope.end_byte < source.end_byte
            {
                return Err(ClientError::InvalidResponseCorrelation);
            }
            Ok(ConditionalActivityInventory {
                fact_id: parse_planning_fact(
                    inventory
                        .fact_id
                        .ok_or(ClientError::InvalidResponseCorrelation)?,
                )?,
                parser_provenance_id: parse_planning_fact(
                    inventory
                        .parser_provenance_id
                        .ok_or(ClientError::InvalidResponseCorrelation)?,
                )?,
                scope: ConditionalActivityScope {
                    start_byte: scope.start_byte,
                    end_byte: scope.end_byte,
                },
                complete: inventory.complete,
            })
        })
        .transpose()?;
    let nonempty = assessed_source_ref
        .as_ref()
        .is_some_and(|source| source.start_byte < source.end_byte);
    let valid = match activity {
        ConditionalActivityState::Active | ConditionalActivityState::Inactive => {
            nonempty
                && reason.is_none()
                && inventory
                    .as_ref()
                    .is_some_and(|inventory| inventory.complete)
        }
        ConditionalActivityState::Unproven => match reason {
            Some(ConditionalActivityReason::IncompleteInventory) => inventory
                .as_ref()
                .is_some_and(|inventory| !inventory.complete),
            Some(ConditionalActivityReason::MembershipUnproven) => inventory
                .as_ref()
                .is_some_and(|inventory| inventory.complete),
            Some(
                ConditionalActivityReason::MissingDefinition
                | ConditionalActivityReason::AmbiguousDefinition,
            ) => inventory.is_none() && assessed_source_ref.is_none(),
            Some(ConditionalActivityReason::EmptyRange) => {
                inventory.is_none()
                    && assessed_source_ref
                        .as_ref()
                        .is_some_and(|source| source.start_byte == source.end_byte)
            }
            Some(
                ConditionalActivityReason::ScanIncomplete
                | ConditionalActivityReason::TransportUnavailable,
            ) => inventory.is_none(),
            Some(
                ConditionalActivityReason::NoInventory | ConditionalActivityReason::CrossScope,
            ) => inventory.is_none() && nonempty,
            None => false,
        },
    };
    if !valid {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(ConditionalActivityAssessment {
        result_index: wire.result_index,
        basis,
        activity,
        assessed_source_ref,
        inventory,
        reason,
    })
}

fn merge_client_source_references(
    requested: &[SourceReference],
) -> Result<Vec<SourceReference>, ClientError> {
    let mut ordered = requested.to_vec();
    ordered.sort_by(|left, right| {
        left.repository
            .cmp(&right.repository)
            .then_with(|| left.generation.cmp(&right.generation))
            .then_with(|| left.file.cmp(&right.file))
            .then_with(|| left.content_hash.cmp(&right.content_hash))
            .then_with(|| left.start_byte.cmp(&right.start_byte))
            .then_with(|| left.end_byte.cmp(&right.end_byte))
    });
    let mut merged = Vec::<SourceReference>::new();
    merged
        .try_reserve_exact(ordered.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for reference in ordered {
        let merge_with_previous = merged.last().is_some_and(|existing| {
            existing.repository == reference.repository
                && existing.generation == reference.generation
                && existing.file == reference.file
                && existing.content_hash == reference.content_hash
                && reference.start_byte < existing.end_byte
        });
        if merge_with_previous {
            let existing = merged
                .last_mut()
                .ok_or(ClientError::InvalidResponseCorrelation)?;
            *existing = SourceReference::new(
                reference.repository,
                reference.generation,
                reference.file,
                existing.start_byte.min(reference.start_byte)
                    ..existing.end_byte.max(reference.end_byte),
                reference.content_hash,
                None,
            )?;
        } else {
            merged.push(reference);
        }
    }
    Ok(merged)
}

fn parse_result_completeness(
    wire: Option<daemon::FirstSliceCompleteness>,
    legacy_truncated: Option<bool>,
    has_continuation: bool,
) -> Result<ResultCompleteness, ClientError> {
    let Some(wire) = wire else {
        if legacy_truncated == Some(true) {
            return Ok(ResultCompleteness {
                state: ResultCompletenessState::Truncated,
                limiting_resources: vec![LimitingResource {
                    kind: LimitingResourceKind::Capability,
                    limit: None,
                    observed: None,
                }],
                continuation: if has_continuation {
                    ContinuationAvailability::Available
                } else {
                    ContinuationAvailability::Unavailable
                },
                guidance: vec![if has_continuation {
                    ContinuationGuidance::UseCursor
                } else {
                    ContinuationGuidance::UnsupportedNoContinuation
                }],
            });
        }
        return Ok(indeterminate_completeness(has_continuation));
    };

    let state = match daemon::FirstSliceCompletenessState::try_from(wire.state) {
        Ok(daemon::FirstSliceCompletenessState::FirstSliceCompletenessComplete) => {
            ResultCompletenessState::Complete
        }
        Ok(daemon::FirstSliceCompletenessState::FirstSliceCompletenessTruncated) => {
            ResultCompletenessState::Truncated
        }
        Ok(daemon::FirstSliceCompletenessState::FirstSliceCompletenessUnsupportedPartial) => {
            ResultCompletenessState::UnsupportedPartial
        }
        Ok(daemon::FirstSliceCompletenessState::FirstSliceCompletenessIndeterminate)
        | Ok(daemon::FirstSliceCompletenessState::FirstSliceCompletenessUnspecified)
        | Err(_) => return Ok(indeterminate_completeness(has_continuation)),
    };
    let continuation = match daemon::FirstSliceContinuationAvailability::try_from(wire.continuation)
    {
        Ok(daemon::FirstSliceContinuationAvailability::FirstSliceContinuationNotApplicable) => {
            ContinuationAvailability::NotApplicable
        }
        Ok(daemon::FirstSliceContinuationAvailability::FirstSliceContinuationAvailable) => {
            ContinuationAvailability::Available
        }
        Ok(daemon::FirstSliceContinuationAvailability::FirstSliceContinuationUnavailable) => {
            ContinuationAvailability::Unavailable
        }
        Ok(daemon::FirstSliceContinuationAvailability::FirstSliceContinuationUnspecified)
        | Err(_) => return Ok(indeterminate_completeness(has_continuation)),
    };
    if wire.limiting_resources.len() > 14 || wire.guidance.len() > 9 {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut limiting_resources = Vec::new();
    limiting_resources
        .try_reserve_exact(wire.limiting_resources.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for resource in wire.limiting_resources {
        let Some(kind) = parse_limiting_resource_kind(resource.kind) else {
            return Ok(indeterminate_completeness(has_continuation));
        };
        if resource
            .limit
            .zip(resource.observed)
            .is_some_and(|(limit, observed)| observed < limit)
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        limiting_resources.push(LimitingResource {
            kind,
            limit: resource.limit,
            observed: resource.observed,
        });
    }
    limiting_resources.sort_unstable();
    if limiting_resources
        .windows(2)
        .any(|pair| pair[0].kind == pair[1].kind)
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut guidance = Vec::new();
    guidance
        .try_reserve_exact(wire.guidance.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for guidance_value in wire.guidance {
        let Some(value) = parse_continuation_guidance(guidance_value) else {
            return Ok(indeterminate_completeness(has_continuation));
        };
        guidance.push(value);
    }
    guidance.sort_unstable();
    if guidance.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(ClientError::InvalidResponseCorrelation);
    }

    let legacy_matches = match (state, legacy_truncated) {
        (_, None) => true,
        (ResultCompletenessState::Truncated, Some(value)) => value,
        (_, Some(value)) => !value,
    };
    let valid = legacy_matches
        && (continuation == ContinuationAvailability::Available) == has_continuation
        && match state {
            ResultCompletenessState::Complete => {
                limiting_resources.is_empty()
                    && continuation == ContinuationAvailability::NotApplicable
                    && guidance.is_empty()
            }
            ResultCompletenessState::Truncated => {
                !limiting_resources.is_empty()
                    && continuation != ContinuationAvailability::NotApplicable
                    && match continuation {
                        ContinuationAvailability::Available => {
                            guidance.contains(&ContinuationGuidance::UseCursor)
                        }
                        ContinuationAvailability::Unavailable => !guidance.is_empty(),
                        ContinuationAvailability::NotApplicable => false,
                    }
            }
            ResultCompletenessState::UnsupportedPartial => {
                limiting_resources.iter().any(|resource| {
                    matches!(
                        resource.kind,
                        LimitingResourceKind::Capability | LimitingResourceKind::Coverage
                    )
                }) && continuation == ContinuationAvailability::Unavailable
                    && !guidance.is_empty()
            }
            ResultCompletenessState::Indeterminate => false,
        };
    if !valid {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(ResultCompleteness {
        state,
        limiting_resources,
        continuation,
        guidance,
    })
}

fn indeterminate_completeness(has_continuation: bool) -> ResultCompleteness {
    ResultCompleteness {
        state: ResultCompletenessState::Indeterminate,
        limiting_resources: Vec::new(),
        continuation: if has_continuation {
            ContinuationAvailability::Available
        } else {
            ContinuationAvailability::Unavailable
        },
        guidance: vec![if has_continuation {
            ContinuationGuidance::UseCursor
        } else {
            ContinuationGuidance::UnsupportedNoContinuation
        }],
    }
}

fn parse_limiting_resource_kind(value: i32) -> Option<LimitingResourceKind> {
    match daemon::FirstSliceLimitingResourceKind::try_from(value).ok()? {
        daemon::FirstSliceLimitingResourceKind::FirstSliceLimitRows => {
            Some(LimitingResourceKind::Rows)
        }
        daemon::FirstSliceLimitingResourceKind::FirstSliceLimitEdges => {
            Some(LimitingResourceKind::Edges)
        }
        daemon::FirstSliceLimitingResourceKind::FirstSliceLimitResults => {
            Some(LimitingResourceKind::Results)
        }
        daemon::FirstSliceLimitingResourceKind::FirstSliceLimitDepth => {
            Some(LimitingResourceKind::Depth)
        }
        daemon::FirstSliceLimitingResourceKind::FirstSliceLimitPaths => {
            Some(LimitingResourceKind::Paths)
        }
        daemon::FirstSliceLimitingResourceKind::FirstSliceLimitSourceBytes => {
            Some(LimitingResourceKind::SourceBytes)
        }
        daemon::FirstSliceLimitingResourceKind::FirstSliceLimitResponseBytes => {
            Some(LimitingResourceKind::ResponseBytes)
        }
        daemon::FirstSliceLimitingResourceKind::FirstSliceLimitMemoryBytes => {
            Some(LimitingResourceKind::MemoryBytes)
        }
        daemon::FirstSliceLimitingResourceKind::FirstSliceLimitDeadline => {
            Some(LimitingResourceKind::Deadline)
        }
        daemon::FirstSliceLimitingResourceKind::FirstSliceLimitEstimatedTokens => {
            Some(LimitingResourceKind::EstimatedTokens)
        }
        daemon::FirstSliceLimitingResourceKind::FirstSliceLimitCancellation => {
            Some(LimitingResourceKind::Cancellation)
        }
        daemon::FirstSliceLimitingResourceKind::FirstSliceLimitCapability => {
            Some(LimitingResourceKind::Capability)
        }
        daemon::FirstSliceLimitingResourceKind::FirstSliceLimitCoverage => {
            Some(LimitingResourceKind::Coverage)
        }
        daemon::FirstSliceLimitingResourceKind::FirstSliceLimitPageSize => {
            Some(LimitingResourceKind::PageSize)
        }
        daemon::FirstSliceLimitingResourceKind::FirstSliceLimitUnspecified => None,
    }
}

fn parse_continuation_guidance(value: i32) -> Option<ContinuationGuidance> {
    match daemon::FirstSliceContinuationGuidance::try_from(value).ok()? {
        daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceUseCursor => {
            Some(ContinuationGuidance::UseCursor)
        }
        daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceNarrowScope => {
            Some(ContinuationGuidance::NarrowScope)
        }
        daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceSplitRequest => {
            Some(ContinuationGuidance::SplitRequest)
        }
        daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceReduceDepth => {
            Some(ContinuationGuidance::ReduceDepth)
        }
        daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceReduceRelations => {
            Some(ContinuationGuidance::ReduceRelations)
        }
        daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceRequestSource => {
            Some(ContinuationGuidance::RequestSource)
        }
        daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceIncreaseBudgetWithinLimit => {
            Some(ContinuationGuidance::IncreaseBudgetWithinLimit)
        }
        daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceRefreshCoverage => {
            Some(ContinuationGuidance::RefreshCoverage)
        }
        daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceUnsupportedNoContinuation => {
            Some(ContinuationGuidance::UnsupportedNoContinuation)
        }
        daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceUnspecified => None,
    }
}

fn parse_query_context(
    context: Option<daemon::FirstSliceQueryContext>,
    repository: RepositoryId,
    selector: GenerationSelector,
) -> Result<QueryContext, ClientError> {
    let context = context.ok_or(ClientError::InvalidResponseCorrelation)?;
    let observed_repository = parse_repository(
        context
            .repository
            .ok_or(ClientError::InvalidResponseCorrelation)?,
    )?;
    let generation = parse_generation(
        context
            .generation
            .ok_or(ClientError::InvalidResponseCorrelation)?,
    )?;
    let parent_generation = context
        .parent_generation
        .map(parse_generation)
        .transpose()?;
    let selector_matches = match selector {
        GenerationSelector::Active => context.active_generation,
        GenerationSelector::Generation(selected) => generation == selected,
    };
    if observed_repository != repository
        || !selector_matches
        || parent_generation == Some(generation)
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let coverage_gaps = context
        .coverage_gaps
        .into_iter()
        .map(|gap| {
            if !safe_coverage_gap_label(&gap.reason)
                || gap
                    .language
                    .as_deref()
                    .is_some_and(|language| !safe_coverage_gap_label(language))
                || gap.files == 0
            {
                return Err(ClientError::InvalidResponseCorrelation);
            }
            Ok(CoverageGap {
                reason: gap.reason,
                language: gap.language,
                files: gap.files,
            })
        })
        .collect::<Result<Vec<_>, ClientError>>()?;
    if coverage_gaps.len() > 64 {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    if context.omitted_coverage_gap_groups > 0 && coverage_gaps.len() != 64 {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(QueryContext {
        repository,
        generation,
        parent_generation,
        active_generation: context.active_generation,
        structural_freshness: parse_query_freshness(
            &context.structural_freshness,
            context.active_generation,
        )?,
        semantic_freshness: parse_query_freshness(
            &context.semantic_freshness,
            context.active_generation,
        )?,
        tier: parse_analysis_tier(context.tier)?,
        coverage_status: parse_coverage_status(context.coverage_status)?,
        skipped_inputs: context.skipped_inputs,
        coverage_gaps,
        omitted_coverage_gap_groups: context.omitted_coverage_gap_groups,
        language_coverage: parse_language_coverage(context.language_coverage)?,
        usage: parse_query_usage(context.usage)?,
    })
}

fn parse_language_coverage(
    projection: Option<daemon::FirstSliceLanguageCoverageProjection>,
) -> Result<Option<Vec<LanguageCoverage>>, ClientError> {
    let Some(projection) = projection else {
        return Ok(None);
    };
    if projection.languages.len() > MAX_REPOSITORY_CATALOG_LANGUAGES {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut languages = Vec::new();
    languages
        .try_reserve_exact(projection.languages.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for row in projection.languages {
        if row.language.is_empty()
            || row.language.len() > MAX_REPOSITORY_CATALOG_LANGUAGE_BYTES
            || !row.language.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':' | b'+')
            })
            || languages
                .last()
                .is_some_and(|previous: &LanguageCoverage| previous.language >= row.language)
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        languages.push(LanguageCoverage {
            language: row.language,
            tier: parse_analysis_tier(row.tier)?,
            status: parse_coverage_status(row.status)?,
        });
    }
    Ok(Some(languages))
}

fn safe_coverage_gap_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

fn parse_query_freshness(
    value: &str,
    active_generation: bool,
) -> Result<QueryFreshness, ClientError> {
    match value {
        "current" => Ok(QueryFreshness::Current),
        "stale" => Ok(QueryFreshness::Stale),
        "superseded" => Ok(QueryFreshness::Superseded),
        // Protocols through 1.7 did not carry independent query freshness.
        // Preserve compatibility without manufacturing a current observation.
        "" if active_generation => Ok(QueryFreshness::Stale),
        "" => Ok(QueryFreshness::Superseded),
        _ => Err(ClientError::InvalidResponseCorrelation),
    }
}

fn parse_query_usage(
    usage: Option<daemon::FirstSliceQueryUsage>,
) -> Result<QueryUsage, ClientError> {
    let usage = usage.ok_or(ClientError::InvalidResponseCorrelation)?;
    Ok(QueryUsage {
        rows: usage.rows,
        edges: usage.edges,
        results: usage.results,
        source_bytes: usage.source_bytes,
        json_bytes: usage.json_bytes,
        estimated_tokens: usage.estimated_tokens,
        token_accounting: usage
            .token_accounting
            .map(parse_token_accounting_profile)
            .transpose()?,
        memory_bytes: usage.memory_bytes,
        elapsed_micros: usage.elapsed_micros,
    })
}

fn parse_token_accounting_profile(value: i32) -> Result<TokenAccountingProfile, ClientError> {
    match daemon::FirstSliceTokenAccountingProfile::try_from(value) {
        Ok(
            daemon::FirstSliceTokenAccountingProfile::FirstSliceTokenAccountingUtf8ByteUpperBoundV1,
        ) => Ok(TokenAccountingProfile::Utf8ByteUpperBoundV1),
        Ok(daemon::FirstSliceTokenAccountingProfile::FirstSliceTokenAccountingUnspecified)
        | Err(_) => Err(ClientError::InvalidResponseCorrelation),
    }
}

fn parse_extracted_from(
    reference: Option<daemon::FirstSliceSourceRef>,
    derived_file: FileId,
    context: &QueryContext,
) -> Result<Option<SourceReference>, ClientError> {
    reference
        .map(|reference| {
            let origin = parse_source_reference(reference, context)?;
            if origin.file == derived_file || origin.start_byte != 0 || origin.start_line.is_some()
            {
                return Err(ClientError::InvalidResponseCorrelation);
            }
            Ok(origin)
        })
        .transpose()
}

fn parse_source_reference(
    reference: daemon::FirstSliceSourceRef,
    context: &QueryContext,
) -> Result<SourceReference, ClientError> {
    parse_source_reference_for_scope(reference, context.repository, context.generation)
}

fn parse_source_reference_for_scope(
    reference: daemon::FirstSliceSourceRef,
    expected_repository: RepositoryId,
    expected_generation: GenerationId,
) -> Result<SourceReference, ClientError> {
    let repository = parse_repository(
        reference
            .repository
            .ok_or(ClientError::InvalidResponseCorrelation)?,
    )?;
    let generation = parse_generation(
        reference
            .generation
            .ok_or(ClientError::InvalidResponseCorrelation)?,
    )?;
    if repository != expected_repository || generation != expected_generation {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    SourceReference::new(
        repository,
        generation,
        parse_file(reference.file)?,
        reference.start_byte..reference.end_byte,
        parse_content_hash(reference.content_hash)?,
        match (reference.start_line, reference.end_line) {
            (None, None) => None,
            (Some(start), Some(end)) => Some(start..=end),
            _ => return Err(ClientError::InvalidResponseCorrelation),
        },
    )
    .map_err(|_| ClientError::InvalidResponseCorrelation)
}

fn parse_analysis_tier(value: i32) -> Result<AnalysisTier, ClientError> {
    match daemon::FirstSliceAnalysisTier::try_from(value)
        .map_err(|_| ClientError::InvalidResponseCorrelation)?
    {
        daemon::FirstSliceAnalysisTier::FirstSliceTierA => Ok(AnalysisTier::TierA),
        daemon::FirstSliceAnalysisTier::FirstSliceTierB => Ok(AnalysisTier::TierB),
        daemon::FirstSliceAnalysisTier::FirstSliceTierC => Ok(AnalysisTier::TierC),
        daemon::FirstSliceAnalysisTier::FirstSliceTierD => Ok(AnalysisTier::TierD),
        daemon::FirstSliceAnalysisTier::Unspecified => Err(ClientError::InvalidResponseCorrelation),
    }
}

fn parse_coverage_status(value: i32) -> Result<CoverageStatus, ClientError> {
    match daemon::FirstSliceCoverageStatus::try_from(value)
        .map_err(|_| ClientError::InvalidResponseCorrelation)?
    {
        daemon::FirstSliceCoverageStatus::FirstSliceCoverageComplete => {
            Ok(CoverageStatus::Complete)
        }
        daemon::FirstSliceCoverageStatus::FirstSliceCoverageBounded => Ok(CoverageStatus::Bounded),
        daemon::FirstSliceCoverageStatus::FirstSliceCoverageSampled => Ok(CoverageStatus::Sampled),
        daemon::FirstSliceCoverageStatus::FirstSliceCoverageUnknown => Ok(CoverageStatus::Unknown),
        daemon::FirstSliceCoverageStatus::Unspecified => {
            Err(ClientError::InvalidResponseCorrelation)
        }
    }
}

fn parse_operation_state(value: i32) -> Result<OperationState, ClientError> {
    match daemon::OperationState::try_from(value).map_err(|_| ClientError::InvalidOperationState)? {
        daemon::OperationState::Queued => Ok(OperationState::Queued),
        daemon::OperationState::Running => Ok(OperationState::Running),
        daemon::OperationState::Cancelling => Ok(OperationState::Cancelling),
        daemon::OperationState::Succeeded => Ok(OperationState::Succeeded),
        daemon::OperationState::Failed => Ok(OperationState::Failed),
        daemon::OperationState::Interrupted => Ok(OperationState::Interrupted),
        daemon::OperationState::Cancelled => Ok(OperationState::Cancelled),
        daemon::OperationState::Unspecified => Err(ClientError::InvalidOperationState),
    }
}

fn parse_file(file: Option<common::FileId>) -> Result<FileId, ClientError> {
    let bytes: [u8; 20] = file
        .ok_or(ClientError::InvalidResponseCorrelation)?
        .value
        .try_into()
        .map_err(|_| ClientError::InvalidIdentifier)?;
    Ok(FileId::from_bytes(bytes))
}

fn parse_symbol(symbol: Option<common::SymbolId>) -> Result<SymbolId, ClientError> {
    let bytes: [u8; 20] = symbol
        .ok_or(ClientError::InvalidResponseCorrelation)?
        .value
        .try_into()
        .map_err(|_| ClientError::InvalidIdentifier)?;
    Ok(SymbolId::from_bytes(bytes))
}

fn parse_content_hash(
    content_hash: Option<common::ContentHash>,
) -> Result<ContentHash, ClientError> {
    let bytes: [u8; 32] = content_hash
        .ok_or(ClientError::InvalidResponseCorrelation)?
        .value
        .try_into()
        .map_err(|_| ClientError::InvalidIdentifier)?;
    Ok(ContentHash::from_bytes(bytes))
}

fn ids_form_subsequence(
    candidates: impl IntoIterator<Item = SymbolId>,
    requested: &[SymbolId],
) -> bool {
    let mut start = 0;
    for candidate in candidates {
        let Some(offset) = requested[start..]
            .iter()
            .position(|requested| *requested == candidate)
        else {
            return false;
        };
        start += offset + 1;
    }
    true
}

fn lease_renewal_unsupported(operation: OperationId) -> Result<PublicError, ClientError> {
    PublicError::builder(
        ErrorCode::UnsupportedCapability,
        "operation lease renewal is unsupported",
    )
    .operation(operation)
    .build()
    .map_err(|_| ClientError::InvalidPublicError)
}

fn operation_submit_request(
    operation: OperationId,
    detached: bool,
    deadline_unix_ms: Option<u64>,
    lease_expires_unix_ms: Option<u64>,
) -> Result<daemon::OperationSubmitRequest, ClientError> {
    if deadline_unix_ms == Some(0)
        || lease_expires_unix_ms == Some(0)
        || detached == lease_expires_unix_ms.is_some()
    {
        return Err(ClientError::InvalidOperationTiming);
    }
    Ok(daemon::OperationSubmitRequest {
        operation: Some(operation_to_wire(operation)),
        kind: daemon::OperationKind::ControlProbe as i32,
        plan_hash: CONTROL_PROBE_PLAN_HASH.to_vec(),
        detached,
        timeout_ms: None,
        deadline_unix_ms,
        lease_expires_unix_ms,
    })
}

fn operation_deadline(timeout: Duration) -> Result<u64, ClientError> {
    let milliseconds =
        u64::try_from(timeout.as_millis()).map_err(|_| ClientError::InvalidRequestTimeout)?;
    if milliseconds == 0 {
        return Err(ClientError::InvalidRequestTimeout);
    }
    unix_time_ms()?
        .checked_add(milliseconds)
        .ok_or(ClientError::InvalidRequestTimeout)
}

fn finish_async_request<T>(
    deadline: TokioInstant,
    observed_at: TokioInstant,
    response: Result<T, ClientError>,
) -> Result<T, ClientError> {
    if observed_at >= deadline {
        return Err(ClientError::RequestTimedOut);
    }
    response
}

fn remaining_timeout_ms(
    deadline: TokioInstant,
    observed_at: TokioInstant,
) -> Result<u32, ClientError> {
    let remaining = deadline
        .checked_duration_since(observed_at)
        .ok_or(ClientError::RequestTimedOut)?;
    let rounded_milliseconds = remaining
        .as_millis()
        .checked_add(u128::from(remaining.subsec_nanos() % 1_000_000 != 0))
        .ok_or(ClientError::InvalidRequestTimeout)?;
    let milliseconds =
        u32::try_from(rounded_milliseconds).map_err(|_| ClientError::InvalidRequestTimeout)?;
    if milliseconds == 0 {
        return Err(ClientError::RequestTimedOut);
    }
    Ok(milliseconds)
}

fn unix_time_ms() -> Result<u64, ClientError> {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ClientError::InvalidSystemClock)?;
    u64::try_from(elapsed.as_millis()).map_err(|_| ClientError::InvalidSystemClock)
}

fn parse_public_error_for_minor(
    error: common::PublicError,
    selected_protocol_minor: u32,
) -> Result<PublicError, ClientError> {
    if error.retry_after_ms.is_some() && !error.retryable {
        return Err(ClientError::InvalidPublicError);
    }
    let wire_code =
        common::ErrorCode::try_from(error.code).map_err(|_| ClientError::InvalidPublicError)?;
    if wire_code == common::ErrorCode::Unspecified {
        return Err(ClientError::InvalidPublicError);
    }
    let code = ErrorCode::from_wire_number(error.code).ok_or(ClientError::InvalidPublicError)?;
    let mut builder = PublicError::builder_with_message(code, error.message);
    if let Some(delay) = error.retry_after_ms {
        builder = builder.retry_after(Duration::from_millis(delay));
    } else if error.retryable {
        builder = builder.retryable();
    }
    if let Some(repository) = error.repository {
        builder = builder.repository(parse_repository(repository)?);
    }
    if let Some(operation) = error.operation {
        builder = builder.operation(parse_operation(Some(operation))?);
    }
    if let Some(generation) = error.generation {
        builder = builder.generation(parse_generation(generation)?);
    }
    for (key, value) in error.details {
        builder = builder.detail(
            DetailKey::parse(&key).map_err(|_| ClientError::InvalidPublicError)?,
            parse_public_value(value)?,
        );
    }
    for action in error.next_actions {
        builder = builder.next_action(parse_next_action(action, selected_protocol_minor)?);
    }
    builder.build().map_err(|_| ClientError::InvalidPublicError)
}

fn parse_repository(repository: common::RepositoryId) -> Result<RepositoryId, ClientError> {
    let bytes: [u8; 16] = repository
        .value
        .try_into()
        .map_err(|_| ClientError::InvalidIdentifier)?;
    Ok(RepositoryId::from_bytes(bytes))
}

fn parse_generation(generation: common::GenerationId) -> Result<GenerationId, ClientError> {
    let bytes: [u8; 20] = generation
        .value
        .try_into()
        .map_err(|_| ClientError::InvalidIdentifier)?;
    Ok(GenerationId::from_bytes(bytes))
}

fn parse_public_value(value: common::PublicValue) -> Result<PublicValue, ClientError> {
    use common::public_value::Value;
    match value.value.ok_or(ClientError::InvalidPublicError)? {
        Value::Boolean(value) => Ok(PublicValue::Boolean(value)),
        Value::Integer(value) => Ok(PublicValue::Integer(value)),
        Value::Unsigned(value) => Ok(PublicValue::Unsigned(value)),
        Value::Repository(value) => Ok(PublicValue::Repository(parse_repository(value)?)),
        Value::Generation(value) => Ok(PublicValue::Generation(parse_generation(value)?)),
        Value::Operation(value) => Ok(PublicValue::Operation(parse_operation(Some(value))?)),
        Value::Label(value) => Ok(PublicValue::Label(
            SafeLabel::parse(&value).map_err(|_| ClientError::InvalidPublicError)?,
        )),
    }
}

fn parse_next_action(
    action: common::NextAction,
    selected_protocol_minor: u32,
) -> Result<NextAction, ClientError> {
    let kind = common::next_action::Kind::try_from(action.kind)
        .map_err(|_| ClientError::InvalidPublicError)?;
    match kind {
        common::next_action::Kind::CorrectField if action.configuration_key.is_none() => {
            Ok(NextAction::CorrectField {
                field: DetailKey::parse(
                    action
                        .field
                        .as_deref()
                        .ok_or(ClientError::InvalidPublicError)?,
                )
                .map_err(|_| ClientError::InvalidPublicError)?,
            })
        }
        common::next_action::Kind::Retry
            if action.field.is_none() && action.configuration_key.is_none() =>
        {
            Ok(NextAction::Retry)
        }
        common::next_action::Kind::SelectSupportedVersion
            if action.field.is_none() && action.configuration_key.is_none() =>
        {
            Ok(NextAction::SelectSupportedVersion)
        }
        common::next_action::Kind::InspectOperation
            if action.field.is_none() && action.configuration_key.is_none() =>
        {
            Ok(NextAction::InspectOperation)
        }
        common::next_action::Kind::RebuildRepository
            if action.field.is_none() && action.configuration_key.is_none() =>
        {
            Ok(NextAction::RebuildRepository)
        }
        common::next_action::Kind::CollectSupportBundle
            if action.field.is_none() && action.configuration_key.is_none() =>
        {
            Ok(NextAction::CollectSupportBundle)
        }
        common::next_action::Kind::RestartEnumeration
            if action.field.is_none() && action.configuration_key.is_none() =>
        {
            Ok(NextAction::RestartEnumeration)
        }
        common::next_action::Kind::UpdateConfiguration
            if selected_protocol_minor >= 15
                && action.field.is_none()
                && action.configuration_key.is_some() =>
        {
            Ok(NextAction::UpdateConfiguration {
                key: SafeLabel::parse(
                    action
                        .configuration_key
                        .as_deref()
                        .ok_or(ClientError::InvalidPublicError)?,
                )
                .map_err(|_| ClientError::InvalidPublicError)?,
            })
        }
        common::next_action::Kind::DeleteRepository
            if selected_protocol_minor >= 15
                && action.field.is_none()
                && action.configuration_key.is_none() =>
        {
            Ok(NextAction::DeleteRepository)
        }
        common::next_action::Kind::Unspecified
        | common::next_action::Kind::CorrectField
        | common::next_action::Kind::Retry
        | common::next_action::Kind::SelectSupportedVersion
        | common::next_action::Kind::InspectOperation
        | common::next_action::Kind::RebuildRepository
        | common::next_action::Kind::CollectSupportBundle
        | common::next_action::Kind::RestartEnumeration
        | common::next_action::Kind::UpdateConfiguration
        | common::next_action::Kind::DeleteRepository => Err(ClientError::InvalidPublicError),
    }
}

fn nonce_matches(observed: &[u8], expected: [u8; 16]) -> bool {
    observed.len() == expected.len()
        && observed
            .iter()
            .zip(expected)
            .fold(0_u8, |difference, (left, right)| {
                difference | (*left ^ right)
            })
            == 0
}

fn build_full_diagnostics(
    repository: RepositoryId,
    health: &Health,
    quick: DiagnosticsQuick,
    status: &RepositoryStatus,
    support: &SupportBundle,
) -> Result<DiagnosticsReport, ClientError> {
    let inventory = support
        .inventory
        .as_ref()
        .ok_or(ClientError::InvalidSupportBundle)?;
    let observations = vec![
        catalog_observation(quick.catalog),
        status_observation(
            DiagnosticsCheck::Generation,
            health.generation_status,
            BTreeMap::from([("retained_durable_bytes", status.retained_durable_bytes)]),
        ),
        recovery_observation(
            repository,
            health.generation_status,
            &support.terminal_operations,
        ),
        coverage_observation(status),
        status_observation(
            DiagnosticsCheck::Watcher,
            health.watcher_status,
            BTreeMap::new(),
        ),
        status_observation(
            DiagnosticsCheck::AdapterAvailability,
            health.adapter_status,
            BTreeMap::new(),
        ),
        storage_policy_observation(inventory),
    ];
    Ok(diagnostics_report(
        DiagnosticsMode::Full,
        Some(repository),
        None,
        false,
        observations,
    ))
}

fn validate_scoped_support_bundle(
    bundle: &SupportBundle,
    repository: RepositoryId,
) -> Result<(), ClientError> {
    let inventory = bundle
        .inventory
        .as_ref()
        .ok_or(ClientError::InvalidSupportBundle)?;
    let repository = support_evidence_id(repository.as_bytes());
    if inventory.repositories.len() != 1
        || inventory.repositories[0].repository_id != repository
        || inventory
            .generations
            .iter()
            .any(|generation| generation.repository_id != repository)
        || bundle
            .terminal_operations
            .iter()
            .any(|operation| operation.repository_id.as_deref() != Some(repository.as_str()))
    {
        return Err(ClientError::InvalidSupportBundle);
    }
    Ok(())
}

fn build_storage_diagnostics(
    repository: RepositoryId,
    scrub: bool,
    generation_status: HealthStatus,
    quick: DiagnosticsQuick,
    status: &RepositoryStatus,
    support: &SupportBundle,
) -> Result<DiagnosticsReport, ClientError> {
    let inventory = support
        .inventory
        .as_ref()
        .ok_or(ClientError::InvalidSupportBundle)?;
    let observations = vec![
        catalog_observation(quick.catalog),
        storage_policy_observation(inventory),
        generation_checksum_observation(repository, scrub, inventory),
        status_observation(
            DiagnosticsCheck::Generation,
            generation_status,
            BTreeMap::from([("retained_durable_bytes", status.retained_durable_bytes)]),
        ),
        storage_accounting_observation(status, inventory),
    ];
    Ok(diagnostics_report(
        DiagnosticsMode::Storage,
        Some(repository),
        None,
        scrub,
        observations,
    ))
}

fn build_adapter_diagnostics(
    language: String,
    health: &Health,
    support: &SupportBundle,
) -> Result<DiagnosticsReport, ClientError> {
    let inventory = support
        .inventory
        .as_ref()
        .ok_or(ClientError::InvalidSupportBundle)?;
    let adapters = inventory
        .adapters
        .iter()
        .filter(|adapter| {
            adapter
                .languages
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(&language))
        })
        .collect::<Vec<_>>();
    let available = adapters.iter().any(|adapter| adapter.available);
    let isolated = adapters
        .iter()
        .filter(|adapter| adapter.available)
        .all(|adapter| adapter.isolated);
    let availability_status = if available {
        health.adapter_status
    } else {
        HealthStatus::Unavailable
    };
    let isolation_status = if !available {
        HealthStatus::Unavailable
    } else if isolated {
        HealthStatus::Healthy
    } else {
        HealthStatus::Degraded
    };
    let observations = vec![
        status_observation(
            DiagnosticsCheck::AdapterAvailability,
            availability_status,
            BTreeMap::from([
                ("matching_adapters", usize_to_u64(adapters.len())),
                ("available_adapters", u64::from(available)),
            ]),
        ),
        status_observation(
            DiagnosticsCheck::AdapterIsolation,
            isolation_status,
            BTreeMap::from([("isolated", u64::from(isolated))]),
        ),
    ];
    Ok(diagnostics_report(
        DiagnosticsMode::Adapter,
        None,
        Some(language),
        false,
        observations,
    ))
}

fn build_network_diagnostics(health: &Health) -> DiagnosticsReport {
    let observations = vec![
        status_observation(
            DiagnosticsCheck::EndpointOwnership,
            health.endpoint_status,
            BTreeMap::from([
                ("active_connections", u64::from(health.active_connections)),
                ("connection_limit", u64::from(health.connection_limit)),
                (
                    "endpoint_schema_version",
                    u64::from(health.endpoint_schema_version),
                ),
            ]),
        ),
        // The core daemon has no outbound transport capability; extensions
        // require a separately configured policy boundary.
        status_observation(
            DiagnosticsCheck::OutboundNetworkPolicy,
            HealthStatus::Healthy,
            BTreeMap::from([
                ("default_deny", 1),
                ("external_collectors_enabled", 0),
                ("local_ipc_only", 1),
            ]),
        ),
    ];
    diagnostics_report(
        DiagnosticsMode::NetworkAudit,
        None,
        None,
        false,
        observations,
    )
}

fn diagnostics_report(
    mode: DiagnosticsMode,
    repository: Option<RepositoryId>,
    language: Option<String>,
    scrub: bool,
    observations: Vec<DiagnosticsObservation>,
) -> DiagnosticsReport {
    let overall_status = observations
        .iter()
        .map(|observation| observation.status)
        .fold(HealthStatus::Healthy, worst_health_status);
    DiagnosticsReport {
        schema_version: 1,
        mode,
        overall_status,
        repository,
        language,
        scrub,
        bounded: true,
        contains_source: false,
        observations,
    }
}

fn catalog_observation(result: DiagnosticResult) -> DiagnosticsObservation {
    let status = match result.outcome {
        DiagnosticOutcome::Passed => HealthStatus::Healthy,
        DiagnosticOutcome::Failed => HealthStatus::Failed,
        DiagnosticOutcome::TimedOut => HealthStatus::Degraded,
        DiagnosticOutcome::Unavailable => HealthStatus::Unavailable,
    };
    DiagnosticsObservation {
        check: DiagnosticsCheck::Catalog,
        status,
        outcome: result.outcome,
        measurements: BTreeMap::from([("duration_ms", u64::from(result.duration_ms))]),
        error: result.error,
    }
}

fn recovery_observation(
    repository: RepositoryId,
    generation_status: HealthStatus,
    operations: &[SupportTerminalOperation],
) -> DiagnosticsObservation {
    let repository = support_evidence_id(repository.as_bytes());
    let recoveries = operations.iter().filter(|operation| {
        operation.kind == SupportOperationKind::Recovery
            && operation.repository_id.as_deref() == Some(repository.as_str())
    });
    let mut succeeded = 0_u64;
    let mut failed = 0_u64;
    let mut interrupted = 0_u64;
    for recovery in recoveries {
        match recovery.state {
            SupportOperationState::Succeeded => succeeded = succeeded.saturating_add(1),
            SupportOperationState::Failed => failed = failed.saturating_add(1),
            SupportOperationState::Interrupted | SupportOperationState::Cancelled => {
                interrupted = interrupted.saturating_add(1);
            }
        }
    }
    let status = if failed > 0 {
        HealthStatus::Failed
    } else if interrupted > 0 {
        HealthStatus::Degraded
    } else {
        generation_status
    };
    status_observation(
        DiagnosticsCheck::Recovery,
        status,
        BTreeMap::from([
            ("failed", failed),
            ("interrupted", interrupted),
            ("succeeded", succeeded),
        ]),
    )
}

fn coverage_observation(status: &RepositoryStatus) -> DiagnosticsObservation {
    let discovered_files = status.coverage.iter().fold(0_u64, |total, entry| {
        total.saturating_add(entry.discovered_files)
    });
    let indexed_files = status.coverage.iter().fold(0_u64, |total, entry| {
        total.saturating_add(entry.indexed_files)
    });
    let incomplete_languages = status
        .coverage
        .iter()
        .filter(|entry| entry.status != "complete" || entry.indexed_files < entry.discovered_files)
        .count();
    let coverage_status = if status.coverage.is_empty() {
        HealthStatus::Unavailable
    } else if incomplete_languages == 0 {
        HealthStatus::Healthy
    } else {
        HealthStatus::Degraded
    };
    status_observation(
        DiagnosticsCheck::Coverage,
        coverage_status,
        BTreeMap::from([
            ("discovered_files", discovered_files),
            ("indexed_files", indexed_files),
            ("incomplete_languages", usize_to_u64(incomplete_languages)),
            ("languages", usize_to_u64(status.coverage.len())),
        ]),
    )
}

fn storage_policy_observation(inventory: &SupportInventory) -> DiagnosticsObservation {
    let storage = &inventory.storage;
    let hardened =
        storage.persistent && storage.defensive && storage.foreign_keys && !storage.trusted_schema;
    let mut measurements = BTreeMap::from([
        ("catalog_allocated_bytes", storage.catalog_allocated_bytes),
        ("maximum_catalog_bytes", storage.maximum_catalog_bytes),
        ("maximum_shm_bytes", storage.maximum_shm_bytes),
        ("maximum_wal_bytes", storage.maximum_wal_bytes),
        ("persistent", u64::from(storage.persistent)),
    ]);
    for (key, value) in [
        (
            "maximum_repository_storage_bytes",
            storage.maximum_repository_storage_bytes,
        ),
        (
            "maximum_durable_catalog_bytes",
            storage.maximum_durable_catalog_bytes,
        ),
        ("minimum_free_disk_bytes", storage.minimum_free_disk_bytes),
        (
            "effective_retention_generations",
            storage.effective_retention_generations.map(u64::from),
        ),
        (
            "source_reservation_factor",
            storage.source_reservation_factor,
        ),
        (
            "oracle_reservation_factor",
            storage.oracle_reservation_factor,
        ),
    ] {
        if let Some(value) = value {
            measurements.insert(key, value);
        }
    }
    status_observation(
        DiagnosticsCheck::StoragePolicy,
        if hardened {
            HealthStatus::Healthy
        } else {
            HealthStatus::Failed
        },
        measurements,
    )
}

fn generation_checksum_observation(
    repository: RepositoryId,
    scrub: bool,
    inventory: &SupportInventory,
) -> DiagnosticsObservation {
    let repository = support_evidence_id(repository.as_bytes());
    let mut verified = 0_u64;
    let mut failed = 0_u64;
    let mut unknown = 0_u64;
    for generation in inventory
        .generations
        .iter()
        .filter(|generation| generation.repository_id == repository)
    {
        match generation.checksum_status {
            SupportChecksumStatus::Verified => verified = verified.saturating_add(1),
            SupportChecksumStatus::Failed => failed = failed.saturating_add(1),
            SupportChecksumStatus::Unknown => unknown = unknown.saturating_add(1),
        }
    }
    let status = if failed > 0 {
        HealthStatus::Failed
    } else if verified == 0 || (scrub && unknown > 0) {
        HealthStatus::Degraded
    } else {
        HealthStatus::Healthy
    };
    status_observation(
        DiagnosticsCheck::GenerationChecksums,
        status,
        BTreeMap::from([
            ("failed", failed),
            ("unknown", unknown),
            ("verified", verified),
        ]),
    )
}

fn storage_accounting_observation(
    status: &RepositoryStatus,
    inventory: &SupportInventory,
) -> DiagnosticsObservation {
    let storage = &inventory.storage;
    let temporary_bytes = storage.unreclaimed_temporary_bytes;
    let mut measurements = BTreeMap::from([
        ("generation_disk_bytes", storage.generation_disk_bytes),
        ("unreclaimed_temporary_bytes", temporary_bytes),
        (
            "pinning_supported",
            u64::from(storage.pinning_supported.unwrap_or(false)),
        ),
    ]);
    if let Some(state) = storage.accounting_state {
        measurements.insert(
            "accounting_unavailable",
            u64::from(state == SupportStorageAccountingState::Unavailable),
        );
        measurements.insert(
            "accounting_reconciled",
            u64::from(state == SupportStorageAccountingState::Reconciled),
        );
        measurements.insert(
            "accounting_verified_scan",
            u64::from(state == SupportStorageAccountingState::VerifiedScan),
        );
    }
    if let Some(disk_margin_bytes) = storage.disk_margin_bytes {
        measurements.insert("disk_margin_bytes", disk_margin_bytes);
    }
    for (key, value) in [
        (
            "active_generation_bytes",
            storage
                .active_generation_bytes
                .or_else(|| generation_storage_bytes(status.active_generation, inventory)),
        ),
        (
            "predecessor_generation_bytes",
            storage.predecessor_generation_bytes.or_else(|| {
                status
                    .active_parent_generation
                    .and_then(|generation| generation_storage_bytes(generation, inventory))
            }),
        ),
        (
            "other_retained_generation_bytes",
            storage.other_retained_generation_bytes,
        ),
        ("source_pool_bytes", storage.source_pool_bytes),
        ("shared_bytes", storage.shared_bytes),
        ("pinned_bytes", storage.pinned_bytes),
        ("reclaimable_bytes", storage.reclaimable_bytes),
        ("total_storage_bytes", storage.total_storage_bytes),
        ("catalog_accounted_bytes", storage.catalog_accounted_bytes),
        ("admission_margin_bytes", storage.admission_margin_bytes),
        (
            "repository_overhead_bytes",
            storage.repository_overhead_bytes,
        ),
        ("quarantine_bytes", storage.quarantine_bytes),
        (
            "inflight_catalog_reservation_bytes",
            storage.inflight_catalog_reservation_bytes,
        ),
        (
            "inflight_repository_reservation_bytes",
            storage.inflight_repository_reservation_bytes,
        ),
        (
            "repository_headroom_bytes",
            storage.repository_headroom_bytes,
        ),
        ("catalog_headroom_bytes", storage.catalog_headroom_bytes),
        (
            "filesystem_headroom_bytes",
            storage.filesystem_headroom_bytes,
        ),
        (
            "effective_retention_generations",
            storage.effective_retention_generations.map(u64::from),
        ),
    ] {
        if let Some(value) = value {
            measurements.insert(key, value);
        }
    }
    status_observation(
        DiagnosticsCheck::TemporaryStorage,
        if temporary_bytes == 0 {
            HealthStatus::Healthy
        } else {
            HealthStatus::Degraded
        },
        measurements,
    )
}

fn generation_storage_bytes(generation: GenerationId, inventory: &SupportInventory) -> Option<u64> {
    let generation = support_evidence_id(generation.as_bytes());
    inventory
        .generations
        .iter()
        .find(|entry| entry.generation_id == generation)
        .map(|entry| entry.disk_bytes)
}

fn status_observation(
    check: DiagnosticsCheck,
    status: HealthStatus,
    measurements: BTreeMap<&'static str, u64>,
) -> DiagnosticsObservation {
    DiagnosticsObservation {
        check,
        status,
        outcome: health_status_outcome(status),
        measurements,
        error: None,
    }
}

const fn health_status_outcome(status: HealthStatus) -> DiagnosticOutcome {
    match status {
        HealthStatus::Healthy | HealthStatus::NotConfigured => DiagnosticOutcome::Passed,
        HealthStatus::Degraded | HealthStatus::Unavailable => DiagnosticOutcome::Unavailable,
        HealthStatus::Failed => DiagnosticOutcome::Failed,
    }
}

const fn worst_health_status(left: HealthStatus, right: HealthStatus) -> HealthStatus {
    if health_status_severity(right) > health_status_severity(left) {
        right
    } else {
        left
    }
}

const fn health_status_severity(status: HealthStatus) -> u8 {
    match status {
        HealthStatus::Healthy | HealthStatus::NotConfigured => 0,
        HealthStatus::Degraded => 1,
        HealthStatus::Unavailable => 2,
        HealthStatus::Failed => 3,
    }
}

fn normalize_diagnostic_language(language: &str) -> Result<String, ClientError> {
    let language = language.trim();
    if language.is_empty()
        || language.len() > MAX_CODE_LOCATE_LANGUAGE_BYTES
        || !language
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'#' | b'-' | b'_'))
    {
        return Err(ClientError::InvalidDiagnosticsScope);
    }
    Ok(language.to_ascii_lowercase())
}

fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn support_evidence_id(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        write!(&mut encoded, "{byte:02x}")
            .unwrap_or_else(|_| unreachable!("formatting into String cannot fail"));
    }
    encoded
}

/// Local daemon client failures.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// Local IPC failed.
    #[error("daemon transport failed")]
    Ipc(#[from] IpcError),
    /// Daemon returned a stable public error.
    #[error("daemon request failed")]
    Public(Box<PublicError>),
    /// Negotiation returned a different daemon instance.
    #[error("daemon instance nonce does not match")]
    NonceMismatch,
    /// Negotiation omitted a selected protocol.
    #[error("daemon selected protocol is missing")]
    MissingProtocol,
    /// Negotiation selected an unsupported protocol.
    #[error("daemon protocol is unsupported")]
    ProtocolMismatch,
    /// The negotiated compatible minor predates the requested operation feature.
    #[error("daemon protocol feature is unavailable")]
    ProtocolFeatureUnavailable,
    /// Response request ID did not match the request.
    #[error("daemon response request identifier does not match")]
    MismatchedRequestId,
    /// Response envelope was empty.
    #[error("daemon response is missing")]
    MissingResponse,
    /// Response kind did not match the request.
    #[error("daemon response kind is invalid")]
    UnexpectedResponse,
    /// A first-slice request violated a closed bound or identity invariant.
    #[error("daemon first-slice request is invalid")]
    InvalidFirstSliceRequest,
    /// A repository catalog request violated a bound or continuation invariant.
    #[error("daemon repository catalog request is invalid")]
    InvalidRepositoryCatalogRequest,
    /// A source reference violated its closed range contract.
    #[error("daemon source reference is invalid")]
    InvalidSourceReference,
    /// A first-slice response selected an unsupported schema.
    #[error("daemon response schema is invalid")]
    InvalidResponseSchema,
    /// A response did not correlate with the submitted request.
    #[error("daemon response correlation is invalid")]
    InvalidResponseCorrelation,
    /// A bounded response allocation could not be reserved.
    #[error("daemon response resources are exhausted")]
    ResponseAllocationFailed,
    /// Operation payload was missing.
    #[error("daemon operation status is missing")]
    MissingOperation,
    /// Daemon lifecycle was unspecified or unknown.
    #[error("daemon lifecycle is invalid")]
    InvalidDaemonLifecycle,
    /// A subsystem health status was unknown.
    #[error("daemon health status is invalid")]
    InvalidHealthStatus,
    /// A resource-pressure value was unknown.
    #[error("daemon resource pressure is invalid")]
    InvalidResourcePressure,
    /// Quick-diagnostics wire content violated its closed schema.
    #[error("daemon diagnostics response is invalid")]
    InvalidDiagnostics,
    /// An extended diagnostic scope violated its closed source-free label contract.
    #[error("daemon diagnostics scope is invalid")]
    InvalidDiagnosticsScope,
    /// Support-bundle bounds, digest, or privacy declaration was invalid.
    #[error("daemon support bundle is invalid")]
    InvalidSupportBundle,
    /// Operation state was unspecified or unknown.
    #[error("daemon operation state is invalid")]
    InvalidOperationState,
    /// Operation kind was unspecified or unknown.
    #[error("daemon operation kind is invalid")]
    InvalidOperationKind,
    /// Operation stage was unspecified or unknown.
    #[error("daemon operation stage is invalid")]
    InvalidOperationStage,
    /// Recovery classification was unspecified or unknown.
    #[error("daemon operation recovery class is invalid")]
    InvalidRecoveryClass,
    /// Operation plan hash length was invalid.
    #[error("daemon operation plan hash is invalid")]
    InvalidPlanHash,
    /// Relative request timeout could not be represented.
    #[error("daemon request timeout is invalid")]
    InvalidRequestTimeout,
    /// A complete effective budget violated a protocol hard maximum.
    #[error("daemon effective budget is invalid")]
    InvalidEffectiveBudget,
    /// An asynchronous daemon request exceeded its total caller-level budget.
    #[error("daemon request timed out")]
    RequestTimedOut,
    /// Absolute operation deadline and lease fields were inconsistent.
    #[error("daemon operation timing is invalid")]
    InvalidOperationTiming,
    /// Attached operation lease expiry was zero.
    #[error("daemon operation lease is invalid")]
    InvalidOperationLease,
    /// The system wall clock could not provide a supported Unix timestamp.
    #[error("system clock is invalid")]
    InvalidSystemClock,
    /// Binary identifier length was invalid.
    #[error("daemon identifier is invalid")]
    InvalidIdentifier,
    /// Public error wire content violated checked bounds or invariants.
    #[error("daemon public error is invalid")]
    InvalidPublicError,
    /// Request ID counter wrapped to zero.
    #[error("daemon request identifier is exhausted")]
    RequestIdExhausted,
    /// Runtime discovery or path validation failed.
    #[error("daemon runtime discovery failed")]
    Runtime(#[source] rootlight_runtime::RuntimeError),
    /// No validated ready daemon is available.
    #[error("daemon is unavailable")]
    DaemonUnavailable,
    /// Child-process startup IO failed.
    #[error("daemon startup IO failed")]
    LaunchIo(#[source] std::io::Error),
    /// The sibling daemon executable could not be resolved.
    #[error("daemon executable is unavailable")]
    DaemonExecutableMissing,
    /// The sibling daemon terminated before becoming ready.
    #[error("daemon startup failed")]
    DaemonLaunchFailed,
    /// A failed sibling daemon did not exit within the bounded cleanup deadline.
    #[error("daemon startup cleanup timed out")]
    DaemonLaunchCleanupTimedOut,
    /// The sibling daemon did not become ready within the bounded deadline.
    #[error("daemon startup timed out")]
    DaemonStartTimedOut,
}

impl ClientError {
    /// Returns whether retrying discovery or startup can restore daemon service.
    #[must_use]
    pub fn is_daemon_unavailable(&self) -> bool {
        matches!(
            self,
            Self::DaemonUnavailable
                | Self::DaemonExecutableMissing
                | Self::DaemonLaunchFailed
                | Self::DaemonLaunchCleanupTimedOut
                | Self::DaemonStartTimedOut
        ) || matches!(self, Self::Ipc(error) if ipc_unavailable(error))
    }

    /// Returns the daemon's stable public error, when this failure contains one.
    #[must_use]
    pub fn as_public_error(&self) -> Option<&PublicError> {
        match self {
            Self::Public(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_ipc::{
        AsyncLocalListener, AsyncLocalStream, LocalListener, read_client_hello,
        read_client_hello_async, read_request, read_request_async, write_response,
        write_response_async, write_server_hello, write_server_hello_async,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering},
    };
    use tokio::io::AsyncReadExt as _;

    const STARTUP_CHILD_ROOT_ENV: &str = "ROOTLIGHT_TEST_STARTUP_CHILD_ROOT";

    #[test]
    fn existing_only_treats_an_absent_runtime_peer_as_unavailable() {
        let temporary = tempfile::tempdir().expect("temporary directory is available");
        let paths = RuntimePaths::new(
            temporary.path().join("state"),
            temporary.path().join("runtime"),
        )
        .expect("runtime paths are valid");
        paths.prepare_owner().expect("runtime paths are private");
        std::fs::remove_dir(paths.runtime_dir()).expect("empty runtime directory removes");

        let error = Client::connect_or_start(&paths, [71; 16], ConnectPolicy::ExistingOnly)
            .expect_err("an absent runtime peer has no existing daemon");

        assert!(matches!(error, ClientError::DaemonUnavailable));
        assert!(!paths.runtime_dir().exists());
    }

    #[cfg(windows)]
    #[test]
    fn detached_process_facade_launches_and_observes_exact_child() {
        let executable = std::env::current_exe().expect("test executable resolves");
        let mut child = spawn_detached_null_stdio_process(
            &executable,
            &[
                "--exact",
                "tests::detached_process_facade_child",
                "--nocapture",
            ],
        )
        .expect("detached child starts");
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(5))
            .expect("child deadline is representable");

        loop {
            if child
                .try_wait()
                .expect("detached child status reads")
                .is_some()
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "detached child did not exit before its deadline"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(windows)]
    #[test]
    fn detached_process_facade_child() {}

    fn test_endpoint(label: &str) -> Endpoint {
        #[cfg(unix)]
        let path = std::env::temp_dir().join(format!("rootlight-client-{label}.sock"));
        #[cfg(windows)]
        let path = std::path::PathBuf::from(format!(r"\\.\pipe\rootlight-client-{label}"));
        Endpoint::new(path).expect("test endpoint validates")
    }

    pub(super) fn async_test_endpoint(label: &str) -> (tempfile::TempDir, Endpoint) {
        let temporary = tempfile::tempdir().expect("temporary directory is available");
        #[cfg(unix)]
        let path = {
            let _ = label;
            use std::os::unix::fs::PermissionsExt as _;

            // Listener security must not depend on the CI runner's ambient umask.
            std::fs::set_permissions(temporary.path(), std::fs::Permissions::from_mode(0o700))
                .expect("temporary endpoint parent becomes private");
            temporary.path().join("daemon.sock")
        };
        #[cfg(windows)]
        let path = std::path::PathBuf::from(format!(
            r"\\.\pipe\rootlight-client-{label}-{}",
            temporary
                .path()
                .file_name()
                .expect("temporary directory has a name")
                .to_string_lossy()
        ));
        (
            temporary,
            Endpoint::new(path).expect("async test endpoint validates"),
        )
    }

    pub(super) fn async_server_hello(instance_nonce: [u8; 16]) -> daemon::ServerHello {
        daemon::ServerHello {
            selected_protocol: Some(common::ContractVersion {
                major: 1,
                minor: CURRENT_PROTOCOL_MINOR,
            }),
            capabilities: CLIENT_CAPABILITIES
                .iter()
                .map(|capability| (*capability).to_owned())
                .collect(),
            error: None,
            instance_nonce: instance_nonce.to_vec(),
        }
    }

    async fn receive_async_request(
        listener: &AsyncLocalListener,
        instance_nonce: [u8; 16],
    ) -> (AsyncLocalStream, daemon::RequestEnvelope) {
        let mut stream = listener
            .accept_timeout(Duration::from_secs(2))
            .await
            .expect("async client connects");
        let hello = read_client_hello_async(FrameCodec::default(), &mut stream)
            .await
            .expect("client hello decodes");
        assert_eq!(hello.expected_instance_nonce, instance_nonce);
        write_server_hello_async(
            FrameCodec::default(),
            &mut stream,
            &async_server_hello(instance_nonce),
        )
        .await
        .expect("server hello writes");
        let request = read_request_async(FrameCodec::default(), &mut stream)
            .await
            .expect("client request decodes");
        (stream, request)
    }

    pub(super) async fn serve_scripted_responses(
        listener: LocalListener,
        instance_nonce: [u8; 16],
        responses: Vec<daemon::response_envelope::Response>,
    ) -> Vec<daemon::RequestEnvelope> {
        // The blocking transport drains Windows pipe writes independently of Tokio test runtimes.
        tokio::task::spawn_blocking(move || {
            let codec = FrameCodec::default();
            let mut requests = Vec::with_capacity(responses.len());
            for response in responses {
                let mut stream = listener
                    .accept_timeout(Duration::from_secs(2))
                    .expect("scripted client connects");
                let hello = read_client_hello(codec, &mut stream).expect("client hello decodes");
                assert_eq!(hello.expected_instance_nonce, instance_nonce);
                write_server_hello(codec, &mut stream, &async_server_hello(instance_nonce))
                    .expect("server hello writes");
                let request = read_request(codec, &mut stream).expect("client request decodes");
                write_response(
                    codec,
                    &mut stream,
                    &daemon::ResponseEnvelope {
                        request_id: request.request_id,
                        response: Some(response),
                    },
                )
                .expect("server response writes");
                requests.push(request);
            }
            requests
        })
        .await
        .expect("scripted server task joins")
    }

    pub(super) fn test_repository() -> RepositoryId {
        RepositoryId::from_bytes([1; 16])
    }

    pub(super) fn test_generation() -> GenerationId {
        GenerationId::from_bytes([2; 20])
    }

    fn wire_repository_status_response(
        resolved: Option<GenerationId>,
        active: GenerationId,
    ) -> daemon::RepositoryStatusResponse {
        daemon::RepositoryStatusResponse {
            repository: Some(repository_to_wire(test_repository())),
            active_generation: Some(generation_to_wire(active)),
            parent_generation: None,
            structural_freshness: "current".to_owned(),
            semantic_freshness: "current".to_owned(),
            state: "ready".to_owned(),
            coverage: Vec::new(),
            resolved_generation: resolved.map(generation_to_wire),
            active_parent_generation: None,
            display_name: "fixture".to_owned(),
            alias: None,
            publication_state: if resolved.is_some_and(|resolved| resolved != active) {
                "retained".to_owned()
            } else {
                "published".to_owned()
            },
            operations: Vec::new(),
            coverage_detail: "summary".to_owned(),
            active_structural_freshness: "current".to_owned(),
            active_semantic_freshness: "current".to_owned(),
            retained_durable_bytes: 0,
            logical_snapshot_schema_version: None,
            logical_snapshot_hash: None,
        }
    }

    #[test]
    fn repository_status_correlation_binds_the_generation_selector() {
        let active = test_generation();
        let exact = GenerationId::from_bytes([3; 20]);

        let active_status = parse_repository_status(
            wire_repository_status_response(Some(active), active),
            RepositoryStatusRequest::new(test_repository(), GenerationSelector::Active),
            CURRENT_PROTOCOL_MINOR,
        )
        .expect("active status correlates");
        assert_eq!(active_status.resolved_generation, active);
        assert_eq!(active_status.active_generation, active);

        let recovery_operation = OperationId::from_bytes([4; 16]);
        let mut recovery_response = wire_repository_status_response(Some(active), active);
        recovery_response
            .operations
            .push(daemon::RepositoryStatusOperation {
                operation: Some(operation_to_wire(recovery_operation)),
                kind: daemon::OperationKind::Recovery as i32,
                state: daemon::OperationState::Running as i32,
                completed_units: 2,
                total_units: 4,
                owned_by_client: false,
                started_unix_ms: 1,
            });
        let recovery_status = parse_repository_status(
            recovery_response,
            RepositoryStatusRequest::new(test_repository(), GenerationSelector::Active)
                .with_operations(true),
            CURRENT_PROTOCOL_MINOR,
        )
        .expect("repository recovery is visible in status");
        assert_eq!(recovery_status.operations[0].kind, OperationKind::Recovery);

        let exact_status = parse_repository_status(
            wire_repository_status_response(Some(exact), active),
            RepositoryStatusRequest::new(test_repository(), GenerationSelector::Generation(exact)),
            CURRENT_PROTOCOL_MINOR,
        )
        .expect("exact status remains distinct from active");
        assert_eq!(exact_status.resolved_generation, exact);
        assert_eq!(exact_status.active_generation, active);

        assert!(matches!(
            parse_repository_status(
                wire_repository_status_response(Some(active), active),
                RepositoryStatusRequest::new(
                    test_repository(),
                    GenerationSelector::Generation(exact),
                ),
                CURRENT_PROTOCOL_MINOR,
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        assert!(matches!(
            parse_repository_status(
                wire_repository_status_response(None, active),
                RepositoryStatusRequest::new(
                    test_repository(),
                    GenerationSelector::Generation(exact),
                ),
                CURRENT_PROTOCOL_MINOR,
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        assert!(
            parse_repository_status(
                wire_repository_status_response(None, active),
                RepositoryStatusRequest::new(test_repository(), GenerationSelector::Active),
                CURRENT_PROTOCOL_MINOR,
            )
            .is_ok(),
            "an older active-only daemon response remains compatible"
        );
    }

    #[test]
    fn repository_status_logical_snapshot_is_minor_gated_and_pair_validated() {
        let active = test_generation();
        let request = RepositoryStatusRequest::new(test_repository(), GenerationSelector::Active);
        let mut response = wire_repository_status_response(Some(active), active);
        response.logical_snapshot_schema_version =
            Some(common::ContractVersion { major: 1, minor: 0 });
        response.logical_snapshot_hash = Some(common::ContentHash { value: vec![7; 32] });

        let current = parse_repository_status(response.clone(), request, 16)
            .expect("minor 16 accepts the canonical logical snapshot pair");
        assert_eq!(
            current.logical_snapshot,
            Some(LogicalSnapshotIdentity {
                schema_version: "1.0".to_owned(),
                hash: ContentHash::from_bytes([7; 32]),
            })
        );
        assert!(matches!(
            parse_repository_status(response.clone(), request, 15),
            Err(ClientError::InvalidResponseCorrelation)
        ));

        let mut missing_hash = response.clone();
        missing_hash.logical_snapshot_hash = None;
        assert!(matches!(
            parse_repository_status(missing_hash, request, 16),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut missing_version = response.clone();
        missing_version.logical_snapshot_schema_version = None;
        assert!(matches!(
            parse_repository_status(missing_version, request, 16),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut future_version = response.clone();
        future_version.logical_snapshot_schema_version =
            Some(common::ContractVersion { major: 1, minor: 1 });
        assert!(matches!(
            parse_repository_status(future_version, request, 16),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut invalid_hash = response;
        invalid_hash.logical_snapshot_hash = Some(common::ContentHash { value: vec![7; 31] });
        assert!(matches!(
            parse_repository_status(invalid_hash, request, 16),
            Err(ClientError::InvalidIdentifier)
        ));
    }

    pub(super) fn test_source(file_byte: u8, start: u64, end: u64) -> SourceReference {
        SourceReference::new(
            test_repository(),
            test_generation(),
            FileId::from_bytes([file_byte; 20]),
            start..end,
            ContentHash::from_bytes([file_byte; 32]),
            Some(1..=1),
        )
        .expect("test source reference validates")
    }

    #[test]
    fn source_reference_merging_is_transitive_and_permutation_invariant() {
        let left = test_source(4, 0, 5);
        let right = test_source(4, 10, 15);
        let bridge = test_source(4, 4, 11);
        let first = merge_client_source_references(&[left.clone(), right.clone(), bridge.clone()])
            .expect("bridge ranges merge");
        let permuted = merge_client_source_references(&[right, bridge, left])
            .expect("permuted bridge ranges merge");

        assert_eq!(first, permuted);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].byte_range(), 0..15);
        assert!(first[0].line_range().is_none());
    }

    pub(super) fn wire_query_context(
        results: u64,
        source_bytes: u64,
    ) -> daemon::FirstSliceQueryContext {
        daemon::FirstSliceQueryContext {
            repository: Some(repository_to_wire(test_repository())),
            generation: Some(generation_to_wire(test_generation())),
            parent_generation: Some(generation_to_wire(GenerationId::from_bytes([3; 20]))),
            active_generation: true,
            tier: daemon::FirstSliceAnalysisTier::FirstSliceTierC as i32,
            coverage_status: daemon::FirstSliceCoverageStatus::FirstSliceCoverageComplete as i32,
            skipped_inputs: 0,
            usage: Some(daemon::FirstSliceQueryUsage {
                rows: results,
                edges: 0,
                results,
                source_bytes,
                json_bytes: 0,
                estimated_tokens: 0,
                elapsed_micros: 1,
                token_accounting: None,
                memory_bytes: None,
            }),
            structural_freshness: "current".to_owned(),
            semantic_freshness: "current".to_owned(),
            coverage_gaps: Vec::new(),
            omitted_coverage_gap_groups: 0,
            language_coverage: None,
        }
    }

    fn wire_source(reference: &SourceReference) -> daemon::FirstSliceSourceRef {
        source_reference_to_wire(reference)
    }

    #[test]
    fn relationship_requests_pin_the_validated_default_page_size() {
        for (requested, expected) in [(None, 50), (Some(1), 1), (Some(50), 50), (Some(500), 500)] {
            let request = build_symbol_relationships_request(
                test_repository(),
                GenerationSelector::Active,
                &[SymbolId::from_bytes([9; 20])],
                &["references".to_owned()],
                Some("outbound"),
                None,
                requested,
                0,
            )
            .expect("relationship request validates");
            let daemon::request_envelope::Request::SymbolRelationships(request) = request else {
                panic!("expected relationship request");
            };
            assert_eq!(request.max_results, Some(expected));
        }
    }

    #[test]
    fn semantic_relationship_inexactness_is_not_transport_truncation() {
        let response = daemon::SymbolRelationshipsResponse {
            schema_version: Some(first_slice_schema()),
            context: Some(wire_query_context(0, 0)),
            groups: Vec::new(),
            returned_edges: 0,
            total_edges: 0,
            exact: false,
            truncated: false,
            next_page_offset: None,
            completeness: Some(daemon::FirstSliceCompleteness {
                state: daemon::FirstSliceCompletenessState::FirstSliceCompletenessComplete as i32,
                limiting_resources: Vec::new(),
                continuation:
                    daemon::FirstSliceContinuationAvailability::FirstSliceContinuationNotApplicable
                        as i32,
                guidance: Vec::new(),
            }),
        };

        let parsed = parse_symbol_relationships(
            response,
            test_repository(),
            GenerationSelector::Active,
            &[SymbolId::from_bytes([9; 20])],
            None,
            0,
        )
        .expect("semantic incompleteness remains a valid complete transport response");

        assert!(!parsed.exact);
        assert!(!parsed.truncated);
        assert!(parsed.next_page_offset.is_none());
    }

    #[test]
    fn change_impact_accepts_only_authoritative_empty_truncated_fallback() {
        let mut response = daemon::ChangeImpactResponse {
            schema_version: Some(first_slice_schema()),
            context: Some(wire_query_context(0, 0)),
            risk_summary: Some(daemon::FirstSliceImpactRiskSummary {
                level: "none".to_owned(),
                reasons: vec![
                    "no_measured_impact".to_owned(),
                    "dynamic_dispatch_blind_spot".to_owned(),
                    "impact_coverage_incomplete".to_owned(),
                ],
                coverage: "bounded".to_owned(),
                dynamic_blind_spots: true,
                ..daemon::FirstSliceImpactRiskSummary::default()
            }),
            completeness: Some(daemon::FirstSliceCompleteness {
                state: daemon::FirstSliceCompletenessState::FirstSliceCompletenessTruncated as i32,
                limiting_resources: vec![daemon::FirstSliceLimitingResource {
                    kind: daemon::FirstSliceLimitingResourceKind::FirstSliceLimitMemoryBytes as i32,
                    limit: Some(1),
                    observed: Some(1),
                }],
                continuation:
                    daemon::FirstSliceContinuationAvailability::FirstSliceContinuationUnavailable
                        as i32,
                guidance: vec![
                    daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceNarrowScope as i32,
                ],
            }),
            ..daemon::ChangeImpactResponse::default()
        };

        let parsed = parse_change_impact(
            response.clone(),
            test_repository(),
            GenerationSelector::Active,
            false,
        )
        .expect("bounded empty fallback remains useful");
        assert!(parsed.resolved_changes.is_empty());
        assert_eq!(
            parsed.execution_completeness.state,
            ResultCompletenessState::Truncated
        );

        for malformed_reasons in [
            vec![
                "no_measured_impact".to_owned(),
                "dynamic_dispatch_blind_spot".to_owned(),
            ],
            vec![
                "no_measured_impact".to_owned(),
                "dynamic_dispatch_blind_spot".to_owned(),
                "impact_coverage_incomplete".to_owned(),
                "public_surface_affected".to_owned(),
            ],
            vec![
                "dynamic_dispatch_blind_spot".to_owned(),
                "no_measured_impact".to_owned(),
                "impact_coverage_incomplete".to_owned(),
            ],
            vec![
                "no_measured_impact".to_owned(),
                "dynamic_dispatch_blind_spot".to_owned(),
                "dynamic_dispatch_blind_spot".to_owned(),
                "impact_coverage_incomplete".to_owned(),
            ],
        ] {
            let mut malformed = response.clone();
            malformed
                .risk_summary
                .as_mut()
                .expect("risk summary is present")
                .reasons = malformed_reasons;
            assert!(matches!(
                parse_change_impact(
                    malformed,
                    test_repository(),
                    GenerationSelector::Active,
                    false
                ),
                Err(ClientError::InvalidResponseCorrelation)
            ));
        }
        assert!(matches!(
            parse_change_impact(
                response.clone(),
                test_repository(),
                GenerationSelector::Active,
                true
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut history_response = response.clone();
        history_response
            .risk_summary
            .as_mut()
            .expect("risk summary is present")
            .reasons
            .insert(2, "history_signal_unavailable".to_owned());
        parse_change_impact(
            history_response,
            test_repository(),
            GenerationSelector::Active,
            true,
        )
        .expect("history fallback carries its canonical gap reason");

        response
            .risk_summary
            .as_mut()
            .expect("risk summary is present")
            .dynamic_blind_spots = false;
        assert!(matches!(
            parse_change_impact(
                response.clone(),
                test_repository(),
                GenerationSelector::Active,
                false
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        response
            .risk_summary
            .as_mut()
            .expect("risk summary is present")
            .dynamic_blind_spots = true;
        response.service_impacts = vec![daemon::FirstSliceServiceImpact {
            target: "service:unfunded".to_owned(),
            kind: "calls".to_owned(),
            confidence: 1,
            reason: "unfunded".to_owned(),
        }];
        assert!(matches!(
            parse_change_impact(
                response,
                test_repository(),
                GenerationSelector::Active,
                false
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));
    }

    #[test]
    fn query_freshness_is_validated_and_legacy_absence_is_conservative() {
        let mut context = wire_query_context(0, 0);
        context.structural_freshness.clear();
        context.semantic_freshness.clear();

        let parsed = parse_query_context(
            Some(context.clone()),
            test_repository(),
            GenerationSelector::Active,
        )
        .expect("a legacy query context remains readable");
        assert_eq!(parsed.structural_freshness, QueryFreshness::Stale);
        assert_eq!(parsed.semantic_freshness, QueryFreshness::Stale);

        context.semantic_freshness = "pending_refinement".to_owned();
        assert!(matches!(
            parse_query_context(Some(context), test_repository(), GenerationSelector::Active),
            Err(ClientError::InvalidResponseCorrelation)
        ));
    }

    fn wire_language_coverage(language: &str) -> daemon::FirstSliceLanguageCoverage {
        daemon::FirstSliceLanguageCoverage {
            language: language.to_owned(),
            tier: daemon::FirstSliceAnalysisTier::FirstSliceTierD as i32,
            status: daemon::FirstSliceCoverageStatus::FirstSliceCoverageUnknown as i32,
        }
    }

    #[tokio::test]
    async fn query_language_projection_distinguishes_legacy_absence_from_explicit_empty() {
        let legacy = wire_query_context(0, 0);
        let codec = FrameCodec::default();
        let mut encoded = Vec::new();
        codec
            .write_message_async(&mut encoded, &legacy)
            .await
            .unwrap();
        let decoded: daemon::FirstSliceQueryContext =
            codec.read_message(&mut encoded.as_slice()).unwrap();
        assert_eq!(decoded, legacy);
        let absent =
            parse_query_context(Some(decoded), test_repository(), GenerationSelector::Active)
                .unwrap();
        assert_eq!(absent.language_coverage, None);
        assert!(serde_json::to_value(&absent).unwrap()["language_coverage"].is_null());
        let mut supplied = legacy;
        supplied.language_coverage = Some(daemon::FirstSliceLanguageCoverageProjection {
            languages: Vec::new(),
        });
        let mut encoded = Vec::new();
        codec
            .write_message_async(&mut encoded, &supplied)
            .await
            .unwrap();
        let decoded: daemon::FirstSliceQueryContext =
            codec.read_message(&mut encoded.as_slice()).unwrap();
        assert_eq!(decoded, supplied);
        let present =
            parse_query_context(Some(decoded), test_repository(), GenerationSelector::Active)
                .unwrap();
        assert_eq!(present.language_coverage, Some(Vec::new()));
        assert_eq!(
            serde_json::to_value(&present).unwrap()["language_coverage"],
            serde_json::json!([])
        );
        assert_eq!(present.coverage_status, absent.coverage_status);
        assert_eq!(present.usage, absent.usage);
    }

    #[test]
    fn query_language_projection_is_typed_and_bound_to_the_selected_generation() {
        let mut context = wire_query_context(0, 0);
        context.active_generation = false;
        context.structural_freshness = "superseded".to_owned();
        context.semantic_freshness = "stale".to_owned();
        context.coverage_status =
            daemon::FirstSliceCoverageStatus::FirstSliceCoverageUnknown as i32;
        context.language_coverage = Some(daemon::FirstSliceLanguageCoverageProjection {
            languages: vec![
                wire_language_coverage("assembly"),
                wire_language_coverage("c++"),
                daemon::FirstSliceLanguageCoverage {
                    language: "rust".to_owned(),
                    tier: daemon::FirstSliceAnalysisTier::FirstSliceTierB as i32,
                    status: daemon::FirstSliceCoverageStatus::FirstSliceCoverageComplete as i32,
                },
            ],
        });
        let parsed = parse_query_context(
            Some(context.clone()),
            test_repository(),
            GenerationSelector::Generation(test_generation()),
        )
        .unwrap();
        assert_eq!(parsed.generation, test_generation());
        assert_eq!(parsed.coverage_status, CoverageStatus::Unknown);
        assert_eq!(parsed.structural_freshness, QueryFreshness::Superseded);
        assert_eq!(parsed.semantic_freshness, QueryFreshness::Stale);
        assert_eq!(
            parsed.language_coverage,
            Some(vec![
                LanguageCoverage {
                    language: "assembly".to_owned(),
                    tier: AnalysisTier::TierD,
                    status: CoverageStatus::Unknown
                },
                LanguageCoverage {
                    language: "c++".to_owned(),
                    tier: AnalysisTier::TierD,
                    status: CoverageStatus::Unknown
                },
                LanguageCoverage {
                    language: "rust".to_owned(),
                    tier: AnalysisTier::TierB,
                    status: CoverageStatus::Complete
                },
            ])
        );
        assert!(matches!(
            parse_query_context(
                Some(context.clone()),
                test_repository(),
                GenerationSelector::Active
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        assert!(matches!(
            parse_query_context(
                Some(context.clone()),
                RepositoryId::from_bytes([0xf1; 16]),
                GenerationSelector::Generation(test_generation())
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        assert!(matches!(
            parse_query_context(
                Some(context),
                test_repository(),
                GenerationSelector::Generation(GenerationId::from_bytes([0xf2; 20]))
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));
    }

    #[test]
    fn query_language_projection_rejects_malformed_rows_and_checks_the_exact_ceiling() {
        let mut context = wire_query_context(0, 0);
        let rows = (0..64)
            .map(|index| wire_language_coverage(&format!("language-{index:03}")))
            .collect::<Vec<_>>();
        context.language_coverage = Some(daemon::FirstSliceLanguageCoverageProjection {
            languages: rows.clone(),
        });
        assert_eq!(
            parse_query_context(
                Some(context.clone()),
                test_repository(),
                GenerationSelector::Active
            )
            .unwrap()
            .language_coverage
            .unwrap()
            .len(),
            64
        );
        let mut invalid = vec![
            vec![wire_language_coverage("")],
            vec![wire_language_coverage(&"x".repeat(65))],
            vec![wire_language_coverage("bad\nlabel")],
            vec![wire_language_coverage("bad label")],
            vec![wire_language_coverage("c#")],
            vec![
                wire_language_coverage("rust"),
                wire_language_coverage("rust"),
            ],
            vec![
                wire_language_coverage("rust"),
                wire_language_coverage("assembly"),
            ],
        ];
        let mut excessive = rows;
        excessive.push(wire_language_coverage("language-064"));
        invalid.push(excessive);
        for value in [0, i32::MAX] {
            let mut row = wire_language_coverage("rust");
            row.tier = value;
            invalid.push(vec![row]);
            let mut row = wire_language_coverage("rust");
            row.status = value;
            invalid.push(vec![row]);
        }
        for rows in invalid {
            context.language_coverage =
                Some(daemon::FirstSliceLanguageCoverageProjection { languages: rows });
            assert!(matches!(
                parse_query_context(
                    Some(context.clone()),
                    test_repository(),
                    GenerationSelector::Active
                ),
                Err(ClientError::InvalidResponseCorrelation)
            ));
        }
    }

    #[test]
    fn query_context_preserves_bounded_coverage_gap_omission_count() {
        let mut context = wire_query_context(0, 0);
        context.coverage_gaps = (0..64)
            .map(|index| daemon::FirstSliceCoverageGap {
                reason: "unsupported".to_owned(),
                language: Some(format!("language-{index:03}")),
                files: 1,
            })
            .collect();
        context.omitted_coverage_gap_groups = 2;
        let parsed = parse_query_context(
            Some(context.clone()),
            test_repository(),
            GenerationSelector::Active,
        )
        .expect("bounded omission count survives parsing");
        assert_eq!(parsed.coverage_gaps.len(), 64);
        assert_eq!(parsed.omitted_coverage_gap_groups, 2);

        context.coverage_gaps.pop();
        assert!(matches!(
            parse_query_context(Some(context), test_repository(), GenerationSelector::Active),
            Err(ClientError::InvalidResponseCorrelation)
        ));
    }

    #[test]
    fn code_dead_parser_accepts_the_longest_stable_classification() {
        let classification = "not_observed_from_entry_points_strong_references";
        assert!(classification.len() <= MAX_CODE_DEAD_CLASSIFICATION_BYTES);
        let response = daemon::CodeDeadResponse {
            schema_version: Some(first_slice_schema()),
            context: Some(wire_query_context(1, 0)),
            candidates: vec![daemon::FirstSliceDeadCandidate {
                symbol_id: Some(symbol_to_wire(SymbolId::from_bytes([4; 20]))),
                classification: classification.to_owned(),
                confidence: 850,
                why: vec!["reachability".to_owned()],
                suppressions_checked: Vec::new(),
                source_refs: Vec::new(),
                reachability: Some(daemon::FirstSliceDeadReachability {
                    reached_from_entry_points: false,
                    incoming_edges: 0,
                    strongest_incoming_confidence: 0,
                }),
                uncertainty: vec!["static_reachability_only".to_owned()],
            }],
            entry_points: Some(daemon::FirstSliceEntryPointSummary {
                policy: "standard".to_owned(),
                entry_point_count: 1,
                complete: true,
                entry_symbols: vec![symbol_to_wire(SymbolId::from_bytes([1; 20]))],
            }),
            blind_spots: Vec::new(),
            false_positive_controls: Vec::new(),
            completeness: None,
            coverage_caveats: vec!["static_analysis_only".to_owned()],
        };

        let parsed = parse_code_dead(
            response,
            test_repository(),
            GenerationSelector::Active,
            "standard",
            &CodeDeadOptions::default(),
        )
        .expect("the stable classification parses");
        assert_eq!(parsed.candidates[0].classification, classification);
    }

    fn wire_operation(operation: OperationId) -> daemon::OperationStatus {
        daemon::OperationStatus {
            operation: Some(operation_to_wire(operation)),
            state: daemon::OperationState::Succeeded as i32,
            revision: 2,
            completed_units: 1,
            total_units: 1,
            error: None,
            kind: daemon::OperationKind::RepositoryIndex as i32,
            stage: daemon::OperationStage::Cleanup as i32,
            plan_hash: vec![4; 32],
            detached: true,
            cancellation_requested: false,
            deadline_unix_ms: Some(10),
            lease_expires_unix_ms: None,
            recovery_class: daemon::RecoveryClass::NotApplicable as i32,
        }
    }

    fn wire_failure(message: &str) -> common::PublicError {
        common::PublicError {
            code: common::ErrorCode::Internal as i32,
            message: message.to_owned(),
            retryable: false,
            retry_after_ms: None,
            repository: None,
            operation: None,
            generation: None,
            details: Default::default(),
            next_actions: Vec::new(),
        }
    }

    fn wire_repository_index(operation: OperationId) -> daemon::RepositoryIndexResponse {
        daemon::RepositoryIndexResponse {
            schema_version: Some(first_slice_schema()),
            repository: Some(repository_to_wire(test_repository())),
            operation: Some(operation_to_wire(operation)),
            state: daemon::OperationState::Succeeded as i32,
            revision: 1,
            parent_generation: None,
            published_generation: Some(generation_to_wire(test_generation())),
            discovered_inputs: 1,
            indexed_files: 1,
            extracted_files: 0,
            entities: 1,
            elapsed_micros: 10,
            estimated_disk_bytes: 128 * 1024 * 1024,
            diagnostics: Vec::new(),
            mode: daemon::RepositoryIndexMode::RepositoryIndexStructural as i32,
            semantic_operation: None,
            selected_analysis_mode: daemon::RepositoryIndexAnalysisMode::Unspecified as i32,
        }
    }

    #[test]
    fn extracted_index_counts_preserve_physical_conservation_and_protocol_semantics() {
        let operation = OperationId::from_bytes([3; 16]);
        let mut response = wire_repository_index(operation);
        response.indexed_files = 3;
        response.extracted_files = 2;
        let parsed = parse_repository_index_for_minor(response.clone(), operation, 20).unwrap();
        assert_eq!(parsed.discovered_inputs, 1);
        assert_eq!(parsed.indexed_files, 3);
        assert_eq!(parsed.extracted_files, 2);
        assert!(matches!(
            parse_repository_index_for_minor(response.clone(), operation, 19),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        for extracted in [0, 1, 3, 4, u64::MAX] {
            let mut invalid = response.clone();
            invalid.extracted_files = extracted;
            assert!(matches!(
                parse_repository_index(invalid, operation),
                Err(ClientError::InvalidResponseCorrelation)
            ));
        }
        assert!(
            parse_repository_index_for_minor(wire_repository_index(operation), operation, 19)
                .is_ok()
        );
    }

    fn wire_repository_status(operation: OperationId) -> daemon::RepositoryOperationStatusResponse {
        daemon::RepositoryOperationStatusResponse {
            schema_version: Some(first_slice_schema()),
            operation: Some(wire_operation(operation)),
            published_generation: Some(generation_to_wire(test_generation())),
            started_unix_ms: 1,
            peak_rss_bytes: 0,
            written_bytes: 0,
            files_examined: 1,
            retry_after_ms: None,
            bytes_examined: 16,
            index_stage: "complete".to_owned(),
            semantic_operation: None,
            ..Default::default()
        }
    }

    fn repository_catalog_sort_key(
        display_name: &str,
        repository: RepositoryId,
    ) -> RepositoryCatalogSortKey {
        let normalized = canonical_case_fold(display_name);
        let length = u16::try_from(normalized.len()).expect("test catalog name length fits");
        let mut bytes = Vec::with_capacity(2 + normalized.len() + 16);
        bytes.extend_from_slice(&length.to_le_bytes());
        bytes.extend_from_slice(normalized.as_bytes());
        bytes.extend_from_slice(repository.as_bytes());
        RepositoryCatalogSortKey::from_bytes(&bytes).expect("test catalog sort key validates")
    }

    fn wire_repository_catalog_entry(
        repository: RepositoryId,
        display_name: &str,
        active_generation: Option<GenerationId>,
    ) -> daemon::RepositoryCatalogEntry {
        daemon::RepositoryCatalogEntry {
            repository: Some(repository_to_wire(repository)),
            active_generation: active_generation.map(generation_to_wire),
            display_name: display_name.to_owned(),
            alias: None,
            root_path: Some("C:\\work\\rootlight".to_owned()),
            generation_count: u64::from(active_generation.is_some()),
            state: "ready".to_owned(),
            languages: vec!["rust".to_owned()],
            structural_freshness: "current".to_owned(),
            semantic_freshness: "current".to_owned(),
            coverage: vec![daemon::RepositoryCoverageEntry {
                language: "rust".to_owned(),
                tier: "tier_a".to_owned(),
                status: "complete".to_owned(),
                discovered_files: 1,
                indexed_files: 1,
            }],
        }
    }

    fn wire_repository_catalog_page(
        entries: Vec<daemon::RepositoryCatalogEntry>,
        snapshot: [u8; 32],
        next_after: Option<RepositoryCatalogSortKey>,
        total_count: Option<u64>,
    ) -> daemon::RepositoryCatalogPageResponse {
        let truncated = next_after.is_some();
        daemon::RepositoryCatalogPageResponse {
            repositories: entries,
            snapshot: Some(daemon::RepositoryCatalogSnapshotId {
                value: snapshot.to_vec(),
            }),
            next_after: next_after.map(|key| repository_catalog_sort_key_to_wire(&key)),
            total_count,
            truncated,
            sort_version: REPOSITORY_CATALOG_SORT_VERSION,
        }
    }

    fn wire_code_locate(symbol: SymbolId, source: &SourceReference) -> daemon::CodeLocateResponse {
        daemon::CodeLocateResponse {
            conditional_activity: Vec::new(),
            schema_version: Some(first_slice_schema()),
            context: Some(wire_query_context(1, 0)),
            hits: vec![daemon::FirstSliceLocateHit {
                extracted_from: None,
                signature: None,
                signature_truncated: false,
                symbol: Some(symbol_to_wire(symbol)),
                file: Some(file_to_wire(source.file)),
                identifier: "answer".to_owned(),
                qualified_name: "answer".to_owned(),
                path: "src/lib.rs".to_owned(),
                kind: "function".to_owned(),
                language: "rust".to_owned(),
                tier: daemon::FirstSliceAnalysisTier::FirstSliceTierC as i32,
                generated: false,
                score: 1_000,
                source: Some(wire_source(source)),
            }],
            matched_candidates: 1,
            truncated: false,
            next_page_offset: None,
            completeness: None,
        }
    }

    #[test]
    fn locate_signatures_preserve_bounded_text_and_legacy_absence() {
        let source = test_source(4, 0, 3);
        let symbol = SymbolId::from_bytes([5; 20]);
        let legacy = parse_code_locate(
            wire_code_locate(symbol, &source),
            test_repository(),
            GenerationSelector::Active,
            1,
            0,
        )
        .unwrap();
        assert_eq!(legacy.hits[0].signature, None);
        assert!(!legacy.hits[0].signature_truncated);
        assert_eq!(legacy.hits[0].source.as_ref(), Some(&source));
        for signature in ["fn answer() -> u32".to_owned(), "λ".repeat(2_048)] {
            for truncated in [false, true] {
                let mut wire = wire_code_locate(symbol, &source);
                wire.hits[0].signature = Some(signature.clone());
                wire.hits[0].signature_truncated = truncated;
                let parsed =
                    parse_code_locate(wire, test_repository(), GenerationSelector::Active, 1, 0)
                        .unwrap();
                assert_eq!(
                    parsed.hits[0].signature.as_deref(),
                    Some(signature.as_str())
                );
                assert_eq!(parsed.hits[0].signature_truncated, truncated);
                assert_eq!(parsed.hits[0].symbol, Some(symbol));
                assert_eq!(parsed.hits[0].source.as_ref(), Some(&source));
                assert!(!format!("{:?}", parsed.hits[0]).contains(&signature));
            }
        }
    }

    #[test]
    fn locate_signatures_reject_invalid_text_and_unbound_evidence() {
        let source = test_source(4, 0, 3);
        let symbol = SymbolId::from_bytes([5; 20]);
        for signature in [
            String::new(),
            "x".repeat(4_097),
            "λ".repeat(2_049),
            "fn answer\0()".to_owned(),
        ] {
            let mut wire = wire_code_locate(symbol, &source);
            wire.hits[0].signature = Some(signature);
            assert!(matches!(
                parse_code_locate(wire, test_repository(), GenerationSelector::Active, 1, 0),
                Err(ClientError::InvalidResponseCorrelation),
            ));
        }
        for missing in ["symbol", "source", "signature"] {
            let mut wire = wire_code_locate(symbol, &source);
            wire.hits[0].signature = Some("fn answer() -> u32".to_owned());
            match missing {
                "symbol" => wire.hits[0].symbol = None,
                "source" => wire.hits[0].source = None,
                "signature" => {
                    wire.hits[0].signature = None;
                    wire.hits[0].signature_truncated = true;
                }
                _ => unreachable!(),
            }
            assert!(matches!(
                parse_code_locate(wire, test_repository(), GenerationSelector::Active, 1, 0),
                Err(ClientError::InvalidResponseCorrelation),
            ));
        }
    }

    fn wire_symbol_explain(
        symbol: SymbolId,
        source: &SourceReference,
    ) -> daemon::SymbolExplainResponse {
        daemon::SymbolExplainResponse {
            schema_version: Some(first_slice_schema()),
            context: Some(wire_query_context(1, 0)),
            symbols: vec![daemon::FirstSliceSymbolExplanation {
                symbol: Some(symbol_to_wire(symbol)),
                kind: "function".to_owned(),
                display_name: "answer".to_owned(),
                signature: None,
                definition: Some(wire_source(source)),
                outbound_exact: 0,
                outbound_candidates: 0,
                inbound_exact: 0,
                inbound_candidates: 0,
                references_exact: 0,
                provider: "tree-sitter".to_owned(),
                evidence: "parser".to_owned(),
                confidence: 1_000,
                language: "rust".to_owned(),
                tier: daemon::FirstSliceAnalysisTier::FirstSliceTierB as i32,
                qualified_name: "crate::answer".to_owned(),
                container: None,
                relation_samples: Vec::new(),
                source_preview: None,
                section_gaps: Vec::new(),
                provenance_frontend_version: None,
                provenance_rule: None,
            }],
            unresolved_symbols: Vec::new(),
            truncated: false,
            completeness: None,
        }
    }

    #[test]
    fn symbol_explain_accepts_samples_for_each_relation_kind() {
        let symbol = SymbolId::from_bytes([4; 20]);
        let source = test_source(4, 1, 2);
        let mut response = wire_symbol_explain(symbol, &source);
        response.symbols[0].relation_samples = (0..25)
            .map(|_| wire_symbol_sample("calls", &source))
            .chain(std::iter::once(wire_symbol_sample("contains", &source)))
            .collect();
        let expected = response.symbols[0].relation_samples.clone();

        let parsed = parse_symbol_explain(
            response,
            test_repository(),
            GenerationSelector::Active,
            &[symbol],
            25,
        )
        .expect("each relation kind has at most 25 samples");

        assert_eq!(parsed.symbols[0].relation_samples.len(), expected.len());
        for (actual, expected) in parsed.symbols[0].relation_samples.iter().zip(expected) {
            assert_eq!(actual.kind, expected.kind);
            assert_eq!(actual.direction, expected.direction);
            assert_eq!(actual.target, Some(SymbolId::from_bytes([8; 20])));
            assert_eq!(actual.source_refs, vec![source.clone()]);
            assert_eq!(actual.confidence, 900);
        }
    }

    #[test]
    fn symbol_explain_checks_per_kind_and_combined_sample_bounds() {
        let symbol = SymbolId::from_bytes([4; 20]);
        let source = test_source(4, 1, 2);
        let cases: &[(&[usize], u8, bool)] = &[
            (&[25], 25, true),
            (&[25; 10], 25, true),
            (&[25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 1], 25, false),
            (&[26], 25, false),
            (&[3, 3], 3, true),
            (&[4], 3, false),
            (&[], 0, true),
            (&[1], 0, false),
            (&[5, 5], DEFAULT_SYMBOL_RELATION_SAMPLE_LIMIT, true),
            (&[6], DEFAULT_SYMBOL_RELATION_SAMPLE_LIMIT, false),
        ];
        for &(counts, limit, accepted) in cases {
            let mut response = wire_symbol_explain(symbol, &source);
            response.symbols[0].relation_samples = counts
                .iter()
                .enumerate()
                .flat_map(|(kind, count)| {
                    let source = &source;
                    (0..*count)
                        .map(move |_| wire_symbol_sample(&format!("sample_kind_{kind}"), source))
                })
                .collect();

            let parsed = parse_symbol_explain(
                response,
                test_repository(),
                GenerationSelector::Active,
                &[symbol],
                limit,
            );
            if accepted {
                assert_eq!(
                    parsed
                        .expect("samples satisfy both independent limits")
                        .symbols[0]
                        .relation_samples
                        .len(),
                    counts.iter().sum::<usize>()
                );
            } else {
                assert!(matches!(
                    parsed,
                    Err(ClientError::InvalidResponseCorrelation)
                ));
            }
        }
    }

    #[test]
    fn symbol_explain_rejects_invalid_sample_evidence() {
        let symbol = SymbolId::from_bytes([4; 20]);
        let source = test_source(4, 1, 2);
        for invalid_case in 0..4 {
            let mut response = wire_symbol_explain(symbol, &source);
            let mut sample = wire_symbol_sample("calls", &source);
            match invalid_case {
                0 => sample.source_refs[0].file = None,
                1 => {
                    sample.source_refs[0].repository =
                        Some(repository_to_wire(RepositoryId::from_bytes([9; 16])));
                }
                2 => sample.direction = "sideways".to_owned(),
                3 => sample.confidence = 1_001,
                _ => unreachable!("four malformed wire cases"),
            }
            response.symbols[0].relation_samples = vec![sample];
            assert!(matches!(
                parse_symbol_explain(
                    response,
                    test_repository(),
                    GenerationSelector::Active,
                    &[symbol],
                    25,
                ),
                Err(ClientError::InvalidResponseCorrelation)
            ));
        }
    }

    #[test]
    fn symbol_explain_preserves_partiality_when_samples_are_capped() {
        let symbol = SymbolId::from_bytes([4; 20]);
        let source = test_source(4, 1, 2);
        let mut response = wire_symbol_explain(symbol, &source);
        response.symbols[0].relation_samples = (0..10)
            .flat_map(|kind| {
                let source = &source;
                (0..25).map(move |_| wire_symbol_sample(&format!("sample_kind_{kind}"), source))
            })
            .collect();
        response.completeness = Some(daemon::FirstSliceCompleteness {
            state: daemon::FirstSliceCompletenessState::FirstSliceCompletenessUnsupportedPartial
                as i32,
            limiting_resources: [
                daemon::FirstSliceLimitingResourceKind::FirstSliceLimitCapability,
                daemon::FirstSliceLimitingResourceKind::FirstSliceLimitResults,
            ]
            .into_iter()
            .map(|kind| daemon::FirstSliceLimitingResource {
                kind: kind as i32,
                limit: None,
                observed: None,
            })
            .collect(),
            continuation:
                daemon::FirstSliceContinuationAvailability::FirstSliceContinuationUnavailable as i32,
            guidance: vec![
                daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceUnsupportedNoContinuation
                    as i32,
            ],
        });

        let parsed = parse_symbol_explain(
            response.clone(),
            test_repository(),
            GenerationSelector::Active,
            &[symbol],
            25,
        )
        .expect("unsupported evidence and a capped sample projection remain explicit");
        assert_eq!(parsed.symbols[0].relation_samples.len(), 250);
        assert_eq!(
            parsed.execution_completeness.state,
            ResultCompletenessState::UnsupportedPartial
        );
        assert_eq!(parsed.execution_completeness.limiting_resources.len(), 2);
        for expected in [
            LimitingResourceKind::Capability,
            LimitingResourceKind::Results,
        ] {
            assert!(
                parsed
                    .execution_completeness
                    .limiting_resources
                    .iter()
                    .any(|resource| resource.kind == expected)
            );
        }
        assert!(
            parsed.symbols[0]
                .relation_samples
                .iter()
                .all(|sample| sample.source_refs == [source.clone()])
        );

        response.truncated = true;
        assert!(matches!(
            parse_symbol_explain(
                response,
                test_repository(),
                GenerationSelector::Active,
                &[symbol],
                25,
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));
    }

    fn wire_symbol_sample(
        kind: &str,
        source: &SourceReference,
    ) -> daemon::FirstSliceSymbolRelationSample {
        daemon::FirstSliceSymbolRelationSample {
            kind: kind.to_owned(),
            direction: "outbound".to_owned(),
            target: Some(symbol_to_wire(SymbolId::from_bytes([8; 20]))),
            source_refs: vec![wire_source(source)],
            confidence: 900,
        }
    }

    pub(super) fn wire_source_read(source: &SourceReference) -> daemon::SourceReadResponse {
        daemon::SourceReadResponse {
            prefix_truncated: None,
            source_recovery: None,
            conditional_activity: Vec::new(),
            schema_version: Some(first_slice_schema()),
            context: Some(wire_query_context(1, 3)),
            chunks: vec![daemon::FirstSliceSourceChunk {
                extracted_from: None,
                source: Some(wire_source(source)),
                path: "src/lib.rs".to_owned(),
                start_byte: source.start_byte,
                end_byte: source.end_byte,
                start_line: 1,
                end_line: 1,
                content: "abc".to_owned(),
                content_hash: Some(content_hash_to_wire(source.content_hash)),
                language: "rust".to_owned(),
                generated: false,
                encoding: daemon::SourceReadEncoding::Utf8 as i32,
                included_start_line: Some(1),
                included_end_line: Some(1),
                exact_content: b"abc".to_vec(),
                tier: daemon::FirstSliceAnalysisTier::FirstSliceTierB as i32,
                physical_encoding: None,
            }],
            total_source_bytes: 3,
            total_text_bytes: 0,
            truncated: false,
            completeness: None,
        }
    }

    #[test]
    fn extracted_origins_survive_wire_decoding_and_reject_foreign_or_partial_references() {
        let source = test_source(4, 0, 3);
        let origin = SourceReference::new(
            test_repository(),
            test_generation(),
            FileId::from_bytes([7; 20]),
            0..4096,
            ContentHash::from_bytes([7; 32]),
            None,
        )
        .unwrap();
        let parse = |wire_origin: daemon::FirstSliceSourceRef| {
            let mut locate = wire_code_locate(SymbolId::from_bytes([5; 20]), &source);
            locate.hits[0].extracted_from = Some(wire_origin.clone());
            let located =
                parse_code_locate(locate, test_repository(), GenerationSelector::Active, 1, 0);
            let mut read = wire_source_read(&source);
            read.chunks[0].extracted_from = Some(wire_origin);
            let read = parse_source_read(
                read,
                test_repository(),
                GenerationSelector::Active,
                std::slice::from_ref(&source),
                SourceReadOptions::new(),
            );
            (located, read)
        };
        let wire = wire_source(&origin);
        let (located, read) = parse(wire.clone());
        assert_eq!(
            located.unwrap().hits[0].extracted_from.as_ref(),
            Some(&origin)
        );
        assert_eq!(
            read.unwrap().chunks[0].extracted_from.as_ref(),
            Some(&origin)
        );
        let mut invalid = Vec::new();
        let mut foreign_repository = wire.clone();
        foreign_repository.repository = Some(repository_to_wire(RepositoryId::from_bytes([9; 16])));
        invalid.push(foreign_repository);
        let mut stale_generation = wire.clone();
        stale_generation.generation = Some(generation_to_wire(GenerationId::from_bytes([9; 20])));
        invalid.push(stale_generation);
        let mut self_reference = wire.clone();
        self_reference.file = Some(file_to_wire(source.file));
        invalid.push(self_reference);
        let mut partial_container = wire.clone();
        partial_container.start_byte = 1;
        invalid.push(partial_container);
        let mut line_projection = wire.clone();
        line_projection.start_line = Some(1);
        line_projection.end_line = Some(1);
        invalid.push(line_projection);
        for candidate in invalid {
            let (located, read) = parse(candidate);
            assert!(matches!(
                located,
                Err(ClientError::InvalidResponseCorrelation)
            ));
            assert!(matches!(read, Err(ClientError::InvalidResponseCorrelation)));
        }
        let mut without_source = wire_code_locate(SymbolId::from_bytes([5; 20]), &source);
        without_source.hits[0].source = None;
        without_source.hits[0].extracted_from = Some(wire);
        assert!(matches!(
            parse_code_locate(
                without_source,
                test_repository(),
                GenerationSelector::Active,
                1,
                0
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));
    }

    pub(super) fn wire_activity(
        source: &SourceReference,
        basis: daemon::ConditionalActivityBasis,
    ) -> daemon::ConditionalActivityAssessment {
        daemon::ConditionalActivityAssessment {
            result_index: 0,
            basis: basis as i32,
            activity: daemon::ConditionalActivityState::Active as i32,
            assessed_source_ref: Some(wire_source(source)),
            inventory: Some(daemon::ConditionalActivityInventory {
                fact_id: Some(common::AnalysisUnitId { value: vec![7; 20] }),
                parser_provenance_id: Some(common::AnalysisUnitId { value: vec![8; 20] }),
                scope: Some(daemon::ConditionalActivityScope {
                    start_byte: 0,
                    end_byte: 100,
                }),
                complete: true,
            }),
            reason: None,
        }
    }

    fn vba_locate(source: &SourceReference) -> daemon::CodeLocateResponse {
        let mut response = wire_code_locate(SymbolId::from_bytes([5; 20]), source);
        response.hits[0].language = "vba".to_owned();
        response.conditional_activity = vec![wire_activity(
            source,
            daemon::ConditionalActivityBasis::DefinitionToken,
        )];
        response
    }

    #[test]
    fn conditional_activity_definition_tokens_preserve_exact_sources_and_nullable_shape() {
        let entity = test_source(4, 0, 50);
        let token = test_source(4, 10, 15);
        let mut wire = vba_locate(&entity);
        wire.conditional_activity[0].assessed_source_ref = Some(wire_source(&token));
        let parsed = parse_code_locate(
            wire.clone(),
            test_repository(),
            GenerationSelector::Active,
            1,
            0,
        )
        .unwrap();
        assert_eq!(parsed.hits[0].source.as_ref(), Some(&entity));
        assert_eq!(
            parsed.conditional_activity[0].assessed_source_ref.as_ref(),
            Some(&token)
        );
        assert_eq!(
            parsed.conditional_activity[0]
                .inventory
                .as_ref()
                .unwrap()
                .fact_id,
            FactId::from_bytes([7; 20])
        );
        let json = serde_json::to_value(&parsed.conditional_activity[0]).unwrap();
        assert_eq!(json["basis"], "definition_token");
        assert_eq!(json["activity"], "active");
        assert!(json.get("reason").unwrap().is_null());
        wire.conditional_activity[0].activity = daemon::ConditionalActivityState::Unproven as i32;
        wire.conditional_activity[0].inventory = None;
        wire.conditional_activity[0].assessed_source_ref = None;
        wire.conditional_activity[0].reason =
            Some(daemon::ConditionalActivityReason::MissingDefinition as i32);
        let missing =
            parse_code_locate(wire, test_repository(), GenerationSelector::Active, 1, 0).unwrap();
        let json = serde_json::to_value(&missing.conditional_activity[0]).unwrap();
        assert!(json.get("assessed_source_ref").unwrap().is_null());
        assert!(json.get("inventory").unwrap().is_null());
        assert_eq!(json["reason"], "missing_definition");
    }

    #[test]
    fn conditional_activity_rejects_wire_enum_presence_identity_scope_and_ordinal_corruption() {
        let source = test_source(4, 0, 3);
        let good = vba_locate(&source);
        let mutations: &[fn(&mut daemon::ConditionalActivityAssessment)] = &[
            |a| a.basis = 0,
            |a| a.basis = 99,
            |a| a.activity = 0,
            |a| a.activity = 99,
            |a| a.basis = daemon::ConditionalActivityBasis::ReturnedRange as i32,
            |a| a.result_index = 1,
            |a| a.reason = Some(0),
            |a| a.reason = Some(99),
            |a| a.reason = Some(daemon::ConditionalActivityReason::NoInventory as i32),
            |a| a.assessed_source_ref = None,
            |a| {
                a.assessed_source_ref
                    .as_mut()
                    .unwrap()
                    .repository
                    .as_mut()
                    .unwrap()
                    .value = vec![9; 16]
            },
            |a| {
                a.assessed_source_ref
                    .as_mut()
                    .unwrap()
                    .generation
                    .as_mut()
                    .unwrap()
                    .value = vec![9; 20]
            },
            |a| {
                a.assessed_source_ref
                    .as_mut()
                    .unwrap()
                    .generation
                    .as_mut()
                    .unwrap()
                    .value = vec![9; 16]
            },
            |a| {
                a.assessed_source_ref
                    .as_mut()
                    .unwrap()
                    .file
                    .as_mut()
                    .unwrap()
                    .value = vec![9; 20]
            },
            |a| {
                a.assessed_source_ref
                    .as_mut()
                    .unwrap()
                    .content_hash
                    .as_mut()
                    .unwrap()
                    .value = vec![9; 32]
            },
            |a| a.assessed_source_ref.as_mut().unwrap().end_byte = 4,
            |a| a.assessed_source_ref.as_mut().unwrap().end_byte = 0,
            |a| a.inventory = None,
            |a| a.inventory.as_mut().unwrap().complete = false,
            |a| a.inventory.as_mut().unwrap().scope = None,
            |a| {
                a.inventory
                    .as_mut()
                    .unwrap()
                    .scope
                    .as_mut()
                    .unwrap()
                    .start_byte = 1
            },
            |a| {
                a.inventory
                    .as_mut()
                    .unwrap()
                    .scope
                    .as_mut()
                    .unwrap()
                    .end_byte = 0
            },
            |a| a.inventory.as_mut().unwrap().fact_id = None,
            |a| {
                a.inventory
                    .as_mut()
                    .unwrap()
                    .fact_id
                    .as_mut()
                    .unwrap()
                    .value
                    .pop()
                    .unwrap();
            },
            |a| a.inventory.as_mut().unwrap().parser_provenance_id = None,
            |a| {
                a.inventory
                    .as_mut()
                    .unwrap()
                    .parser_provenance_id
                    .as_mut()
                    .unwrap()
                    .value
                    .push(0)
            },
        ];
        for (index, mutate) in mutations.iter().enumerate() {
            let mut wire = good.clone();
            mutate(&mut wire.conditional_activity[0]);
            assert!(
                parse_code_locate(wire, test_repository(), GenerationSelector::Active, 1, 0)
                    .is_err(),
                "corruption {index}"
            );
        }
        let mut missing = good.clone();
        missing.conditional_activity.clear();
        assert!(
            parse_code_locate(missing, test_repository(), GenerationSelector::Active, 1, 0)
                .is_err()
        );
        let mut duplicate = good.clone();
        duplicate
            .conditional_activity
            .push(duplicate.conditional_activity[0].clone());
        assert!(
            parse_code_locate(
                duplicate,
                test_repository(),
                GenerationSelector::Active,
                1,
                0
            )
            .is_err()
        );
        let mut nonapplicable = good;
        nonapplicable.hits[0].language = "rust".to_owned();
        assert!(
            parse_code_locate(
                nonapplicable,
                test_repository(),
                GenerationSelector::Active,
                1,
                0
            )
            .is_err()
        );
    }

    #[test]
    fn conditional_activity_ordered_coverage_uses_returned_language_and_not_paths() {
        let source = test_source(4, 0, 3);
        let mut wire = vba_locate(&source);
        wire.hits[0].language = "rust".to_owned();
        wire.hits[0].path = "module.bas".to_owned();
        let mut applicable = wire.hits[0].clone();
        applicable.language = "visual-basic-classic".to_owned();
        applicable.path = "source.bin".to_owned();
        applicable.symbol = None;
        wire.hits.push(applicable);
        wire.matched_candidates = 2;
        wire.context
            .as_mut()
            .unwrap()
            .usage
            .as_mut()
            .unwrap()
            .results = 2;
        wire.conditional_activity[0].result_index = 1;
        wire.conditional_activity[0].basis = daemon::ConditionalActivityBasis::ReturnedRange as i32;
        let parsed = parse_code_locate(
            wire.clone(),
            test_repository(),
            GenerationSelector::Active,
            2,
            0,
        )
        .unwrap();
        assert_eq!(parsed.conditional_activity.len(), 1);
        assert_eq!(parsed.conditional_activity[0].result_index, 1);
        let mut second = wire.hits[1].clone();
        second.symbol = Some(symbol_to_wire(SymbolId::from_bytes([6; 20])));
        wire.hits.push(second);
        wire.matched_candidates = 3;
        wire.context
            .as_mut()
            .unwrap()
            .usage
            .as_mut()
            .unwrap()
            .results = 3;
        let mut assessment = wire.conditional_activity[0].clone();
        assessment.result_index = 2;
        assessment.basis = daemon::ConditionalActivityBasis::DefinitionToken as i32;
        wire.conditional_activity.push(assessment);
        assert!(
            parse_code_locate(
                wire.clone(),
                test_repository(),
                GenerationSelector::Active,
                3,
                0
            )
            .is_ok()
        );
        wire.conditional_activity.swap(0, 1);
        assert!(
            parse_code_locate(wire, test_repository(), GenerationSelector::Active, 3, 0).is_err()
        );
    }

    #[test]
    fn conditional_activity_source_read_assesses_expanded_ranges_not_selectors() {
        let selector = test_source(4, 1, 2);
        let expanded = test_source(4, 0, 3);
        let projection = SourceReadOptions {
            context_lines_before: 1,
            context_lines_after: 1,
            ..SourceReadOptions::new()
        };
        let mut wire = wire_source_read(&selector);
        wire.chunks[0].language = "vba".to_owned();
        wire.chunks[0].start_byte = 0;
        wire.chunks[0].end_byte = 3;
        wire.conditional_activity = vec![wire_activity(
            &expanded,
            daemon::ConditionalActivityBasis::ReturnedRange,
        )];
        let parse = |wire| {
            parse_source_read(
                wire,
                test_repository(),
                GenerationSelector::Active,
                std::slice::from_ref(&selector),
                projection,
            )
        };
        let parsed = parse(wire.clone()).unwrap();
        assert_eq!(parsed.chunks[0].source, selector);
        assert_eq!(parsed.chunks[0].content, b"abc");
        assert_eq!(parsed.total_source_bytes, 3);
        assert_eq!(
            parsed.conditional_activity[0]
                .assessed_source_ref
                .as_ref()
                .unwrap()
                .byte_range(),
            0..3
        );
        wire.conditional_activity[0].assessed_source_ref = Some(wire_source(&selector));
        assert!(parse(wire.clone()).is_err());
        wire.conditional_activity[0].assessed_source_ref = Some(wire_source(&expanded));
        wire.conditional_activity[0].basis =
            daemon::ConditionalActivityBasis::DefinitionToken as i32;
        assert!(parse(wire.clone()).is_err());
        wire.conditional_activity.clear();
        assert!(parse(wire.clone()).is_err());
        let legacy = parse_source_read_for_minor(
            wire,
            test_repository(),
            GenerationSelector::Active,
            std::slice::from_ref(&selector),
            projection,
            21,
        )
        .unwrap();
        assert_eq!(
            legacy.conditional_activity[0]
                .assessed_source_ref
                .as_ref()
                .unwrap()
                .byte_range(),
            0..3
        );
        assert_eq!(
            legacy.conditional_activity[0].reason,
            Some(ConditionalActivityReason::TransportUnavailable)
        );
    }

    #[test]
    fn conditional_activity_legacy_transport_is_explicitly_unproven() {
        let source = test_source(4, 0, 3);
        let mut wire = vba_locate(&source);
        assert!(
            parse_code_locate_for_minor(
                wire.clone(),
                test_repository(),
                GenerationSelector::Active,
                1,
                0,
                21
            )
            .is_err()
        );
        wire.conditional_activity.clear();
        for file_only in [false, true] {
            wire.hits[0].symbol =
                (!file_only).then(|| symbol_to_wire(SymbolId::from_bytes([5; 20])));
            let parsed = parse_code_locate_for_minor(
                wire.clone(),
                test_repository(),
                GenerationSelector::Active,
                1,
                0,
                21,
            )
            .unwrap();
            let activity = &parsed.conditional_activity[0];
            assert_eq!(activity.activity, ConditionalActivityState::Unproven);
            assert_eq!(
                activity.reason,
                Some(ConditionalActivityReason::TransportUnavailable)
            );
            assert!(activity.inventory.is_none());
            assert_eq!(activity.assessed_source_ref.is_some(), file_only);
        }
        wire.hits[0].language = "rust".to_owned();
        assert!(
            parse_code_locate_for_minor(
                wire,
                test_repository(),
                GenerationSelector::Active,
                1,
                0,
                21
            )
            .unwrap()
            .conditional_activity
            .is_empty()
        );
    }

    #[test]
    fn conditional_activity_empty_returned_ranges_survive_scan_limits_and_legacy_transport() {
        let source = test_source(4, 0, 0);
        let mut wire = wire_source_read(&source);
        wire.chunks[0].language = "vba".to_owned();
        wire.chunks[0].content.clear();
        wire.chunks[0].exact_content.clear();
        wire.total_source_bytes = 0;
        wire.context
            .as_mut()
            .unwrap()
            .usage
            .as_mut()
            .unwrap()
            .source_bytes = 0;
        wire.truncated = true;
        wire.conditional_activity = vec![daemon::ConditionalActivityAssessment {
            result_index: 0,
            basis: daemon::ConditionalActivityBasis::ReturnedRange as i32,
            activity: daemon::ConditionalActivityState::Unproven as i32,
            assessed_source_ref: Some(wire_source(&source)),
            inventory: None,
            reason: Some(daemon::ConditionalActivityReason::ScanIncomplete as i32),
        }];
        let parse = |wire, minor| {
            parse_source_read_for_minor(
                wire,
                test_repository(),
                GenerationSelector::Active,
                std::slice::from_ref(&source),
                SourceReadOptions::new(),
                minor,
            )
        };
        for resource in [
            daemon::FirstSliceLimitingResourceKind::FirstSliceLimitRows,
            daemon::FirstSliceLimitingResourceKind::FirstSliceLimitMemoryBytes,
        ] {
            wire.completeness = Some(daemon::FirstSliceCompleteness {
                state: daemon::FirstSliceCompletenessState::FirstSliceCompletenessTruncated as i32,
                limiting_resources: vec![daemon::FirstSliceLimitingResource {
                    kind: resource as i32,
                    limit: Some(1),
                    observed: Some(2),
                }],
                continuation:
                    daemon::FirstSliceContinuationAvailability::FirstSliceContinuationUnavailable
                        as i32,
                guidance: vec![
                    daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceSplitRequest as i32,
                ],
            });
            let parsed = parse(wire.clone(), 22).unwrap();
            assert_eq!(parsed.total_source_bytes, 0);
            assert!(parsed.chunks[0].content.is_empty());
            assert_eq!(
                parsed.conditional_activity[0]
                    .assessed_source_ref
                    .as_ref()
                    .unwrap()
                    .byte_range(),
                0..0
            );
            assert_eq!(
                parsed.conditional_activity[0].reason,
                Some(ConditionalActivityReason::ScanIncomplete)
            );
        }
        wire.conditional_activity[0].reason =
            Some(daemon::ConditionalActivityReason::TransportUnavailable as i32);
        assert!(parse(wire.clone(), 22).is_ok());
        wire.conditional_activity.clear();
        let legacy = parse(wire, 21).unwrap();
        assert_eq!(
            legacy.conditional_activity[0].reason,
            Some(ConditionalActivityReason::TransportUnavailable)
        );
        assert_eq!(
            legacy.conditional_activity[0]
                .assessed_source_ref
                .as_ref()
                .unwrap()
                .byte_range(),
            0..0
        );
    }

    #[test]
    fn conditional_activity_unproven_reasons_require_exact_inventory_shape() {
        let source = test_source(4, 0, 3);
        let good = vba_locate(&source);
        for reason in [
            daemon::ConditionalActivityReason::NoInventory,
            daemon::ConditionalActivityReason::CrossScope,
            daemon::ConditionalActivityReason::IncompleteInventory,
            daemon::ConditionalActivityReason::MembershipUnproven,
            daemon::ConditionalActivityReason::MissingDefinition,
            daemon::ConditionalActivityReason::AmbiguousDefinition,
            daemon::ConditionalActivityReason::EmptyRange,
        ] {
            let mut wire = good.clone();
            let assessment = &mut wire.conditional_activity[0];
            assessment.activity = daemon::ConditionalActivityState::Unproven as i32;
            assessment.reason = Some(reason as i32);
            match reason {
                daemon::ConditionalActivityReason::IncompleteInventory => {
                    assessment.inventory.as_mut().unwrap().complete = false
                }
                daemon::ConditionalActivityReason::MembershipUnproven => {}
                _ => assessment.inventory = None,
            }
            if matches!(
                reason,
                daemon::ConditionalActivityReason::MissingDefinition
                    | daemon::ConditionalActivityReason::AmbiguousDefinition
            ) {
                assessment.assessed_source_ref = None;
            } else if reason == daemon::ConditionalActivityReason::EmptyRange {
                assessment.assessed_source_ref.as_mut().unwrap().end_byte = 0;
                assessment.basis = daemon::ConditionalActivityBasis::ReturnedRange as i32;
                wire.hits[0].symbol = None;
                wire.hits[0].source.as_mut().unwrap().end_byte = 0;
            }
            assert!(
                parse_code_locate(
                    wire.clone(),
                    test_repository(),
                    GenerationSelector::Active,
                    1,
                    0
                )
                .is_ok(),
                "reason {reason:?}"
            );
            wire.conditional_activity[0].reason = None;
            assert!(
                parse_code_locate(wire, test_repository(), GenerationSelector::Active, 1, 0)
                    .is_err()
            );
        }
    }

    #[test]
    fn conditional_activity_scan_incomplete_requires_authoritative_partiality() {
        let source = test_source(4, 0, 3);
        let mut wire = vba_locate(&source);
        wire.conditional_activity[0].activity = daemon::ConditionalActivityState::Unproven as i32;
        wire.conditional_activity[0].reason =
            Some(daemon::ConditionalActivityReason::ScanIncomplete as i32);
        wire.conditional_activity[0].assessed_source_ref = None;
        wire.conditional_activity[0].inventory = None;
        assert!(
            parse_code_locate(
                wire.clone(),
                test_repository(),
                GenerationSelector::Active,
                1,
                0
            )
            .is_err()
        );
        wire.truncated = true;
        for resource in [
            daemon::FirstSliceLimitingResourceKind::FirstSliceLimitRows,
            daemon::FirstSliceLimitingResourceKind::FirstSliceLimitMemoryBytes,
        ] {
            wire.completeness = Some(daemon::FirstSliceCompleteness {
                state: daemon::FirstSliceCompletenessState::FirstSliceCompletenessTruncated as i32,
                limiting_resources: vec![daemon::FirstSliceLimitingResource {
                    kind: resource as i32,
                    limit: Some(1),
                    observed: Some(2),
                }],
                continuation:
                    daemon::FirstSliceContinuationAvailability::FirstSliceContinuationUnavailable
                        as i32,
                guidance: vec![
                    daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceNarrowScope as i32,
                ],
            });
            assert!(
                parse_code_locate(
                    wire.clone(),
                    test_repository(),
                    GenerationSelector::Active,
                    1,
                    0
                )
                .is_ok()
            );
        }
        wire.completeness.as_mut().unwrap().limiting_resources[0].kind =
            daemon::FirstSliceLimitingResourceKind::FirstSliceLimitSourceBytes as i32;
        assert!(
            parse_code_locate(
                wire.clone(),
                test_repository(),
                GenerationSelector::Active,
                1,
                0
            )
            .is_err()
        );
        wire.completeness.as_mut().unwrap().limiting_resources[0].kind =
            daemon::FirstSliceLimitingResourceKind::FirstSliceLimitRows as i32;
        wire.matched_candidates = 2;
        wire.next_page_offset = Some(1);
        wire.completeness.as_mut().unwrap().continuation =
            daemon::FirstSliceContinuationAvailability::FirstSliceContinuationAvailable as i32;
        wire.completeness.as_mut().unwrap().guidance =
            vec![daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceUseCursor as i32];
        assert!(
            parse_code_locate(wire, test_repository(), GenerationSelector::Active, 1, 0).is_err()
        );
    }

    #[test]
    fn async_request_timeout_bounds_and_errors_are_source_free() {
        assert!(matches!(
            RequestTimeout::new(Duration::from_millis(9)),
            Err(ClientError::InvalidRequestTimeout)
        ));
        assert_eq!(
            RequestTimeout::new(Duration::from_millis(10))
                .expect("minimum request timeout validates")
                .duration(),
            Duration::from_millis(10)
        );
        assert_eq!(
            RequestTimeout::new(Duration::from_secs(30))
                .expect("maximum request timeout validates")
                .duration(),
            Duration::from_secs(30)
        );
        assert!(matches!(
            RequestTimeout::new(Duration::from_millis(30_001)),
            Err(ClientError::InvalidRequestTimeout)
        ));

        for error in [
            ClientError::InvalidRequestTimeout,
            ClientError::RequestTimedOut,
            ClientError::InvalidFirstSliceRequest,
            ClientError::MismatchedRequestId,
        ] {
            assert!(std::error::Error::source(&error).is_none());
            assert!(!error.to_string().contains("secret.rs"));
        }
    }

    pub(super) fn valid_effective_budget_limits() -> EffectiveBudgetLimits {
        EffectiveBudgetLimits {
            rows: 100,
            edges: 100,
            results: 10,
            source_bytes: 1_024,
            json_bytes: 2_048,
            estimated_tokens: 512,
            memory_bytes: 4_096,
            duration: Duration::from_millis(500),
            depth: Some(4),
            paths: Some(8),
        }
    }

    #[test]
    fn effective_budget_validates_and_encodes_complete_limits() {
        let limits = valid_effective_budget_limits();
        let budget = EffectiveBudget::new(limits).expect("budget validates");
        assert_eq!(budget.limits(), limits);

        let wire = effective_budget_to_wire(Some(budget), Some(Duration::from_secs(1)))
            .expect("budget encodes")
            .expect("budget is present");
        assert_eq!(
            wire.schema_version,
            FIRST_SLICE_EFFECTIVE_BUDGET_SCHEMA_VERSION
        );
        assert_eq!(wire.rows, limits.rows);
        assert_eq!(wire.edges, limits.edges);
        assert_eq!(wire.results, limits.results);
        assert_eq!(wire.source_bytes, limits.source_bytes);
        assert_eq!(wire.json_bytes, limits.json_bytes);
        assert_eq!(wire.estimated_tokens, limits.estimated_tokens);
        assert_eq!(wire.memory_bytes, limits.memory_bytes);
        assert_eq!(wire.duration_micros, 500_000);
        assert_eq!(wire.depth, limits.depth);
        assert_eq!(wire.paths, limits.paths);
        assert!(
            ensure_effective_budget_supported(Some(&wire), 6).is_err(),
            "older negotiated minors cannot silently drop the budget"
        );
        assert!(ensure_effective_budget_supported(Some(&wire), 7).is_ok());
        assert!(
            ensure_budget_within_transport_timeout(
                Some(&wire),
                Some(Duration::from_micros(499_999))
            )
            .is_err()
        );

        let mut invalid = limits;
        invalid.rows = 0;
        assert!(matches!(
            EffectiveBudget::new(invalid),
            Err(ClientError::InvalidEffectiveBudget)
        ));
        let mut invalid = limits;
        invalid.memory_bytes = MAX_FIRST_SLICE_BUDGET_MEMORY_BYTES + 1;
        assert!(matches!(
            EffectiveBudget::new(invalid),
            Err(ClientError::InvalidEffectiveBudget)
        ));
        let mut invalid = limits;
        invalid.depth = Some(0);
        assert!(matches!(
            EffectiveBudget::new(invalid),
            Err(ClientError::InvalidEffectiveBudget)
        ));
        let mut maximum_duration = limits;
        maximum_duration.duration = EffectiveBudget::MAXIMUM_DURATION;
        assert_eq!(
            EffectiveBudget::new(maximum_duration)
                .expect("the advertised duration boundary is admitted")
                .limits()
                .duration,
            Duration::from_micros(MAX_FIRST_SLICE_BUDGET_DURATION_MICROS)
        );
        let mut invalid = limits;
        invalid.duration = Duration::from_micros(MAX_FIRST_SLICE_BUDGET_DURATION_MICROS + 1);
        assert!(matches!(
            EffectiveBudget::new(invalid),
            Err(ClientError::InvalidEffectiveBudget)
        ));
    }

    #[test]
    fn query_usage_preserves_legacy_absence_and_versioned_counters() {
        let legacy = parse_query_usage(Some(daemon::FirstSliceQueryUsage {
            rows: 1,
            edges: 2,
            results: 3,
            source_bytes: 4,
            json_bytes: 5,
            estimated_tokens: 6,
            elapsed_micros: 7,
            token_accounting: None,
            memory_bytes: None,
        }))
        .expect("legacy usage remains valid");
        assert_eq!(legacy.token_accounting, None);
        assert_eq!(legacy.memory_bytes, None);

        let current = parse_query_usage(Some(daemon::FirstSliceQueryUsage {
            token_accounting: Some(
                daemon::FirstSliceTokenAccountingProfile::FirstSliceTokenAccountingUtf8ByteUpperBoundV1
                    as i32,
            ),
            memory_bytes: Some(8),
            ..daemon::FirstSliceQueryUsage::default()
        }))
        .expect("current usage remains valid");
        assert_eq!(
            current.token_accounting,
            Some(TokenAccountingProfile::Utf8ByteUpperBoundV1)
        );
        assert_eq!(current.memory_bytes, Some(8));

        assert!(
            parse_query_usage(Some(daemon::FirstSliceQueryUsage {
                token_accounting: Some(
                    daemon::FirstSliceTokenAccountingProfile::FirstSliceTokenAccountingUnspecified
                        as i32,
                ),
                ..daemon::FirstSliceQueryUsage::default()
            }))
            .is_err()
        );
    }

    #[test]
    fn async_deadline_is_fail_closed_and_wire_timeout_rounds_up() {
        let observed_at = TokioInstant::from_std(Instant::now());
        let exact_deadline = observed_at
            .checked_add(Duration::from_millis(10))
            .expect("test deadline is representable");
        let fractional_deadline = observed_at
            .checked_add(Duration::from_nanos(10_000_001))
            .expect("test deadline is representable");
        let submillisecond_deadline = observed_at
            .checked_add(Duration::from_nanos(1))
            .expect("test deadline is representable");

        assert_eq!(
            remaining_timeout_ms(exact_deadline, observed_at)
                .expect("exact milliseconds remain valid"),
            10
        );
        assert_eq!(
            remaining_timeout_ms(fractional_deadline, observed_at)
                .expect("fractional milliseconds remain valid"),
            11
        );
        assert_eq!(
            remaining_timeout_ms(submillisecond_deadline, observed_at)
                .expect("a positive submillisecond budget remains valid"),
            1
        );
        assert!(matches!(
            remaining_timeout_ms(observed_at, observed_at),
            Err(ClientError::RequestTimedOut)
        ));

        assert_eq!(
            finish_async_request(fractional_deadline, observed_at, Ok(7_u8))
                .expect("a result observed before the deadline is accepted"),
            7
        );
        assert!(matches!(
            finish_async_request(
                fractional_deadline,
                observed_at,
                Err::<u8, _>(ClientError::Ipc(IpcError::TimedOut)),
            ),
            Err(ClientError::Ipc(IpcError::TimedOut))
        ));
        assert!(matches!(
            finish_async_request(fractional_deadline, fractional_deadline, Ok(7_u8)),
            Err(ClientError::RequestTimedOut)
        ));
        assert!(matches!(
            finish_async_request(
                fractional_deadline,
                fractional_deadline
                    .checked_add(Duration::from_nanos(1))
                    .expect("test observation is representable"),
                Err::<u8, _>(ClientError::Ipc(IpcError::TimedOut)),
            ),
            Err(ClientError::RequestTimedOut)
        ));
    }

    #[tokio::test]
    async fn async_first_slice_calls_match_checked_sync_decoders() {
        let (_temporary, endpoint) = async_test_endpoint("parity");
        let listener = LocalListener::bind(endpoint.clone()).expect("listener binds");
        let instance_nonce = [7; 16];
        let client_instance_id = [8; 16];
        let client = Client::new(endpoint, instance_nonce, client_instance_id);
        let timeout =
            RequestTimeout::new(Duration::from_secs(5)).expect("request timeout validates");
        let operation = OperationId::from_bytes([9; 16]);
        let symbol = SymbolId::from_bytes([5; 20]);
        let source = test_source(4, 0, 3);

        let index_wire = wire_repository_index(operation);
        let status_wire = wire_repository_status(operation);
        let locate_wire = wire_code_locate(symbol, &source);
        let explain_wire = wire_symbol_explain(symbol, &source);
        let source_wire = wire_source_read(&source);
        let expected_index =
            parse_repository_index(index_wire.clone(), operation).expect("index fixture parses");
        let expected_status = parse_repository_operation_status(status_wire.clone(), operation)
            .expect("status fixture parses");
        let expected_locate = parse_code_locate(
            locate_wire.clone(),
            test_repository(),
            GenerationSelector::Active,
            1,
            0,
        )
        .expect("locate fixture parses");
        let expected_explain = parse_symbol_explain(
            explain_wire.clone(),
            test_repository(),
            GenerationSelector::Active,
            &[symbol],
            DEFAULT_SYMBOL_RELATION_SAMPLE_LIMIT,
        )
        .expect("explain fixture parses");
        let expected_source = parse_source_read(
            source_wire.clone(),
            test_repository(),
            GenerationSelector::Active,
            std::slice::from_ref(&source),
            SourceReadOptions::new(),
        )
        .expect("source fixture parses");

        let server = tokio::spawn(serve_scripted_responses(
            listener,
            instance_nonce,
            vec![
                daemon::response_envelope::Response::RepositoryIndex(index_wire),
                daemon::response_envelope::Response::RepositoryOperationStatus(status_wire),
                daemon::response_envelope::Response::CodeLocate(locate_wire),
                daemon::response_envelope::Response::SymbolExplain(explain_wire),
                daemon::response_envelope::Response::SourceRead(source_wire),
            ],
        ));

        assert_eq!(
            client
                .repository_index_async("C:/fixture", operation, true, timeout)
                .await
                .expect("async repository index succeeds"),
            expected_index
        );
        assert_eq!(
            client
                .repository_operation_status_async(
                    operation,
                    RepositoryOperationAction::Get,
                    None,
                    None,
                    timeout,
                )
                .await
                .expect("async operation status succeeds"),
            expected_status
        );
        assert_eq!(
            client
                .code_locate_async(
                    test_repository(),
                    GenerationSelector::Active,
                    "answer",
                    LocateMode::Exact,
                    1,
                    0,
                    timeout,
                )
                .await
                .expect("async code locate succeeds"),
            expected_locate
        );
        assert_eq!(
            client
                .symbol_explain_async(
                    test_repository(),
                    GenerationSelector::Active,
                    &[symbol],
                    timeout,
                )
                .await
                .expect("async symbol explain succeeds"),
            expected_explain
        );
        assert_eq!(
            client
                .source_read_async(
                    test_repository(),
                    GenerationSelector::Active,
                    std::slice::from_ref(&source),
                    timeout,
                )
                .await
                .expect("async source read succeeds"),
            expected_source
        );

        let requests = server.await.expect("server task joins");
        assert_eq!(
            requests
                .iter()
                .map(|request| request.request_id)
                .collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5]
        );
        assert!(requests.iter().all(|request| {
            request.instance_nonce == instance_nonce
                && request
                    .timeout_ms
                    .is_some_and(|milliseconds| (1..=5_000).contains(&milliseconds))
        }));
        assert!(matches!(
            requests[0].request.as_ref(),
            Some(daemon::request_envelope::Request::RepositoryIndex(request))
                if request.operation == Some(operation_to_wire(operation))
                    && request.root == "C:/fixture"
        ));
        assert!(matches!(
            requests[1].request.as_ref(),
            Some(daemon::request_envelope::Request::RepositoryOperationStatus(request))
                if request.operation == Some(operation_to_wire(operation))
        ));
        assert!(matches!(
            requests[2].request.as_ref(),
            Some(daemon::request_envelope::Request::CodeLocate(request))
                if request.query == "answer"
        ));
        assert!(matches!(
            requests[3].request.as_ref(),
            Some(daemon::request_envelope::Request::SymbolExplain(request))
                if request.symbols == vec![symbol_to_wire(symbol)]
        ));
        assert!(matches!(
            requests[4].request.as_ref(),
            Some(daemon::request_envelope::Request::SourceRead(request))
                if request.references == vec![wire_source(&source)]
        ));
    }

    #[tokio::test]
    async fn async_control_reads_preserve_checked_decoders() {
        let (_temporary, endpoint) = async_test_endpoint("async-control-reads");
        let listener = LocalListener::bind(endpoint.clone()).expect("listener binds");
        let instance_nonce = [17; 16];
        let client = Client::new(endpoint, instance_nonce, [18; 16]);
        let timeout =
            RequestTimeout::new(Duration::from_secs(5)).expect("request timeout validates");
        let health_wire = daemon::HealthResponse {
            ready: true,
            active_operations: 0,
            admitted_operations: 0,
            protocol_version: format!("1.{CURRENT_PROTOCOL_MINOR}"),
            lifecycle: daemon::DaemonLifecycle::Ready as i32,
            accepting_operations: true,
            active_connections: 1,
            connection_limit: 128,
            queued_operations: 0,
            running_operations: 0,
            operation_queue_limit: 256,
            journal_healthy: true,
            catalog_status: daemon::HealthStatus::Healthy as i32,
            catalog_schema_version: 2,
            generation_status: daemon::HealthStatus::Healthy as i32,
            adapter_status: daemon::HealthStatus::Healthy as i32,
            watcher_status: daemon::HealthStatus::NotConfigured as i32,
            resource_pressure: daemon::ResourcePressure::Normal as i32,
            endpoint_status: daemon::HealthStatus::Healthy as i32,
            endpoint_schema_version: 2,
        };
        let diagnostics_wire = daemon::DiagnosticsQuickResponse {
            schema_version: 1,
            overall_status: daemon::HealthStatus::Healthy as i32,
            results: vec![daemon::DiagnosticResult {
                check: daemon::DiagnosticCheck::CatalogQuickCheck as i32,
                outcome: daemon::DiagnosticOutcome::Passed as i32,
                duration_ms: 1,
                error: None,
            }],
        };
        let support_wire = support_response_with_schema(
            valid_support_archive_v9(),
            CURRENT_SUPPORT_BUNDLE_SCHEMA_VERSION,
        );
        let expected_health = parse_health(health_wire.clone(), CURRENT_PROTOCOL_MINOR)
            .expect("health fixture parses");
        let expected_diagnostics =
            parse_diagnostics_quick_for_minor(diagnostics_wire.clone(), CURRENT_PROTOCOL_MINOR)
                .expect("diagnostics fixture parses");
        let expected_support = parse_support_bundle(support_wire.clone(), CURRENT_PROTOCOL_MINOR)
            .expect("support fixture parses");
        let server = tokio::spawn(serve_scripted_responses(
            listener,
            instance_nonce,
            vec![
                daemon::response_envelope::Response::Health(health_wire),
                daemon::response_envelope::Response::DiagnosticsQuick(diagnostics_wire),
                daemon::response_envelope::Response::SupportBundle(support_wire),
            ],
        ));

        assert_eq!(
            client
                .health_async(timeout)
                .await
                .expect("async health succeeds"),
            expected_health
        );
        assert_eq!(
            client
                .diagnostics_quick_async(timeout)
                .await
                .expect("async diagnostics succeeds"),
            expected_diagnostics
        );
        assert_eq!(
            client
                .support_bundle_async(timeout)
                .await
                .expect("async support bundle succeeds"),
            expected_support
        );

        let requests = server.await.expect("server task joins");
        assert_eq!(requests.len(), 3);
        assert!(matches!(
            requests[0].request,
            Some(daemon::request_envelope::Request::Health(_))
        ));
        assert!(matches!(
            requests[1].request,
            Some(daemon::request_envelope::Request::DiagnosticsQuick(_))
        ));
        assert!(matches!(
            requests[2].request,
            Some(daemon::request_envelope::Request::SupportBundle(_))
        ));
    }

    #[test]
    fn diagnostics_quick_nested_errors_follow_negotiated_minor() {
        let response = daemon::DiagnosticsQuickResponse {
            schema_version: 1,
            overall_status: daemon::HealthStatus::Degraded as i32,
            results: vec![daemon::DiagnosticResult {
                check: daemon::DiagnosticCheck::CatalogQuickCheck as i32,
                outcome: daemon::DiagnosticOutcome::Failed as i32,
                duration_ms: 1,
                error: Some(common::PublicError {
                    code: common::ErrorCode::ResourceExhausted as i32,
                    message: "repository capacity is exhausted".to_owned(),
                    retryable: false,
                    retry_after_ms: None,
                    repository: None,
                    operation: None,
                    generation: None,
                    details: Default::default(),
                    next_actions: vec![
                        common::NextAction {
                            kind: common::next_action::Kind::UpdateConfiguration as i32,
                            field: None,
                            configuration_key: Some("storage.maximum_repositories".to_owned()),
                        },
                        common::NextAction {
                            kind: common::next_action::Kind::DeleteRepository as i32,
                            field: None,
                            configuration_key: None,
                        },
                    ],
                }),
            }],
        };

        assert!(matches!(
            parse_diagnostics_quick_for_minor(response.clone(), 14),
            Err(ClientError::InvalidPublicError)
        ));
        let decoded = parse_diagnostics_quick_for_minor(response, 15)
            .expect("minor fifteen accepts canonical capacity actions");
        let error = decoded
            .catalog
            .error
            .expect("failed catalog diagnostic retains its public error");
        assert_eq!(
            error.next_actions(),
            &[
                NextAction::UpdateConfiguration {
                    key: SafeLabel::parse("storage.maximum_repositories")
                        .expect("configuration key is valid"),
                },
                NextAction::DeleteRepository,
            ]
        );
    }

    #[tokio::test]
    async fn analytical_request_options_transport_budget_and_preserve_legacy_absence() {
        let (_temporary, endpoint) = async_test_endpoint("analytical-request-options");
        let listener = LocalListener::bind(endpoint.clone()).expect("listener binds");
        let instance_nonce = [12; 16];
        let client = Client::new(endpoint, instance_nonce, [13; 16]);
        let timeout =
            RequestTimeout::new(Duration::from_secs(5)).expect("request timeout validates");
        let budget =
            EffectiveBudget::new(valid_effective_budget_limits()).expect("budget validates");
        let options = RequestOptions::new()
            .with_timeout(timeout)
            .with_effective_budget(budget);
        let symbol = SymbolId::from_bytes([5; 20]);
        let source = test_source(4, 0, 3);

        let server = tokio::spawn(serve_scripted_responses(
            listener,
            instance_nonce,
            vec![
                daemon::response_envelope::Response::CodeLocate(wire_code_locate(symbol, &source)),
                daemon::response_envelope::Response::SourceRead(wire_source_read(&source)),
                daemon::response_envelope::Response::SymbolExplain(wire_symbol_explain(
                    symbol, &source,
                )),
            ],
        ));

        client
            .code_locate_async_with_options(
                test_repository(),
                GenerationSelector::Active,
                "answer",
                LocateMode::Exact,
                1,
                0,
                options,
            )
            .await
            .expect("code locate with options succeeds");
        client
            .source_read_async_with_options(
                test_repository(),
                GenerationSelector::Active,
                std::slice::from_ref(&source),
                options,
            )
            .await
            .expect("source read with options succeeds");
        client
            .symbol_explain_async(
                test_repository(),
                GenerationSelector::Active,
                &[symbol],
                timeout,
            )
            .await
            .expect("legacy symbol explain succeeds");

        let requests = server.await.expect("server task joins");
        let expected = effective_budget_to_wire(Some(budget), Some(timeout.duration()))
            .expect("budget encodes")
            .expect("budget is present");
        assert_eq!(requests[0].effective_budget.as_ref(), Some(&expected));
        assert_eq!(requests[1].effective_budget.as_ref(), Some(&expected));
        assert_eq!(requests[2].effective_budget, None);
        assert!(matches!(
            requests[0].request.as_ref(),
            Some(daemon::request_envelope::Request::CodeLocate(_))
        ));
        assert!(matches!(
            requests[1].request.as_ref(),
            Some(daemon::request_envelope::Request::SourceRead(_))
        ));
        assert!(matches!(
            requests[2].request.as_ref(),
            Some(daemon::request_envelope::Request::SymbolExplain(_))
        ));
    }

    #[tokio::test]
    async fn async_request_completes_after_the_server_releases_its_connection() {
        let (_temporary, endpoint) = async_test_endpoint("peer-release");
        let listener = AsyncLocalListener::bind(endpoint.clone()).expect("listener binds");
        let instance_nonce = [14; 16];
        let client = Client::new(endpoint, instance_nonce, [15; 16]);
        let timeout =
            RequestTimeout::new(Duration::from_secs(5)).expect("request timeout validates");
        let (response_sender, response_receiver) = tokio::sync::oneshot::channel();
        let (release_sender, release_receiver) = tokio::sync::oneshot::channel();

        let server = tokio::spawn(async move {
            let (mut stream, request) = receive_async_request(&listener, instance_nonce).await;
            write_response_async(
                FrameCodec::default(),
                &mut stream,
                &daemon::ResponseEnvelope {
                    request_id: request.request_id,
                    response: Some(daemon::response_envelope::Response::CodeLocate(
                        wire_code_locate(SymbolId::from_bytes([16; 20]), &test_source(1, 0, 1)),
                    )),
                },
            )
            .await
            .expect("server response writes");
            response_sender
                .send(())
                .expect("response observation is delivered");
            release_receiver
                .await
                .expect("server release signal is delivered");
        });

        let request = tokio::spawn(async move {
            client
                .code_locate_async(
                    test_repository(),
                    GenerationSelector::Active,
                    "answer",
                    LocateMode::Exact,
                    1,
                    0,
                    timeout,
                )
                .await
        });
        response_receiver
            .await
            .expect("server response observation is received");
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            !request.is_finished(),
            "client returned before the server released its connection"
        );

        release_sender
            .send(())
            .expect("server release signal is sent");
        request
            .await
            .expect("client task joins")
            .expect("request succeeds");
        server.await.expect("server task joins");
    }

    #[tokio::test]
    async fn async_request_and_operation_correlation_fail_closed() {
        let (_temporary, endpoint) = async_test_endpoint("correlation");
        let listener = AsyncLocalListener::bind(endpoint.clone()).expect("listener binds");
        let instance_nonce = [3; 16];
        let client = Client::new(endpoint, instance_nonce, [4; 16]);
        let operation = OperationId::from_bytes([5; 16]);
        let foreign_operation = OperationId::from_bytes([6; 16]);
        let timeout =
            RequestTimeout::new(Duration::from_secs(5)).expect("request timeout validates");

        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            let (mut stream, first) = receive_async_request(&listener, instance_nonce).await;
            write_response_async(
                FrameCodec::default(),
                &mut stream,
                &daemon::ResponseEnvelope {
                    request_id: first.request_id + 1,
                    response: Some(daemon::response_envelope::Response::RepositoryIndex(
                        wire_repository_index(operation),
                    )),
                },
            )
            .await
            .expect("mismatched response writes");
            drop(stream);
            requests.push(first);

            let (mut stream, second) = receive_async_request(&listener, instance_nonce).await;
            write_response_async(
                FrameCodec::default(),
                &mut stream,
                &daemon::ResponseEnvelope {
                    request_id: second.request_id,
                    response: Some(daemon::response_envelope::Response::RepositoryIndex(
                        wire_repository_index(foreign_operation),
                    )),
                },
            )
            .await
            .expect("foreign operation response writes");
            requests.push(second);
            requests
        });

        assert!(matches!(
            client
                .repository_index_async("C:/fixture", operation, true, timeout)
                .await,
            Err(ClientError::MismatchedRequestId)
        ));
        assert!(matches!(
            client
                .repository_index_async("C:/fixture", operation, true, timeout)
                .await,
            Err(ClientError::InvalidResponseCorrelation)
        ));

        let requests = server.await.expect("server task joins");
        assert_eq!(requests[0].request_id, 1);
        assert_eq!(requests[1].request_id, 2);
        assert!(requests.iter().all(|request| matches!(
            request.request.as_ref(),
            Some(daemon::request_envelope::Request::RepositoryIndex(index))
                if index.operation == Some(operation_to_wire(operation))
        )));
    }

    #[tokio::test]
    async fn dropping_async_request_closes_the_unsplit_peer_stream() {
        let (_temporary, endpoint) = async_test_endpoint("drop");
        let listener = AsyncLocalListener::bind(endpoint.clone()).expect("listener binds");
        let instance_nonce = [10; 16];
        let client = Client::new(endpoint, instance_nonce, [11; 16]);
        let timeout =
            RequestTimeout::new(Duration::from_secs(30)).expect("request timeout validates");
        let (received_sender, received_receiver) = tokio::sync::oneshot::channel();

        let server = tokio::spawn(async move {
            let (mut stream, request) = receive_async_request(&listener, instance_nonce).await;
            received_sender
                .send(request)
                .expect("client request observation is delivered");
            let mut unexpected = [0_u8; 1];
            match stream.read(&mut unexpected).await {
                Ok(0) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::NotConnected
                            | io::ErrorKind::UnexpectedEof
                    ) => {}
                Ok(_) => panic!("client sent bytes after its one request"),
                Err(error) => panic!("peer close returned unexpected error: {error}"),
            }
        });

        let request = tokio::spawn(async move {
            client
                .code_locate_async(
                    test_repository(),
                    GenerationSelector::Active,
                    "answer",
                    LocateMode::Exact,
                    1,
                    0,
                    timeout,
                )
                .await
        });
        let observed = received_receiver
            .await
            .expect("server observes the complete request");
        assert_eq!(observed.request_id, 1);
        request.abort();
        assert!(
            request
                .await
                .expect_err("request task is cancelled")
                .is_cancelled()
        );
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("peer close observation stays bounded")
            .expect("server observes peer close");
    }

    fn spawn_cleanup_child(root: &std::path::Path) -> (CoordinatedDaemonProcess, RuntimePaths) {
        let child_paths = RuntimePaths::new(root.join("state"), root.join("runtime"))
            .expect("child runtime paths are valid");
        let marker = root.join("ready");
        let executable = std::env::current_exe().expect("test executable resolves");
        // A concurrent Unix socket bind can leave the child with an inherited umask of 0177.
        #[cfg(unix)]
        let command = ProcessCommand::new("/bin/sh")
            .arg("-c")
            .arg("umask 077; exec \"$@\"")
            .arg("rootlight-cleanup-child")
            .arg(executable);
        #[cfg(not(unix))]
        let command = ProcessCommand::new(executable);
        let command = command
            .arg("--exact")
            .arg("tests::coordinated_startup_cleanup_child")
            .arg("--nocapture")
            .env(STARTUP_CHILD_ROOT_ENV, root)
            .stdin(StdioMode::Null)
            .stdout(StdioMode::Null)
            .stderr(StdioMode::Piped);
        let mut child = spawn_coordinated_process(command, false).expect("cleanup child starts");
        let mut stderr = child
            .child
            .take_stderr()
            .expect("cleanup child stderr is piped");
        let diagnostic_reader = std::thread::spawn(move || {
            let mut diagnostic = Vec::new();
            // Drain the pipe so a setup panic cannot block before its exit is observed.
            let result = stderr
                .by_ref()
                .take(64 * 1024)
                .read_to_end(&mut diagnostic)
                .and_then(|_| io::copy(&mut stderr, &mut io::sink()).map(|_| ()));
            (result, diagnostic)
        });
        let marker_deadline = Instant::now()
            .checked_add(Duration::from_secs(5))
            .expect("marker deadline is representable");
        while !marker.is_file() {
            let status = child.try_wait().expect("cleanup child status reads");
            if let Some(status) = status {
                let (result, bytes) = diagnostic_reader
                    .join()
                    .expect("cleanup child stderr reader joins after exit");
                panic!(
                    "cleanup child exited before acquiring its proof lock: {status}; stderr read: {result:?}; stderr (first 65536 bytes): {}",
                    String::from_utf8_lossy(&bytes),
                );
            }
            assert!(
                Instant::now() < marker_deadline,
                "cleanup child did not acquire its proof lock"
            );
            std::thread::sleep(START_POLL_INTERVAL);
        }
        (child, child_paths)
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_child_normalizes_a_restrictive_inherited_umask() {
        use std::os::unix::fs::PermissionsExt as _;

        const REENTRY_ROOT: &str = "ROOTLIGHT_TEST_CLEANUP_UMASK_ROOT";
        if let Some(root) = std::env::var_os(REENTRY_ROOT) {
            let child_root = std::path::PathBuf::from(root).join("child");
            let (_child, _) = spawn_cleanup_child(&child_root);
            let permissions = std::fs::metadata(child_root)
                .expect("cleanup child root exists")
                .permissions();
            assert_eq!(permissions.mode() & 0o777, 0o700);
            return;
        }

        let temporary = tempfile::tempdir().expect("temporary directory is available");
        std::fs::set_permissions(temporary.path(), std::fs::Permissions::from_mode(0o700))
            .expect("the temporary parent is private and searchable");
        let output = std::process::Command::new("/bin/sh")
            .args(["-c", "umask 177; exec \"$@\"", "rootlight-test-umask"])
            .arg(std::env::current_exe().expect("test executable resolves"))
            .args([
                "--exact",
                "tests::cleanup_child_normalizes_a_restrictive_inherited_umask",
            ])
            .env(REENTRY_ROOT, temporary.path())
            .output()
            .expect("the fixture runs with a restrictive inherited umask");
        assert!(
            output.status.success(),
            "cleanup fixture did not start under a restrictive umask: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    #[test]
    fn cleanup_child_failure_reports_status_and_setup_error() {
        let temporary = tempfile::tempdir().expect("temporary directory is available");
        let blocked = temporary.path().join("blocked");
        std::fs::write(&blocked, b"not a directory").expect("blocking file writes");
        let failure = std::panic::catch_unwind(|| spawn_cleanup_child(&blocked))
            .expect_err("child directory setup must fail");
        let diagnostic = failure
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| failure.downcast_ref::<&str>().copied())
            .expect("setup failure has a panic diagnostic");
        assert!(diagnostic.contains("cleanup child exited before acquiring its proof lock:"));
        assert!(diagnostic.contains("stderr (first 65536 bytes): "));
        assert!(diagnostic.contains("cleanup child runtime paths are private"));
    }

    #[test]
    fn launch_lock_remains_exclusive_until_startup_authority_releases_it() {
        let temporary = tempfile::tempdir().expect("temporary directory is available");
        let paths = RuntimePaths::new(
            temporary.path().join("state"),
            temporary.path().join("runtime"),
        )
        .expect("runtime paths are valid");
        paths.prepare_owner().expect("runtime paths are private");
        let launch = paths
            .acquire_launch_lock()
            .expect("launch lock is acquired");

        assert!(matches!(
            paths.acquire_launch_lock(),
            Err(rootlight_runtime::RuntimeError::LaunchBusy)
        ));
        drop(launch);
        paths
            .acquire_launch_lock()
            .expect("launch lock is released after startup authority ends");
    }

    #[test]
    fn coordinated_startup_retains_authority_and_reaps_failed_child() {
        let temporary = tempfile::tempdir().expect("temporary directory is available");
        let paths = RuntimePaths::new(
            temporary.path().join("owner-state"),
            temporary.path().join("owner-runtime"),
        )
        .expect("runtime paths are valid");
        paths.prepare_owner().expect("runtime paths are private");
        let authority = paths
            .acquire_launch_lock()
            .expect("startup authority is acquired");

        let (child, child_paths) = spawn_cleanup_child(&temporary.path().join("child"));

        let startup = CoordinatedStartup {
            authority: Some(authority),
            ownership: StartupOwnership::Detached,
            child: Some(child),
            deadlines: StartupDeadlines {
                initial: Instant::now()
                    .checked_add(Duration::from_millis(250))
                    .expect("startup deadline is representable"),
                recovery: None,
            },
        };
        let contender_paths = paths.clone();
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(0);
        let waiter = std::thread::spawn(move || {
            started_tx
                .send(())
                .expect("startup wait observation begins");
            wait_for_ready_daemon(
                &contender_paths,
                [91; 16],
                startup,
                StartupReadiness::RequireReady,
            )
        });
        started_rx
            .recv()
            .expect("startup wait observation is synchronized");
        assert!(matches!(
            paths.acquire_launch_lock(),
            Err(rootlight_runtime::RuntimeError::LaunchBusy)
        ));
        assert!(matches!(
            waiter
                .join()
                .expect("startup wait thread joins")
                .expect_err("missing discovery must time out"),
            ClientError::DaemonStartTimedOut
        ));

        paths
            .acquire_launch_lock()
            .expect("startup authority releases after bounded cleanup");
        child_paths
            .acquire_launch_lock()
            .expect("terminated child releases its proof lock");
    }

    #[test]
    fn coordinated_startup_drop_reaps_exact_child_during_unwind() {
        let temporary = tempfile::tempdir().expect("temporary directory is available");
        let paths = RuntimePaths::new(
            temporary.path().join("owner-state"),
            temporary.path().join("owner-runtime"),
        )
        .expect("runtime paths are valid");
        paths.prepare_owner().expect("runtime paths are private");
        let authority = paths
            .acquire_launch_lock()
            .expect("startup authority is acquired");
        let (child, child_paths) = spawn_cleanup_child(&temporary.path().join("child-unwind"));
        let child_id = child.id();
        let mut startup = CoordinatedStartup {
            authority: Some(authority),
            ownership: StartupOwnership::Detached,
            child: Some(child),
            deadlines: StartupDeadlines::new(Instant::now()).unwrap(),
        };
        assert!(
            startup
                .matches_running(ReadyDaemonIdentity {
                    pid: child_id,
                    instance_nonce: [4; 16],
                })
                .expect("exact child remains observable")
        );
        assert!(
            !startup
                .matches_running(ReadyDaemonIdentity {
                    pid: child_id.saturating_add(1),
                    instance_nonce: [4; 16],
                })
                .expect("foreign identity is rejected")
        );

        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _startup = startup;
            panic!("exercise startup unwind cleanup");
        }));
        assert!(unwind.is_err());
        paths
            .acquire_launch_lock()
            .expect("startup authority releases after exact child cleanup");
        child_paths
            .acquire_launch_lock()
            .expect("unwind cleanup reaps the exact child");
    }

    #[test]
    fn coordinated_startup_never_matches_an_exited_child() {
        let temporary = tempfile::tempdir().expect("temporary directory is available");
        let paths = RuntimePaths::new(
            temporary.path().join("owner-state"),
            temporary.path().join("owner-runtime"),
        )
        .expect("runtime paths are valid");
        paths.prepare_owner().expect("runtime paths are private");
        let authority = paths
            .acquire_launch_lock()
            .expect("startup authority is acquired");
        let (mut child, child_paths) = spawn_cleanup_child(&temporary.path().join("child-exited"));
        let child_id = child.id();
        child.terminate().expect("cleanup child can be terminated");
        let exit_deadline = Instant::now()
            .checked_add(START_CHILD_STOP_TIMEOUT)
            .expect("cleanup child deadline is representable");
        loop {
            if child
                .try_wait()
                .expect("cleanup child status reads")
                .is_some()
            {
                break;
            }
            assert!(
                Instant::now() < exit_deadline,
                "cleanup child did not exit after termination"
            );
            std::thread::sleep(START_POLL_INTERVAL);
        }
        let mut startup = CoordinatedStartup {
            authority: Some(authority),
            ownership: StartupOwnership::Detached,
            child: Some(child),
            deadlines: StartupDeadlines::new(Instant::now()).unwrap(),
        };

        assert!(
            !startup
                .matches_running(ReadyDaemonIdentity {
                    pid: child_id,
                    instance_nonce: [5; 16],
                })
                .expect("exited child status remains observable")
        );
        assert!(startup.child.is_none());
        child_paths
            .acquire_launch_lock()
            .expect("exited child released its proof lock");
    }

    #[derive(Debug)]
    struct FakeStartupProcess {
        exited: bool,
        terminate_failures: usize,
        status_failures: usize,
        exit_after_terminate: bool,
        terminate_calls: Arc<AtomicUsize>,
        dropped: Arc<AtomicBool>,
    }

    impl Drop for FakeStartupProcess {
        fn drop(&mut self) {
            self.dropped.store(true, AtomicOrdering::SeqCst);
        }
    }

    impl StartupProcess for FakeStartupProcess {
        fn try_exited(&mut self) -> io::Result<bool> {
            if self.status_failures > 0 {
                self.status_failures = self.status_failures.saturating_sub(1);
                return Err(io::Error::other("injected status failure"));
            }
            Ok(self.exited)
        }

        fn terminate(&mut self) -> io::Result<()> {
            self.terminate_calls.fetch_add(1, AtomicOrdering::SeqCst);
            if self.terminate_failures > 0 {
                self.terminate_failures = self.terminate_failures.saturating_sub(1);
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "injected terminate failure",
                ));
            }
            if self.exit_after_terminate {
                self.exited = true;
            }
            Ok(())
        }
    }

    #[test]
    fn startup_cleanup_surfaces_kill_failure_and_timeout() {
        let mut kill_failure = FakeStartupProcess {
            exited: false,
            terminate_failures: 1,
            status_failures: 0,
            exit_after_terminate: false,
            terminate_calls: Arc::new(AtomicUsize::new(0)),
            dropped: Arc::new(AtomicBool::new(false)),
        };
        assert!(matches!(
            terminate_startup_process_until(&mut kill_failure, || false),
            Err(ClientError::LaunchIo(error))
                if error.kind() == io::ErrorKind::PermissionDenied
        ));

        let mut timeout = FakeStartupProcess {
            exited: false,
            terminate_failures: 0,
            status_failures: 0,
            exit_after_terminate: false,
            terminate_calls: Arc::new(AtomicUsize::new(0)),
            dropped: Arc::new(AtomicBool::new(false)),
        };
        assert!(matches!(
            terminate_startup_process_until(&mut timeout, || true),
            Err(ClientError::DaemonLaunchCleanupTimedOut)
        ));
    }

    #[test]
    fn coordinated_deadlines_match_clean_start_and_recovery_contracts() {
        let expected_initial = Duration::from_secs(30);
        assert_eq!(COORDINATED_INITIAL_START_TIMEOUT, expected_initial);
        assert_eq!(
            STARTUP_ACTIVE_GENERATION_RESTORE_TIMEOUT,
            Duration::from_secs(60 * 60)
        );
        assert_eq!(START_RECOVERY_POLL_INTERVAL, Duration::from_secs(1));
        assert_eq!(COORDINATED_SHUTDOWN_TIMEOUT, Duration::from_secs(30));
    }

    #[test]
    fn startup_contention_backoff_preserves_owner_polling_and_deadlines() {
        let started = Instant::now();
        let deadlines = StartupDeadlines::new(started).unwrap();
        let mut interval = START_POLL_INTERVAL;
        for expected_ms in [25, 50, 100, 200, 400, 800, 1_000, 1_000] {
            assert_eq!(interval, Duration::from_millis(expected_ms));
            interval = next_startup_contention_interval(interval);
        }
        assert_eq!(deadlines.poll_interval(), START_POLL_INTERVAL);
        assert_eq!(deadlines.initial, initial_start_deadline(started).unwrap());
        assert!(deadlines.recovery.is_none());
        assert_eq!(
            next_startup_contention_interval(Duration::MAX),
            START_RECOVERY_POLL_INTERVAL
        );
    }

    #[test]
    fn startup_probe_prefers_authenticated_readiness_over_elapsed_deadline() {
        let now = Instant::now();
        let deadlines = StartupDeadlines {
            initial: now,
            recovery: None,
        };
        let ready = ReadyDaemon {
            client: Client::new(test_endpoint("coordinated-ready"), [7; 16], [8; 16]),
            identity: ReadyDaemonIdentity {
                pid: 42,
                instance_nonce: [8; 16],
            },
        };

        assert!(matches!(
            classify_startup_probe(
                Ok(ProbeOutcome::Ready(ready)),
                false,
                now.checked_add(Duration::from_secs(1))
                    .expect("probe time is representable"),
                deadlines,
                StartupReadiness::RequireReady,
            )
            .expect("ready probe remains valid"),
            StartupProbeAction::Ready(_)
        ));
    }

    #[test]
    fn release_cold_start_can_finish_after_the_responsiveness_slo() {
        let started_at = Instant::now();
        let deadlines =
            StartupDeadlines::with_initial_timeout(started_at, COORDINATED_RELEASE_START_TIMEOUT)
                .expect("release startup deadline is representable");
        assert!(matches!(
            classify_startup_probe(
                Ok(ProbeOutcome::Unavailable),
                true,
                started_at + Duration::from_secs(4),
                deadlines,
                StartupReadiness::RequireReady,
            )
            .expect("a child still initializing before its announcement remains observable"),
            StartupProbeAction::Continue
        ));
        let ready = ReadyDaemon {
            client: Client::new(test_endpoint("release-cold-ready"), [7; 16], [8; 16]),
            identity: ReadyDaemonIdentity {
                pid: 42,
                instance_nonce: [8; 16],
            },
        };
        let action = classify_startup_probe(
            Ok(ProbeOutcome::Ready(ready)),
            false,
            started_at + Duration::from_secs(5),
            deadlines,
            StartupReadiness::RequireReady,
        )
        .expect("authenticated readiness after the announcement remains valid");
        let StartupProbeAction::Ready(ready) = action else {
            panic!("the initialized daemon is admitted");
        };
        assert_eq!(ready.identity.pid, 42);
        assert_eq!(ready.identity.instance_nonce, [8; 16]);
    }

    #[test]
    fn release_cold_start_still_refuses_an_unavailable_child_at_thirty_seconds() {
        let started_at = Instant::now();
        let deadlines =
            StartupDeadlines::with_initial_timeout(started_at, COORDINATED_RELEASE_START_TIMEOUT)
                .expect("release startup deadline is representable");
        assert_eq!(deadlines.initial - started_at, Duration::from_secs(30));
        for pending_announcement in [false, true] {
            assert!(matches!(
                classify_startup_probe(
                    Ok(ProbeOutcome::Unavailable),
                    pending_announcement,
                    started_at + Duration::from_millis(29_999),
                    deadlines,
                    StartupReadiness::RequireReady,
                )
                .expect("the cold-start allowance has not expired"),
                StartupProbeAction::Continue
            ));
            assert!(matches!(
                classify_startup_probe(
                    Ok(ProbeOutcome::Unavailable),
                    pending_announcement,
                    started_at + Duration::from_secs(30),
                    deadlines,
                    StartupReadiness::RequireReady,
                )
                .expect("the cold-start deadline remains enforced"),
                StartupProbeAction::TimedOut
            ));
        }
    }

    #[test]
    fn authenticated_recovery_probe_remains_bounded() {
        let started_at = Instant::now();
        let mut deadlines =
            StartupDeadlines::new(started_at).expect("startup deadline is representable");
        assert!(matches!(
            classify_startup_probe(
                Ok(ProbeOutcome::Unavailable),
                false,
                deadlines.initial,
                deadlines,
                StartupReadiness::RequireReady,
            )
            .expect("unavailable probe reaches the clean-start bound"),
            StartupProbeAction::TimedOut
        ));

        let signal_time = deadlines
            .initial
            .checked_add(Duration::from_millis(1))
            .expect("signal time is representable");
        deadlines
            .authorize_recovery(signal_time)
            .expect("recovery deadline is representable");
        let after_previous_limit = signal_time
            .checked_add(Duration::from_secs(121))
            .expect("probe time is representable");

        assert!(matches!(
            classify_startup_probe(
                Ok(ProbeOutcome::Unavailable),
                false,
                after_previous_limit,
                deadlines,
                StartupReadiness::RequireReady,
            )
            .expect("unavailable probe remains retryable"),
            StartupProbeAction::Continue
        ));
        assert!(matches!(
            classify_startup_probe(
                Ok(ProbeOutcome::Unavailable),
                false,
                deadlines
                    .deadline()
                    .expect("authenticated recovery deadline exists"),
                deadlines,
                StartupReadiness::RequireReady,
            )
            .expect("unavailable probe reaches its final bound"),
            StartupProbeAction::TimedOut
        ));
    }

    fn owned_startup_fixture(
        base: &std::path::Path,
    ) -> (CoordinatedStartup, RuntimePaths, RuntimePaths) {
        let paths = RuntimePaths::new(base.join("owner-state"), base.join("owner-runtime"))
            .expect("runtime paths are valid");
        paths.prepare_owner().expect("runtime paths are private");
        let authority = paths
            .acquire_launch_lock()
            .expect("startup authority is acquired");
        let (child, child_paths) = spawn_cleanup_child(&base.join("child"));
        let startup =
            CoordinatedStartup::from_spawned_child(authority, StartupOwnership::Detached, child)
                .expect("owned child receives a fresh startup window");
        (startup, paths, child_paths)
    }

    #[test]
    fn owned_child_recovery_probe_cannot_bypass_its_pending_announcement() {
        let temporary = tempfile::tempdir().unwrap();
        let (mut startup, paths, child_paths) = owned_startup_fixture(temporary.path());
        let (signal, receiver) = mpsc::sync_channel(1);
        let child = startup.child.as_mut().unwrap();
        let pid = child.id();
        child.startup_signal = Some(receiver);
        let after_initial = startup.deadlines.initial + Duration::from_secs(1);
        let recovering = || {
            Ok(ProbeOutcome::Recovering(ReadyDaemon {
                client: Client::new(test_endpoint("pending-owned-recovery"), [13; 16], [14; 16]),
                identity: ReadyDaemonIdentity {
                    pid,
                    instance_nonce: [13; 16],
                },
            }))
        };
        assert!(matches!(
            startup
                .poll_readiness(recovering, StartupReadiness::RequireReady, || after_initial)
                .unwrap(),
            StartupProbeAction::TimedOut
        ));
        assert!(startup.deadlines.recovery.is_none());
        signal
            .send(Ok(CoordinatedStartupSignal::NoRecovery))
            .unwrap();
        assert!(matches!(
            startup
                .poll_readiness(recovering, StartupReadiness::RequireReady, || after_initial)
                .unwrap(),
            StartupProbeAction::TimedOut
        ));
        assert!(startup.deadlines.recovery.is_none());
        drop(startup);
        paths
            .acquire_launch_lock()
            .expect("startup authority releases");
        child_paths
            .acquire_launch_lock()
            .expect("exact child is reaped");
    }

    #[test]
    fn announced_owned_restore_wait_has_no_elapsed_ceiling() {
        let temporary = tempfile::tempdir().unwrap();
        let (mut startup, paths, child_paths) = owned_startup_fixture(temporary.path());
        let (signal, receiver) = mpsc::sync_channel(1);
        startup.child.as_mut().unwrap().startup_signal = Some(receiver);
        signal
            .send(Ok(CoordinatedStartupSignal::ActiveGenerationRestore))
            .unwrap();
        let after_old_limit = startup.deadlines.initial + Duration::from_secs(3 * 60 * 60);
        for observed in [
            after_old_limit,
            after_old_limit + Duration::from_secs(24 * 60 * 60),
        ] {
            assert!(!startup.child_exited().unwrap());
            assert!(matches!(
                startup
                    .poll_readiness(
                        || Ok(ProbeOutcome::Unavailable),
                        StartupReadiness::RequireReady,
                        || observed
                    )
                    .unwrap(),
                StartupProbeAction::Continue
            ));
            assert_eq!(startup.deadlines.deadline(), None);
            assert_eq!(
                startup.deadlines.poll_interval(),
                START_RECOVERY_POLL_INTERVAL
            );
        }
        drop(startup);
        paths
            .acquire_launch_lock()
            .expect("startup authority releases");
        child_paths
            .acquire_launch_lock()
            .expect("exact child is reaped");
    }

    #[test]
    fn newly_spawned_owned_child_does_not_inherit_contender_recovery() {
        let previous_start = Instant::now()
            .checked_sub(Duration::from_secs(3 * 60 * 60))
            .unwrap();
        let mut contender = StartupDeadlines::new(previous_start).unwrap();
        contender.authorize_recovery(Instant::now()).unwrap();
        assert!(!contender.expired(Instant::now()));
        let temporary = tempfile::tempdir().unwrap();
        let (mut startup, paths, child_paths) = owned_startup_fixture(temporary.path());
        assert!(startup.deadlines.initial > contender.initial);
        assert!(startup.deadlines.initial < contender.deadline().unwrap());
        assert!(startup.deadlines.recovery.is_none());
        let after_initial = startup.deadlines.initial + Duration::from_secs(1);
        assert!(matches!(
            startup
                .poll_readiness(
                    || Ok(ProbeOutcome::Unavailable),
                    StartupReadiness::RequireReady,
                    || after_initial
                )
                .unwrap(),
            StartupProbeAction::TimedOut
        ));
        drop(startup);
        paths
            .acquire_launch_lock()
            .expect("startup authority releases");
        child_paths
            .acquire_launch_lock()
            .expect("exact child is reaped");
    }

    #[test]
    fn ready_probe_with_pending_signal_stays_bounded() {
        let now = Instant::now();
        let deadlines = StartupDeadlines::new(now).expect("startup deadline is representable");
        let ready = || ReadyDaemon {
            client: Client::new(test_endpoint("pending-signal"), [9; 16], [10; 16]),
            identity: ReadyDaemonIdentity {
                pid: 43,
                instance_nonce: [10; 16],
            },
        };

        assert!(matches!(
            classify_startup_probe(
                Ok(ProbeOutcome::Ready(ready())),
                true,
                now,
                deadlines,
                StartupReadiness::RequireReady,
            )
            .expect("pending signal waits before the deadline"),
            StartupProbeAction::Continue
        ));
        assert!(matches!(
            classify_startup_probe(
                Ok(ProbeOutcome::Ready(ready())),
                true,
                deadlines.initial,
                deadlines,
                StartupReadiness::RequireReady,
            )
            .expect("pending signal reaches the clean-start deadline"),
            StartupProbeAction::TimedOut
        ));
    }

    #[test]
    fn recovery_observer_waits_for_startup_signal_then_accepts_recovering_daemon() {
        let now = Instant::now();
        let deadlines = StartupDeadlines::new(now).expect("startup deadline is representable");
        let recovering = || ReadyDaemon {
            client: Client::new(test_endpoint("recovering-observer"), [11; 16], [12; 16]),
            identity: ReadyDaemonIdentity {
                pid: 44,
                instance_nonce: [11; 16],
            },
        };

        assert!(matches!(
            classify_startup_probe(
                Ok(ProbeOutcome::Recovering(recovering())),
                true,
                now,
                deadlines,
                StartupReadiness::AllowRecovering,
            )
            .expect("pending startup signal remains authoritative"),
            StartupProbeAction::Continue
        ));
        assert!(matches!(
            classify_startup_probe(
                Ok(ProbeOutcome::Recovering(recovering())),
                false,
                now,
                deadlines,
                StartupReadiness::AllowRecovering,
            )
            .expect("authenticated recovery endpoint is observable"),
            StartupProbeAction::Ready(_)
        ));
        assert!(matches!(
            classify_startup_probe(
                Ok(ProbeOutcome::Recovering(recovering())),
                false,
                now,
                deadlines,
                StartupReadiness::RequireReady,
            )
            .expect("ordinary callers retain the readiness barrier"),
            StartupProbeAction::Continue
        ));
    }

    #[test]
    fn fresh_startup_attempt_never_inherits_contender_deadline() {
        let coordination_started = Instant::now();
        let coordination_deadline =
            initial_start_deadline(coordination_started).expect("coordination deadline exists");
        let child_started = coordination_deadline
            .checked_add(Duration::from_secs(1))
            .expect("child start time is representable");
        let child_deadlines =
            StartupDeadlines::new(child_started).expect("child deadline is representable");

        assert!(child_deadlines.initial > coordination_deadline);
        assert!(!child_deadlines.expired(child_started));
    }

    #[test]
    fn coordinated_startup_signal_rejects_missing_or_unknown_states() {
        assert_eq!(
            read_coordinated_startup_signal(&mut Cursor::new([
                CoordinatedStartupSignal::NoRecovery.to_byte()
            ]))
            .expect("no-recovery signal decodes"),
            CoordinatedStartupSignal::NoRecovery
        );
        assert_eq!(
            read_coordinated_startup_signal(&mut Cursor::new([
                CoordinatedStartupSignal::ActiveGenerationRestore.to_byte()
            ]))
            .expect("recovery signal decodes"),
            CoordinatedStartupSignal::ActiveGenerationRestore
        );
        assert_eq!(
            read_coordinated_startup_signal(&mut Cursor::new(*b"?"))
                .expect_err("unknown signal fails closed")
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            read_coordinated_startup_signal(&mut Cursor::new([]))
                .expect_err("missing signal fails closed")
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn sandbox_process_failure_remains_a_launch_io_source() {
        let error = launch_process_error(ProcessError::InvalidInput(
            "injected invalid process command".to_owned(),
        ));
        let ClientError::LaunchIo(source) = error else {
            panic!("sandbox process failures stay on the launch IO path");
        };
        assert!(matches!(
            source
                .get_ref()
                .and_then(|cause| cause.downcast_ref::<ProcessError>()),
            Some(ProcessError::InvalidInput(message))
                if message == "injected invalid process command"
        ));
    }

    #[test]
    fn bounded_startup_cleanup_retries_transient_failures() {
        let terminate_calls = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        let process = FakeStartupProcess {
            exited: false,
            terminate_failures: 2,
            status_failures: 0,
            exit_after_terminate: true,
            terminate_calls: Arc::clone(&terminate_calls),
            dropped: Arc::clone(&dropped),
        };
        let mut pauses = 0_usize;

        let outcome = terminate_startup_process_with(process, START_CHILD_CLEANUP_ATTEMPTS, || {
            pauses = pauses.saturating_add(1)
        });

        assert_eq!(outcome, StartupCleanup::Reaped);
        assert_eq!(
            terminate_calls.load(AtomicOrdering::SeqCst),
            START_CHILD_CLEANUP_ATTEMPTS
        );
        assert_eq!(pauses, START_CHILD_CLEANUP_ATTEMPTS.saturating_sub(1));
        assert!(dropped.load(AtomicOrdering::SeqCst));
    }

    #[test]
    fn permanent_cleanup_failure_releases_process_ownership_after_bounded_attempts() {
        let terminate_calls = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        let process = FakeStartupProcess {
            exited: false,
            terminate_failures: usize::MAX,
            status_failures: usize::MAX,
            exit_after_terminate: false,
            terminate_calls: Arc::clone(&terminate_calls),
            dropped: Arc::clone(&dropped),
        };
        let mut pauses = 0_usize;

        let outcome = terminate_startup_process_with(process, START_CHILD_CLEANUP_ATTEMPTS, || {
            pauses = pauses.saturating_add(1)
        });

        assert_eq!(outcome, StartupCleanup::AttemptsExhausted);
        assert_eq!(
            terminate_calls.load(AtomicOrdering::SeqCst),
            START_CHILD_CLEANUP_ATTEMPTS
        );
        assert_eq!(pauses, START_CHILD_CLEANUP_ATTEMPTS.saturating_sub(1));
        assert!(dropped.load(AtomicOrdering::SeqCst));
    }

    #[test]
    fn coordinated_startup_cleanup_child() {
        let Some(root) = std::env::var_os(STARTUP_CHILD_ROOT_ENV) else {
            return;
        };
        let root = std::path::PathBuf::from(root);
        let paths = RuntimePaths::new(root.join("state"), root.join("runtime"))
            .expect("cleanup child runtime paths are valid");
        paths
            .prepare_owner()
            .expect("cleanup child runtime paths are private");
        let _proof = paths
            .acquire_launch_lock()
            .expect("cleanup child proof lock is acquired");
        std::fs::write(root.join("ready"), b"ready").expect("cleanup child marker writes");
        std::thread::sleep(Duration::from_secs(30));
    }

    #[test]
    fn operation_submit_requests_encode_stable_timing_and_ownership() {
        let detached =
            operation_submit_request(OperationId::from_bytes([7; 16]), true, Some(100), None)
                .expect("detached submission request builds");
        assert!(detached.detached);
        assert_eq!(detached.deadline_unix_ms, Some(100));
        assert_eq!(detached.timeout_ms, None);

        let attached = operation_submit_request(
            OperationId::from_bytes([8; 16]),
            false,
            Some(200),
            Some(300),
        )
        .expect("attached submission request builds");
        assert!(!attached.detached);
        assert_eq!(attached.deadline_unix_ms, Some(200));
        assert_eq!(attached.lease_expires_unix_ms, Some(300));

        assert!(matches!(
            operation_submit_request(OperationId::from_bytes([9; 16]), false, None, None),
            Err(ClientError::InvalidOperationTiming)
        ));
    }

    #[test]
    fn client_capabilities_and_request_gate_exclude_lease_renewal() {
        let hello = client_hello([7; 16], [9; 16]);
        assert_eq!(
            hello.capabilities,
            vec![
                "code.locate.v1",
                "diagnostics.quick",
                "health",
                "rootlight.ui.graph_projection.v1",
                "operation.cancel",
                "operation.lifecycle.v1",
                "operation.status",
                "operation.status.incremental-planning.v1",
                "operation.submit",
                "repository.index.clean-rebuild.v1",
                "repository.index.v1",
                "repository.status.logical-snapshot.v1",
                "source.find.v1",
                "code.occurrences.v1",
                "source.editorconfig.v1",
                "source.read.v1",
                "symbol.explain.v1",
                "support.bundle.v1",
                "support.bundle.v2",
                "support.bundle.v3",
                "support.bundle.v4",
                "support.bundle.v5",
                "support.bundle.v6",
                "support.bundle.v7",
                "support.bundle.v8",
            ]
        );
        assert!(
            !hello
                .capabilities
                .iter()
                .any(|capability| capability == "operation.lease.renew")
        );

        let renewal = daemon::request_envelope::Request::OperationLeaseRenew(
            daemon::OperationLeaseRenewRequest {
                operation: Some(operation_to_wire(OperationId::from_bytes([10; 16]))),
                lease_expires_unix_ms: 1,
            },
        );
        for minor in MINIMUM_PROTOCOL_MINOR..=CURRENT_PROTOCOL_MINOR {
            assert!(matches!(
                ensure_request_supported(&renewal, minor),
                Err(ClientError::ProtocolFeatureUnavailable)
            ));
        }

        let graph = daemon::request_envelope::Request::GraphProjectionOpen(
            daemon::GraphProjectionOpenRequest::default(),
        );
        assert!(matches!(
            ensure_request_supported(&graph, 9),
            Err(ClientError::ProtocolFeatureUnavailable)
        ));
        assert!(ensure_request_supported(&graph, 10).is_ok());
        assert!(matches!(
            ensure_request_capability(&graph, &[]),
            Err(ClientError::ProtocolFeatureUnavailable)
        ));
        assert!(
            ensure_request_capability(&graph, &["rootlight.ui.graph_projection.v1".to_owned()])
                .is_ok()
        );

        let rebuild = build_repository_index_request(
            "C:\\bounded",
            OperationId::from_bytes([12; 16]),
            false,
            RepositoryIndexMode::Rebuild,
        )
        .expect("clean rebuild request builds");
        assert!(matches!(
            ensure_request_supported(&rebuild, 15),
            Err(ClientError::ProtocolFeatureUnavailable)
        ));
        assert!(ensure_request_supported(&rebuild, 16).is_ok());
        assert!(matches!(
            ensure_request_capability(&rebuild, &[]),
            Err(ClientError::ProtocolFeatureUnavailable)
        ));
        assert!(
            ensure_request_capability(&rebuild, &["repository.index.clean-rebuild.v1".to_owned()])
                .is_ok()
        );
    }

    #[test]
    fn lease_renewal_client_api_is_a_local_unsupported_stub() {
        let operation = OperationId::from_bytes([11; 16]);
        let client = Client::new(test_endpoint("lease-renewal-stub"), [7; 16], [9; 16]);
        assert!(matches!(
            client.operation_renew_lease(operation, 0),
            Err(ClientError::InvalidOperationLease)
        ));

        let error = client
            .operation_renew_lease(operation, 1)
            .expect_err("nonzero lease renewal remains unsupported");
        let public = error
            .as_public_error()
            .expect("unsupported compatibility stub returns a public error");
        assert_eq!(public.code(), ErrorCode::UnsupportedCapability);
        assert_eq!(public.operation(), Some(operation));
    }

    #[test]
    fn operation_timeout_conversion_is_checked() {
        assert!(operation_deadline(Duration::from_millis(25)).is_ok());
        assert!(matches!(
            operation_deadline(Duration::from_nanos(1)),
            Err(ClientError::InvalidRequestTimeout)
        ));
    }

    #[test]
    fn request_features_follow_the_negotiated_minor() {
        let attached = daemon::request_envelope::Request::OperationSubmit(
            operation_submit_request(OperationId::from_bytes([6; 16]), false, None, Some(100))
                .expect("attached request builds"),
        );
        assert!(matches!(
            ensure_request_supported(&attached, 1),
            Err(ClientError::ProtocolFeatureUnavailable)
        ));
        assert!(ensure_request_supported(&attached, 2).is_ok());

        let status =
            daemon::request_envelope::Request::OperationStatus(daemon::OperationStatusRequest {
                operation: Some(operation_to_wire(OperationId::from_bytes([6; 16]))),
            });
        assert!(ensure_request_supported(&status, 1).is_ok());

        let diagnostics =
            daemon::request_envelope::Request::DiagnosticsQuick(daemon::DiagnosticsQuickRequest {});
        let support =
            daemon::request_envelope::Request::SupportBundle(daemon::SupportBundleRequest {
                repository: None,
            });
        assert!(matches!(
            ensure_request_supported(&diagnostics, 2),
            Err(ClientError::ProtocolFeatureUnavailable)
        ));
        assert!(matches!(
            ensure_request_supported(&support, 2),
            Err(ClientError::ProtocolFeatureUnavailable)
        ));
        assert!(ensure_request_supported(&diagnostics, 3).is_ok());
        assert!(ensure_request_supported(&support, 3).is_ok());
        let scoped_support =
            daemon::request_envelope::Request::SupportBundle(daemon::SupportBundleRequest {
                repository: Some(repository_to_wire(test_repository())),
            });
        assert!(matches!(
            ensure_request_supported(&scoped_support, 7),
            Err(ClientError::ProtocolFeatureUnavailable)
        ));
        assert!(ensure_request_supported(&scoped_support, 8).is_ok());

        let first_slice =
            daemon::request_envelope::Request::CodeLocate(daemon::CodeLocateRequest::default());
        assert!(matches!(
            ensure_request_supported(&first_slice, 4),
            Err(ClientError::ProtocolFeatureUnavailable)
        ));
        assert!(ensure_request_supported(&first_slice, 5).is_ok());
        let language_filtered =
            daemon::request_envelope::Request::CodeLocate(daemon::CodeLocateRequest {
                kind_filter: None,
                languages: vec!["rust".to_owned()],
                ..daemon::CodeLocateRequest::default()
            });
        assert!(matches!(
            ensure_request_supported(&language_filtered, 7),
            Err(ClientError::ProtocolFeatureUnavailable)
        ));
        assert!(ensure_request_supported(&language_filtered, 8).is_ok());
        for capability in [
            "code.locate.v1",
            "repository.index.v1",
            "source.read.v1",
            "symbol.explain.v1",
        ] {
            assert!(CLIENT_CAPABILITIES.contains(&capability));
        }

        let catalog = daemon::request_envelope::Request::RepositoryCatalogPage(
            daemon::RepositoryCatalogPageRequest::default(),
        );
        assert!(matches!(
            ensure_request_supported(&catalog, 5),
            Err(ClientError::ProtocolFeatureUnavailable)
        ));
        assert!(ensure_request_supported(&catalog, 6).is_ok());
        let mutation = build_repository_delete_request(test_repository());
        assert!(matches!(
            ensure_request_supported(&mutation, 10),
            Err(ClientError::ProtocolFeatureUnavailable)
        ));
        assert!(ensure_request_supported(&mutation, 11).is_ok());
    }

    #[test]
    fn editorconfig_requires_its_negotiated_minor_and_capability() {
        let request = daemon::request_envelope::Request::SourceEditorConfig(
            daemon::SourceEditorConfigRequest::default(),
        );
        let capability = rootlight_protocol::SOURCE_EDITORCONFIG_CAPABILITY;
        assert!(CLIENT_CAPABILITIES.contains(&capability));
        assert!(matches!(
            ensure_request_supported(&request, 32),
            Err(ClientError::ProtocolFeatureUnavailable)
        ));
        assert!(ensure_request_supported(&request, 33).is_ok());
        assert!(matches!(
            ensure_request_capability(&request, &["source.read.v1".to_owned()]),
            Err(ClientError::ProtocolFeatureUnavailable)
        ));
        assert!(ensure_request_capability(&request, &[capability.to_owned()]).is_ok());
        let existing =
            daemon::request_envelope::Request::SourceFind(daemon::SourceFindRequest::default());
        assert!(ensure_request_supported(&existing, 32).is_ok());
        assert!(ensure_request_capability(&existing, &["source.find.v1".to_owned()]).is_ok());
    }

    #[test]
    fn repository_catalog_request_normalizes_and_bounds_every_field() {
        let snapshot = RepositoryCatalogSnapshotId::from_bytes([7; 32]);
        let after = repository_catalog_sort_key("Alpha", test_repository());
        let request = RepositoryCatalogPageRequest::new(
            200,
            Some("Straße"),
            Some(&[
                RepositoryCatalogState::RebuildRequired,
                RepositoryCatalogState::Ready,
                RepositoryCatalogState::Ready,
            ]),
            Some(snapshot),
            Some(after.clone()),
        )
        .expect("bounded catalog request validates");
        assert_eq!(request.normalized_query(), Some("strasse"));
        assert_eq!(
            request.states(),
            Some(
                &[
                    RepositoryCatalogState::Ready,
                    RepositoryCatalogState::RebuildRequired,
                ][..]
            )
        );
        assert_eq!(request.snapshot_id(), Some(snapshot));
        assert_eq!(request.after(), Some(&after));
        assert_eq!(request.sort_version(), REPOSITORY_CATALOG_SORT_VERSION);

        let daemon::request_envelope::Request::RepositoryCatalogPage(wire) =
            build_repository_catalog_page_request(&request)
        else {
            panic!("catalog request builds its dedicated wire variant");
        };
        assert_eq!(wire.page_size, 200);
        assert_eq!(wire.normalized_query.as_deref(), Some("strasse"));
        assert_eq!(wire.states, ["ready", "rebuild_required"]);
        assert!(wire.states_present);
        assert_eq!(
            wire.snapshot
                .expect("continuation snapshot is present")
                .value,
            [7; 32]
        );
        assert_eq!(
            wire.after.expect("continuation key is present").value,
            after.as_bytes()
        );
        assert_eq!(wire.sort_version, REPOSITORY_CATALOG_SORT_VERSION);
        let empty_states = RepositoryCatalogPageRequest::new(1, None, Some(&[]), None, None)
            .expect("an explicitly empty state filter validates");
        let daemon::request_envelope::Request::RepositoryCatalogPage(empty_states) =
            build_repository_catalog_page_request(&empty_states)
        else {
            panic!("empty state filter builds the catalog wire variant");
        };
        assert!(empty_states.states_present);
        assert!(empty_states.states.is_empty());

        for page_size in [0, 201] {
            assert!(matches!(
                RepositoryCatalogPageRequest::new(page_size, None, None, None, None),
                Err(ClientError::InvalidRepositoryCatalogRequest)
            ));
        }
        assert!(matches!(
            RepositoryCatalogPageRequest::new(
                1,
                Some(&"x".repeat(MAX_REPOSITORY_CATALOG_QUERY_CHARS + 1)),
                None,
                None,
                None,
            ),
            Err(ClientError::InvalidRepositoryCatalogRequest)
        ));
        assert!(matches!(
            RepositoryCatalogPageRequest::new(1, Some("bad\0query"), None, None, None),
            Err(ClientError::InvalidRepositoryCatalogRequest)
        ));
        assert!(matches!(
            RepositoryCatalogPageRequest::new(1, None, None, None, Some(after)),
            Err(ClientError::InvalidRepositoryCatalogRequest)
        ));
    }

    #[test]
    fn locate_kind_requests_preserve_presence_and_reject_older_daemons() {
        for kinds in [
            None,
            Some(vec![]),
            Some(vec!["file".to_owned(), "function".to_owned()]),
        ] {
            let request = build_code_locate_request_with_kinds(
                test_repository(),
                GenerationSelector::Active,
                "answer",
                LocateMode::Exact,
                &["rust".to_owned()],
                &[],
                kinds.as_deref(),
                1,
                0,
            )
            .unwrap();
            let daemon::request_envelope::Request::CodeLocate(wire) = &request else {
                panic!("locate request");
            };
            assert_eq!(
                wire.kind_filter.as_ref().map(|filter| &filter.kinds),
                kinds.as_ref()
            );
            for minor in 8..18 {
                assert_eq!(
                    ensure_request_supported(&request, minor).is_ok(),
                    kinds.is_none()
                );
            }
            assert!(ensure_request_supported(&request, 18).is_ok());
        }
        assert!(matches!(
            build_code_locate_request_with_kinds(
                test_repository(),
                GenerationSelector::Active,
                "answer",
                LocateMode::Exact,
                &[],
                &[],
                Some(&["Function".to_owned()]),
                1,
                0
            ),
            Err(ClientError::InvalidFirstSliceRequest)
        ));
    }

    #[test]
    fn repository_catalog_sort_key_rejects_malformed_or_noncanonical_bytes() {
        for malformed in [
            Vec::new(),
            vec![0; MIN_REPOSITORY_CATALOG_SORT_KEY_BYTES - 1],
            vec![0; MAX_REPOSITORY_CATALOG_SORT_KEY_BYTES + 1],
            {
                let mut bytes = vec![0; MIN_REPOSITORY_CATALOG_SORT_KEY_BYTES];
                bytes[..2].copy_from_slice(&1_u16.to_le_bytes());
                bytes
            },
            {
                let mut bytes = Vec::from(1_u16.to_le_bytes());
                bytes.push(0xff);
                bytes.extend_from_slice(&[0; 16]);
                bytes
            },
            {
                let name = "Straße";
                let mut bytes = Vec::from(
                    u16::try_from(name.len())
                        .expect("test name length fits")
                        .to_le_bytes(),
                );
                bytes.extend_from_slice(name.as_bytes());
                bytes.extend_from_slice(&[0; 16]);
                bytes
            },
            {
                let name = "private/root";
                let mut bytes = Vec::from(
                    u16::try_from(name.len())
                        .expect("test name length fits")
                        .to_le_bytes(),
                );
                bytes.extend_from_slice(name.as_bytes());
                bytes.extend_from_slice(&[0; 16]);
                bytes
            },
        ] {
            assert!(matches!(
                RepositoryCatalogSortKey::from_bytes(&malformed),
                Err(ClientError::InvalidRepositoryCatalogRequest)
            ));
        }
    }

    #[test]
    fn repository_catalog_mutations_validate_aliases_and_correlate_responses() {
        let repository = test_repository();
        let daemon::request_envelope::Request::RepositoryCatalogMutation(rename) =
            build_repository_rename_request(repository, "Renamed project")
                .expect("valid alias builds")
        else {
            panic!("rename request builds its dedicated wire variant");
        };
        assert_eq!(
            rename.mutation,
            Some(
                daemon::repository_catalog_mutation_request::Mutation::Alias(
                    "Renamed project".to_owned()
                )
            )
        );
        for alias in ["", "bad/name", "bad\\name", "bad\nname"] {
            assert!(matches!(
                build_repository_rename_request(repository, alias),
                Err(ClientError::InvalidRepositoryCatalogRequest)
            ));
        }

        let renamed = daemon::RepositoryCatalogMutationResponse {
            repository: Some(repository_to_wire(repository)),
            alias: Some("Renamed project".to_owned()),
            deleted: false,
        };
        parse_repository_catalog_mutation(
            renamed.clone(),
            repository,
            Some("Renamed project"),
            false,
        )
        .expect("rename response correlates");
        assert!(matches!(
            parse_repository_catalog_mutation(renamed, repository, None, true),
            Err(ClientError::InvalidResponseCorrelation)
        ));

        let deleted = daemon::RepositoryCatalogMutationResponse {
            repository: Some(repository_to_wire(repository)),
            alias: None,
            deleted: true,
        };
        parse_repository_catalog_mutation(deleted, repository, None, true)
            .expect("delete response correlates");
    }

    #[test]
    fn repository_catalog_page_accepts_nullable_authoritative_fields() {
        let request = RepositoryCatalogPageRequest::new(2, None, None, None, None)
            .expect("catalog request validates");
        let empty = parse_repository_catalog_page(
            wire_repository_catalog_page(Vec::new(), [4; 32], None, Some(0)),
            &request,
        )
        .expect("empty catalog page validates");
        assert!(empty.repositories.is_empty());
        assert_eq!(empty.total_count, Some(0));
        assert!(!empty.truncated);

        let repository = RepositoryId::from_bytes([3; 16]);
        let response = wire_repository_catalog_page(
            vec![wire_repository_catalog_entry(repository, "sample", None)],
            [4; 32],
            None,
            Some(1),
        );
        let page =
            parse_repository_catalog_page(response, &request).expect("catalog page validates");
        assert_eq!(
            page.snapshot_id,
            RepositoryCatalogSnapshotId::from_bytes([4; 32])
        );
        assert_eq!(page.total_count, Some(1));
        assert!(!page.truncated);
        assert!(page.next_after.is_none());
        assert_eq!(page.repositories.len(), 1);
        assert_eq!(page.repositories[0].repository_id, repository);
        assert!(page.repositories[0].active_generation.is_none());
        assert!(page.repositories[0].alias.is_none());
        assert_eq!(
            page.repositories[0].root_path.as_deref(),
            Some("C:\\work\\rootlight")
        );
        assert_eq!(page.repositories[0].generation_count, 0);
    }

    #[test]
    fn repository_catalog_page_rejects_uncorrelated_metadata() {
        let request = RepositoryCatalogPageRequest::new(
            1,
            None,
            None,
            Some(RepositoryCatalogSnapshotId::from_bytes([5; 32])),
            None,
        )
        .expect("pinned first-page request validates");
        let repository = RepositoryId::from_bytes([6; 16]);
        let entry = wire_repository_catalog_entry(repository, "sample", Some(test_generation()));
        let next = repository_catalog_sort_key("sample", repository);
        let valid = wire_repository_catalog_page(vec![entry.clone()], [5; 32], Some(next), Some(2));
        parse_repository_catalog_page(valid.clone(), &request)
            .expect("correlated truncated page validates");

        let mut wrong_snapshot = valid.clone();
        wrong_snapshot
            .snapshot
            .as_mut()
            .expect("snapshot is present")
            .value = vec![9; 32];
        let mut missing_key = valid.clone();
        missing_key.next_after = None;
        let mut wrong_sort = valid.clone();
        wrong_sort.sort_version = 2;
        let mut wrong_total = valid.clone();
        wrong_total.total_count = Some(1);
        let mut wrong_key = valid.clone();
        wrong_key.next_after = Some(repository_catalog_sort_key_to_wire(
            &repository_catalog_sort_key("other", repository),
        ));
        let mut unknown_state = valid.clone();
        unknown_state.repositories[0].state = "unknown".to_owned();
        let mut false_generation = valid.clone();
        false_generation.repositories[0].generation_count = 0;
        let mut mismatched_languages = valid.clone();
        mismatched_languages.repositories[0].languages = vec!["python".to_owned()];

        for response in [
            wrong_snapshot,
            missing_key,
            wrong_sort,
            wrong_total,
            wrong_key,
            unknown_state,
            false_generation,
            mismatched_languages,
        ] {
            assert!(matches!(
                parse_repository_catalog_page(response, &request),
                Err(ClientError::InvalidResponseCorrelation)
            ));
        }
    }

    #[test]
    fn first_slice_input_bounds_and_outer_pairing_fail_closed() {
        let client = Client::new(test_endpoint("first-slice-bounds"), [1; 16], [2; 16]);
        let operation = OperationId::from_bytes([8; 16]);
        assert!(matches!(
            client.repository_index("", operation, true),
            Err(ClientError::InvalidFirstSliceRequest)
        ));
        assert!(matches!(
            client.repository_operation_status(
                operation,
                RepositoryOperationAction::Get,
                Some(30_001),
                None,
            ),
            Err(ClientError::InvalidFirstSliceRequest)
        ));
        assert!(matches!(
            client.code_locate(
                test_repository(),
                GenerationSelector::Active,
                "",
                LocateMode::Exact,
                1,
                0,
            ),
            Err(ClientError::InvalidFirstSliceRequest)
        ));
        let valid_languages = ["python".to_owned(), "rust".to_owned()];
        let request = build_code_locate_request(
            test_repository(),
            GenerationSelector::Active,
            "publish",
            LocateMode::Text,
            &valid_languages,
            &[],
            1,
            0,
        )
        .expect("canonical language filters build");
        let daemon::request_envelope::Request::CodeLocate(request) = request else {
            panic!("language-filtered lookup builds a code-locate request");
        };
        assert_eq!(request.languages, valid_languages);
        let valid_paths = ["src".to_owned(), "tests/integration".to_owned()];
        let request = build_code_locate_request(
            test_repository(),
            GenerationSelector::Active,
            "publish",
            LocateMode::Text,
            &[],
            &valid_paths,
            1,
            0,
        )
        .expect("canonical path filters build");
        let daemon::request_envelope::Request::CodeLocate(request) = request else {
            panic!("path-filtered lookup builds a code-locate request");
        };
        assert_eq!(request.path_prefixes, valid_paths);
        for invalid_languages in [
            vec!["Rust".to_owned()],
            vec!["rust".to_owned(), "python".to_owned()],
            vec!["rust/lang".to_owned()],
            vec!["rust".to_owned(), "rust".to_owned()],
        ] {
            assert!(matches!(
                build_code_locate_request(
                    test_repository(),
                    GenerationSelector::Active,
                    "publish",
                    LocateMode::Text,
                    &invalid_languages,
                    &[],
                    1,
                    0,
                ),
                Err(ClientError::InvalidFirstSliceRequest)
            ));
        }
        for invalid_paths in [
            vec!["../src".to_owned()],
            vec!["/src".to_owned()],
            vec!["src\\lib.rs".to_owned()],
            vec!["tests".to_owned(), "src".to_owned()],
            vec!["src".to_owned(), "src".to_owned()],
        ] {
            assert!(matches!(
                build_code_locate_request(
                    test_repository(),
                    GenerationSelector::Active,
                    "publish",
                    LocateMode::Text,
                    &[],
                    &invalid_paths,
                    1,
                    0,
                ),
                Err(ClientError::InvalidFirstSliceRequest)
            ));
        }
        assert!(matches!(
            client.symbol_explain(test_repository(), GenerationSelector::Active, &[]),
            Err(ClientError::InvalidFirstSliceRequest)
        ));
        let source = test_source(4, 0, 2);
        assert!(matches!(
            client.source_read(
                test_repository(),
                GenerationSelector::Active,
                &[source.clone(), source],
            ),
            Err(ClientError::InvalidFirstSliceRequest)
        ));
        assert!(matches!(
            SourceReference::new(
                test_repository(),
                test_generation(),
                FileId::from_bytes([4; 20]),
                {
                    let start = 3;
                    let end = 2;
                    start..end
                },
                ContentHash::from_bytes([4; 32]),
                None,
            ),
            Err(ClientError::InvalidSourceReference)
        ));

        let response = daemon::ResponseEnvelope {
            request_id: 9,
            response: Some(daemon::response_envelope::Response::Health(
                daemon::HealthResponse::default(),
            )),
        };
        assert!(matches!(
            correlated_response(response, 8),
            Err(ClientError::MismatchedRequestId)
        ));
    }

    #[test]
    fn synchronous_operation_wait_extends_the_transport_deadline() {
        assert_eq!(
            operation_status_request_options(None)
                .expect("immediate status options validate")
                .timeout(),
            None
        );
        assert_eq!(
            operation_status_request_options(Some(5_000))
                .expect("five second status options validate")
                .timeout()
                .expect("long poll selects an explicit deadline")
                .duration(),
            Duration::from_millis(5_250)
        );
        assert_eq!(
            operation_status_request_options(Some(30_000))
                .expect("maximum status options validate")
                .timeout()
                .expect("maximum long poll selects an explicit deadline")
                .duration(),
            RequestTimeout::MAXIMUM
        );
    }

    #[test]
    fn first_slice_decoders_validate_schema_identity_and_nested_correlation() {
        let operation = OperationId::from_bytes([8; 16]);
        let foreign_operation = OperationId::from_bytes([9; 16]);
        assert!(matches!(
            parse_expected_operation_status(Some(wire_operation(foreign_operation)), operation),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut failed_without_error = wire_operation(operation);
        failed_without_error.state = daemon::OperationState::Failed as i32;
        assert!(matches!(
            parse_expected_operation_status(Some(failed_without_error), operation),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut queued_with_error = wire_operation(operation);
        queued_with_error.state = daemon::OperationState::Queued as i32;
        queued_with_error.error = Some(wire_failure("checked failure"));
        assert!(matches!(
            parse_expected_operation_status(Some(queued_with_error), operation),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut checked_failure = wire_operation(operation);
        checked_failure.state = daemon::OperationState::Failed as i32;
        checked_failure.error = Some(wire_failure("checked failure"));
        assert!(parse_expected_operation_status(Some(checked_failure.clone()), operation).is_ok());
        let mut foreign_nested_error = checked_failure.clone();
        foreign_nested_error
            .error
            .as_mut()
            .expect("error exists")
            .operation = Some(operation_to_wire(foreign_operation));
        assert!(matches!(
            parse_expected_operation_status(Some(foreign_nested_error), operation),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut contradictory_retry = checked_failure;
        contradictory_retry
            .error
            .as_mut()
            .expect("error exists")
            .retry_after_ms = Some(1);
        assert!(matches!(
            parse_expected_operation_status(Some(contradictory_retry), operation),
            Err(ClientError::InvalidPublicError)
        ));
        let mut unsafe_failure = wire_operation(operation);
        unsafe_failure.state = daemon::OperationState::Failed as i32;
        unsafe_failure.error = Some(wire_failure(r"C:\secret\src\lib.rs"));
        assert!(matches!(
            parse_expected_operation_status(Some(unsafe_failure), operation),
            Err(ClientError::InvalidPublicError)
        ));
        let mut recovery_operation = wire_operation(operation);
        recovery_operation.kind = daemon::OperationKind::Recovery as i32;
        assert_eq!(
            parse_expected_operation_status(Some(recovery_operation), operation)
                .expect("recovery status decodes")
                .kind,
            OperationKind::Recovery
        );

        let index = daemon::RepositoryIndexResponse {
            schema_version: Some(first_slice_schema()),
            repository: Some(repository_to_wire(test_repository())),
            operation: Some(operation_to_wire(operation)),
            state: daemon::OperationState::Succeeded as i32,
            revision: 1,
            parent_generation: None,
            published_generation: Some(generation_to_wire(test_generation())),
            discovered_inputs: 5,
            indexed_files: 3,
            extracted_files: 0,
            entities: 2,
            elapsed_micros: 10,
            estimated_disk_bytes: 128 * 1024 * 1024,
            diagnostics: Vec::new(),
            mode: daemon::RepositoryIndexMode::RepositoryIndexStructural as i32,
            semantic_operation: None,
            selected_analysis_mode: daemon::RepositoryIndexAnalysisMode::Unspecified as i32,
        };
        let structural = parse_repository_index(index.clone(), operation)
            .expect("structural repository response parses");
        assert_eq!(structural.selected_analysis_mode, None);
        assert!(
            serde_json::to_value(structural)
                .expect("repository response serializes")
                .get("selected_analysis_mode")
                .is_none()
        );
        let mut rebuild = index.clone();
        rebuild.mode = daemon::RepositoryIndexMode::RepositoryIndexRebuild as i32;
        rebuild.selected_analysis_mode =
            daemon::RepositoryIndexAnalysisMode::RepositoryIndexAnalysisStructural as i32;
        assert!(matches!(
            parse_repository_index_for_minor(rebuild.clone(), operation, 15),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let rebuild = parse_repository_index_for_minor(rebuild, operation, 16)
            .expect("minor sixteen accepts authoritative clean-rebuild analysis mode");
        assert_eq!(rebuild.mode, RepositoryIndexMode::Rebuild);
        assert_eq!(
            rebuild.selected_analysis_mode,
            Some(RepositoryIndexAnalysisMode::Structural)
        );
        assert_eq!(
            serde_json::to_value(&rebuild).expect("clean-rebuild response serializes")["selected_analysis_mode"],
            "structural"
        );
        let mut deep_rebuild = index.clone();
        deep_rebuild.mode = daemon::RepositoryIndexMode::RepositoryIndexRebuild as i32;
        deep_rebuild.selected_analysis_mode =
            daemon::RepositoryIndexAnalysisMode::RepositoryIndexAnalysisDeep as i32;
        assert_eq!(
            parse_repository_index_for_minor(deep_rebuild, operation, 16)
                .expect("minor sixteen accepts deep clean-rebuild analysis mode")
                .selected_analysis_mode,
            Some(RepositoryIndexAnalysisMode::Deep)
        );
        let mut leaked_analysis_mode = index.clone();
        leaked_analysis_mode.selected_analysis_mode =
            daemon::RepositoryIndexAnalysisMode::RepositoryIndexAnalysisDeep as i32;
        assert!(matches!(
            parse_repository_index_for_minor(leaked_analysis_mode.clone(), operation, 15),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        assert!(matches!(
            parse_repository_index_for_minor(leaked_analysis_mode, operation, 16),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut missing_analysis_mode = index.clone();
        missing_analysis_mode.mode = daemon::RepositoryIndexMode::RepositoryIndexRebuild as i32;
        assert!(matches!(
            parse_repository_index_for_minor(missing_analysis_mode, operation, 16),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut auto = index.clone();
        auto.semantic_operation = Some(operation_to_wire(foreign_operation));
        assert_eq!(
            parse_repository_index(auto, operation)
                .expect("separate semantic operation is accepted")
                .semantic_operation,
            Some(foreign_operation)
        );
        let mut self_refinement = index.clone();
        self_refinement.semantic_operation = Some(operation_to_wire(operation));
        assert!(matches!(
            parse_repository_index(self_refinement, operation),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut diagnostic = index.clone();
        diagnostic.diagnostics = vec![daemon::RepositoryIndexDiagnostic {
            code: "syntax-error-recovery".to_owned(),
            message: "parser reported syntax-error-recovery".to_owned(),
        }];
        let parsed = parse_repository_index(diagnostic, operation)
            .expect("source-free index diagnostic is accepted");
        assert_eq!(
            parsed.diagnostics,
            [RepositoryIndexDiagnostic {
                code: "syntax-error-recovery".to_owned(),
                message: "parser reported syntax-error-recovery".to_owned(),
            }]
        );
        let mut unsafe_diagnostic = index.clone();
        unsafe_diagnostic.diagnostics = vec![daemon::RepositoryIndexDiagnostic {
            code: "syntax-error-recovery".to_owned(),
            message: r"C:\secret\src\lib.rs".to_owned(),
        }];
        assert!(matches!(
            parse_repository_index(unsafe_diagnostic, operation),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut wrong_schema = index.clone();
        wrong_schema.schema_version = Some(common::ContractVersion { major: 1, minor: 1 });
        assert!(matches!(
            parse_repository_index(wrong_schema, operation),
            Err(ClientError::InvalidResponseSchema)
        ));
        let mut self_parent = index.clone();
        self_parent.parent_generation = self_parent.published_generation.clone();
        assert!(matches!(
            parse_repository_index(self_parent, operation),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut wrong_operation = index;
        wrong_operation.operation = Some(operation_to_wire(foreign_operation));
        assert!(matches!(
            parse_repository_index(wrong_operation, operation),
            Err(ClientError::InvalidResponseCorrelation)
        ));

        let status = daemon::RepositoryOperationStatusResponse {
            schema_version: Some(first_slice_schema()),
            operation: Some(wire_operation(operation)),
            published_generation: Some(generation_to_wire(test_generation())),
            started_unix_ms: 1,
            peak_rss_bytes: 0,
            written_bytes: 0,
            files_examined: 5,
            retry_after_ms: None,
            bytes_examined: 80,
            index_stage: "complete".to_owned(),
            semantic_operation: None,
            ..Default::default()
        };
        assert!(parse_repository_operation_status(status.clone(), operation).is_ok());
        let planning = daemon::RepositoryOperationPlanning {
            build_strategy:
                daemon::RepositoryBuildStrategy::RepositoryBuildDependencyDirected as i32,
            fallback_reason: None,
            estimated_analysis_units: 2,
            estimated_files: 1,
            estimated_facts: 17,
            estimated_cost_units: 34,
            estimated_durable_bytes: 2_048,
            dependency_keys: Some(daemon::RepositoryPlanningDependencyKeys {
                total: 3,
                samples: vec![
                    daemon::RepositoryPlanningDependencyKey {
                        kind: daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencyFileContent
                            as i32,
                        subject: Some(
                            daemon::repository_planning_dependency_key::Subject::File(
                                file_to_wire(FileId::from_bytes([3; 20])),
                            ),
                        ),
                    },
                    daemon::RepositoryPlanningDependencyKey {
                        kind: daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencyFileParserRoute
                            as i32,
                        subject: Some(
                            daemon::repository_planning_dependency_key::Subject::File(
                                file_to_wire(FileId::from_bytes([3; 20])),
                            ),
                        ),
                    },
                    daemon::RepositoryPlanningDependencyKey {
                        kind: daemon::RepositoryPlanningDependencyKind::RepositoryPlanningDependencyBodySummary
                            as i32,
                        subject: Some(
                            daemon::repository_planning_dependency_key::Subject::Fact(
                                common::AnalysisUnitId { value: vec![4; 20] },
                            ),
                        ),
                    },
                ],
                complete: true,
            }),
        };
        let mut running_with_planning = status.clone();
        let running_operation = running_with_planning
            .operation
            .as_mut()
            .expect("operation exists");
        running_operation.state = daemon::OperationState::Running as i32;
        running_operation.stage = daemon::OperationStage::Executing as i32;
        running_with_planning.published_generation = None;
        running_with_planning.index_stage = "analysis".to_owned();
        running_with_planning.retry_after_ms = Some(10);
        running_with_planning.planning = Some(planning.clone());
        assert!(matches!(
            parse_repository_operation_status_for_minor(
                running_with_planning.clone(),
                operation,
                16,
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let parsed_running = parse_repository_operation_status_for_minor(
            running_with_planning.clone(),
            operation,
            17,
        )
        .expect("minor seventeen accepts bounded running planning");
        assert_eq!(
            parsed_running
                .planning
                .expect("running planning is retained")
                .dependency_keys
                .samples
                .len(),
            3
        );
        let mut incoherent_subject = running_with_planning.clone();
        incoherent_subject
            .planning
            .as_mut()
            .and_then(|planning| planning.dependency_keys.as_mut())
            .expect("planning keys exist")
            .samples[0]
            .subject = Some(daemon::repository_planning_dependency_key::Subject::Fact(
            common::AnalysisUnitId { value: vec![3; 20] },
        ));
        assert!(matches!(
            parse_repository_operation_status_for_minor(incoherent_subject, operation, 17),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut noncanonical = running_with_planning;
        noncanonical
            .planning
            .as_mut()
            .and_then(|planning| planning.dependency_keys.as_mut())
            .expect("planning keys exist")
            .samples
            .reverse();
        assert!(matches!(
            parse_repository_operation_status_for_minor(noncanonical, operation, 17),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut incremental_status = status.clone();
        incremental_status.build_strategy =
            daemon::RepositoryBuildStrategy::RepositoryBuildDependencyDirected as i32;
        incremental_status.invalidated_units = 2;
        incremental_status.changed_inputs = 1;
        incremental_status.changed_files = 1;
        incremental_status.reused_files = 4;
        incremental_status.rebuilt_files = 1;
        incremental_status.rebuilt_facts = 17;
        incremental_status.referenced_bytes = 1_024;
        incremental_status.newly_written_bytes = 2_048;
        incremental_status.reserved_memory_bytes = 4_096;
        incremental_status.owned_memory_bytes = 3_072;
        incremental_status.invalidation_trace_json =
            Some(br#"{"version":"1.0","entries":[],"total_entries":0,"complete":true}"#.to_vec());
        incremental_status.fact_work = Some(daemon::RepositoryIncrementalFactWorkEvidence {
            planned: Some(daemon::RepositoryPlannedFactWorkCollection {
                groups: vec![daemon::RepositoryPlannedFactWorkGroup {
                    disposition: daemon::RepositoryFactWorkDisposition::RepositoryFactWorkRebuild
                        as i32,
                    domain: daemon::RepositoryPlannedFactDomain::RepositoryPlannedFactBody as i32,
                    provider_pass: "lower".to_owned(),
                    cause: daemon::RepositoryFactWorkCause::RepositoryFactWorkDependencyClosure
                        as i32,
                    affected_files: Some(daemon::RepositoryAffectedFileIds {
                        total: 1,
                        complete: true,
                        samples: vec![file_to_wire(FileId::from_bytes([3; 20]))],
                    }),
                    affected_analysis_units: Some(daemon::RepositoryAffectedAnalysisUnitIds {
                        total: 1,
                        complete: true,
                        samples: vec![common::AnalysisUnitId { value: vec![4; 20] }],
                    }),
                }],
                total_groups: 1,
                complete: true,
            }),
            normalized: Some(daemon::RepositoryNormalizedFactWorkCollection {
                groups: vec![daemon::RepositoryNormalizedFactWorkGroup {
                    disposition: daemon::RepositoryFactWorkDisposition::RepositoryFactWorkRebuild
                        as i32,
                    domain: daemon::RepositoryNormalizedFactDomain::RepositoryNormalizedFactEntities
                        as i32,
                    provider_pass: "lower".to_owned(),
                    cause:
                        daemon::RepositoryFactWorkCause::RepositoryFactWorkGenerationBoundLowering
                            as i32,
                    fact_count: 17,
                    affected_files: Some(daemon::RepositoryAffectedFileIds {
                        total: 1,
                        complete: true,
                        samples: vec![file_to_wire(FileId::from_bytes([3; 20]))],
                    }),
                    affected_analysis_units: Some(daemon::RepositoryAffectedAnalysisUnitIds {
                        total: 1,
                        complete: true,
                        samples: vec![common::AnalysisUnitId { value: vec![4; 20] }],
                    }),
                }],
                total_groups: 1,
                complete: true,
            }),
        });
        incremental_status.planning = Some(planning);
        assert!(matches!(
            parse_repository_operation_status_for_minor(incremental_status.clone(), operation, 14,),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut clean_status = incremental_status.clone();
        clean_status.planning = None;
        clean_status.build_strategy =
            daemon::RepositoryBuildStrategy::RepositoryBuildCleanRebuild as i32;
        clean_status.reused_files = 0;
        clean_status
            .fact_work
            .as_mut()
            .and_then(|fact_work| fact_work.planned.as_mut())
            .expect("planned clean groups exist")
            .groups[0]
            .cause =
            daemon::RepositoryFactWorkCause::RepositoryFactWorkUserRequestedCleanRebuild as i32;
        assert!(matches!(
            parse_repository_operation_status_for_minor(clean_status.clone(), operation, 15),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let clean = parse_repository_operation_status_for_minor(clean_status, operation, 16)
            .expect("minor sixteen accepts clean rebuild evidence");
        assert_eq!(
            clean
                .evidence
                .expect("clean rebuild evidence is retained")
                .build_strategy,
            RepositoryBuildStrategy::CleanRebuild
        );
        let mut underestimated = incremental_status.clone();
        underestimated
            .planning
            .as_mut()
            .expect("planning exists")
            .estimated_facts = 16;
        assert!(matches!(
            parse_repository_operation_status(underestimated, operation),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let incremental = parse_repository_operation_status(incremental_status, operation)
            .expect("durable incremental evidence decodes");
        let evidence = incremental
            .evidence
            .expect("incremental evidence is retained");
        assert_eq!(
            evidence.build_strategy,
            RepositoryBuildStrategy::DependencyDirected
        );
        assert!(evidence.invalidation_trace_json.is_some());
        assert_eq!(
            evidence
                .fact_work
                .expect("grouped fact work is retained")
                .normalized
                .groups[0]
                .fact_count,
            17
        );
        let mut recovery_status = status.clone();
        recovery_status
            .operation
            .as_mut()
            .expect("operation exists")
            .kind = daemon::OperationKind::Recovery as i32;
        recovery_status.published_generation = None;
        let parsed_recovery = parse_repository_operation_status(recovery_status, operation)
            .expect("successful recovery status decodes without publication");
        assert_eq!(parsed_recovery.operation.kind, OperationKind::Recovery);
        assert_eq!(parsed_recovery.published_generation, None);
        let mut legacy_status = status.clone();
        legacy_status.bytes_examined = 0;
        legacy_status.index_stage.clear();
        legacy_status.semantic_operation = None;
        let parsed_legacy = parse_repository_operation_status(legacy_status, operation)
            .expect("a new client accepts an additive-field-free daemon response");
        assert_eq!(parsed_legacy.bytes_examined, 0);
        assert_eq!(parsed_legacy.index_stage, "complete");
        assert_eq!(parsed_legacy.semantic_operation, None);
        let mut refined_status = status.clone();
        refined_status.semantic_operation = Some(operation_to_wire(foreign_operation));
        assert_eq!(
            parse_repository_operation_status(refined_status, operation)
                .expect("terminal status accepts a separate semantic operation")
                .semantic_operation,
            Some(foreign_operation)
        );
        let mut queued_without_retry = status.clone();
        queued_without_retry
            .operation
            .as_mut()
            .expect("operation exists")
            .state = daemon::OperationState::Queued as i32;
        queued_without_retry.published_generation = None;
        queued_without_retry.index_stage = "queued".to_owned();
        assert!(parse_repository_operation_status(queued_without_retry.clone(), operation).is_ok());
        queued_without_retry.retry_after_ms = Some(0);
        assert!(parse_repository_operation_status(queued_without_retry, operation).is_ok());
        let mut cancelling_status = status.clone();
        cancelling_status
            .operation
            .as_mut()
            .expect("operation exists")
            .state = daemon::OperationState::Cancelling as i32;
        cancelling_status.published_generation = None;
        cancelling_status.index_stage = "cancelling".to_owned();
        cancelling_status.retry_after_ms = Some(50);
        assert!(parse_repository_operation_status(cancelling_status, operation).is_ok());
        let mut running_recovery_status = status.clone();
        let running_recovery_operation = running_recovery_status
            .operation
            .as_mut()
            .expect("operation exists");
        running_recovery_operation.kind = daemon::OperationKind::Recovery as i32;
        running_recovery_operation.state = daemon::OperationState::Running as i32;
        running_recovery_status.published_generation = None;
        running_recovery_status.index_stage = "recovery".to_owned();
        running_recovery_status.retry_after_ms = Some(250);
        assert!(parse_repository_operation_status(running_recovery_status, operation).is_ok());
        let mut publishing_status = status.clone();
        publishing_status
            .operation
            .as_mut()
            .expect("operation exists")
            .state = daemon::OperationState::Running as i32;
        publishing_status
            .operation
            .as_mut()
            .expect("operation exists")
            .stage = daemon::OperationStage::Cleanup as i32;
        publishing_status.published_generation = None;
        publishing_status.index_stage = "publication".to_owned();
        assert!(
            parse_repository_operation_status(publishing_status, operation).is_ok(),
            "the daemon's bounded publication stage is a valid running status"
        );
        let mut foreign_status = status;
        foreign_status
            .operation
            .as_mut()
            .expect("operation exists")
            .operation = Some(operation_to_wire(foreign_operation));
        assert!(matches!(
            parse_repository_operation_status(foreign_status, operation),
            Err(ClientError::InvalidResponseCorrelation)
        ));

        let source = test_source(4, 0, 2);
        let symbol = SymbolId::from_bytes([5; 20]);
        let locate = daemon::CodeLocateResponse {
            conditional_activity: Vec::new(),
            schema_version: Some(first_slice_schema()),
            context: Some(wire_query_context(2, 0)),
            hits: vec![daemon::FirstSliceLocateHit {
                extracted_from: None,
                signature: None,
                signature_truncated: false,
                symbol: Some(symbol_to_wire(symbol)),
                file: Some(file_to_wire(source.file)),
                identifier: "answer".to_owned(),
                qualified_name: "answer".to_owned(),
                path: "src/lib.rs".to_owned(),
                kind: "function".to_owned(),
                language: "rust".to_owned(),
                tier: daemon::FirstSliceAnalysisTier::FirstSliceTierC as i32,
                generated: false,
                score: 1_000,
                source: Some(wire_source(&source)),
            }],
            matched_candidates: 1,
            truncated: false,
            next_page_offset: None,
            completeness: None,
        };
        assert!(
            parse_code_locate(
                locate.clone(),
                test_repository(),
                GenerationSelector::Active,
                1,
                0,
            )
            .is_ok()
        );
        assert!(
            parse_code_locate(
                locate.clone(),
                test_repository(),
                GenerationSelector::Generation(test_generation()),
                1,
                0,
            )
            .is_ok()
        );
        let mut incomplete_without_truncation = locate.clone();
        incomplete_without_truncation.matched_candidates = 2;
        assert!(matches!(
            parse_code_locate(
                incomplete_without_truncation.clone(),
                test_repository(),
                GenerationSelector::Active,
                1,
                0,
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        incomplete_without_truncation.truncated = true;
        assert!(
            parse_code_locate(
                incomplete_without_truncation,
                test_repository(),
                GenerationSelector::Active,
                1,
                0,
            )
            .is_ok()
        );
        let mut wrong_result_usage = locate.clone();
        wrong_result_usage
            .context
            .as_mut()
            .expect("context exists")
            .usage
            .as_mut()
            .expect("usage exists")
            .results = 0;
        assert!(matches!(
            parse_code_locate(
                wrong_result_usage,
                test_repository(),
                GenerationSelector::Active,
                1,
                0,
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut foreign_context = locate.clone();
        foreign_context
            .context
            .as_mut()
            .expect("context exists")
            .repository = Some(repository_to_wire(RepositoryId::from_bytes([9; 16])));
        assert!(matches!(
            parse_code_locate(
                foreign_context,
                test_repository(),
                GenerationSelector::Active,
                1,
                0,
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut foreign_source = locate;
        foreign_source.hits[0]
            .source
            .as_mut()
            .expect("source exists")
            .file = Some(file_to_wire(FileId::from_bytes([9; 20])));
        assert!(matches!(
            parse_code_locate(
                foreign_source,
                test_repository(),
                GenerationSelector::Active,
                1,
                0,
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));

        let second_symbol = SymbolId::from_bytes([6; 20]);
        let explain = daemon::SymbolExplainResponse {
            schema_version: Some(first_slice_schema()),
            context: Some(wire_query_context(2, 0)),
            symbols: vec![daemon::FirstSliceSymbolExplanation {
                symbol: Some(symbol_to_wire(symbol)),
                kind: "function".to_owned(),
                display_name: "answer".to_owned(),
                signature: None,
                definition: Some(wire_source(&source)),
                outbound_exact: 0,
                outbound_candidates: 0,
                inbound_exact: 0,
                inbound_candidates: 0,
                references_exact: 0,
                provider: "tree-sitter".to_owned(),
                evidence: "parser".to_owned(),
                confidence: 1_000,
                language: "rust".to_owned(),
                tier: daemon::FirstSliceAnalysisTier::FirstSliceTierB as i32,
                qualified_name: "crate::answer".to_owned(),
                container: None,
                relation_samples: Vec::new(),
                source_preview: None,
                section_gaps: Vec::new(),
                provenance_frontend_version: None,
                provenance_rule: None,
            }],
            unresolved_symbols: vec![symbol_to_wire(second_symbol)],
            truncated: false,
            completeness: None,
        };
        assert!(
            parse_symbol_explain(
                explain.clone(),
                test_repository(),
                GenerationSelector::Active,
                &[symbol, second_symbol],
                DEFAULT_SYMBOL_RELATION_SAMPLE_LIMIT,
            )
            .is_ok()
        );
        let mut duplicate = explain;
        duplicate.unresolved_symbols[0] = symbol_to_wire(symbol);
        assert!(matches!(
            parse_symbol_explain(
                duplicate,
                test_repository(),
                GenerationSelector::Active,
                &[symbol, second_symbol],
                DEFAULT_SYMBOL_RELATION_SAMPLE_LIMIT,
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));

        let first = test_source(4, 1, 2);
        let second = test_source(5, 4, 5);
        let chunk = |reference: &SourceReference, start_byte: u64, end_byte: u64, content: &str| {
            daemon::FirstSliceSourceChunk {
                extracted_from: None,
                source: Some(wire_source(reference)),
                path: "src/lib.rs".to_owned(),
                start_byte,
                end_byte,
                start_line: 1,
                end_line: 1,
                content: content.to_owned(),
                content_hash: Some(content_hash_to_wire(reference.content_hash)),
                language: "rust".to_owned(),
                generated: false,
                encoding: daemon::SourceReadEncoding::Utf8 as i32,
                included_start_line: Some(1),
                included_end_line: Some(1),
                exact_content: content.as_bytes().to_vec(),
                tier: daemon::FirstSliceAnalysisTier::FirstSliceTierB as i32,
                physical_encoding: None,
            }
        };
        let source_read = daemon::SourceReadResponse {
            prefix_truncated: None,
            source_recovery: None,
            conditional_activity: Vec::new(),
            schema_version: Some(first_slice_schema()),
            context: Some(wire_query_context(2, 6)),
            chunks: vec![chunk(&first, 0, 3, "aaa"), chunk(&second, 3, 6, "bbb")],
            total_source_bytes: 6,
            total_text_bytes: 0,
            truncated: false,
            completeness: None,
        };
        let expanded_projection = SourceReadOptions {
            context_lines_before: 1,
            context_lines_after: 1,
            ..SourceReadOptions::new()
        };
        assert!(
            parse_source_read(
                source_read.clone(),
                test_repository(),
                GenerationSelector::Active,
                &[first.clone(), second.clone()],
                expanded_projection,
            )
            .is_ok()
        );
        let mut reordered = source_read.clone();
        reordered.chunks.swap(0, 1);
        assert!(matches!(
            parse_source_read(
                reordered,
                test_repository(),
                GenerationSelector::Active,
                &[first.clone(), second.clone()],
                expanded_projection,
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        let mut wrong_total = source_read;
        wrong_total.total_source_bytes = 3;
        assert!(matches!(
            parse_source_read(
                wrong_total,
                test_repository(),
                GenerationSelector::Active,
                &[first, second],
                expanded_projection,
            ),
            Err(ClientError::InvalidResponseCorrelation)
        ));
    }

    #[test]
    fn health_decoder_requires_minor_three_additive_fields() {
        let response = daemon::HealthResponse {
            ready: true,
            active_operations: 0,
            admitted_operations: 0,
            protocol_version: "1.3".to_owned(),
            lifecycle: daemon::DaemonLifecycle::Ready as i32,
            accepting_operations: true,
            active_connections: 0,
            connection_limit: 128,
            queued_operations: 0,
            running_operations: 0,
            operation_queue_limit: 256,
            journal_healthy: true,
            catalog_status: daemon::HealthStatus::Unspecified as i32,
            catalog_schema_version: 0,
            generation_status: daemon::HealthStatus::Unspecified as i32,
            adapter_status: daemon::HealthStatus::Unspecified as i32,
            watcher_status: daemon::HealthStatus::Unspecified as i32,
            resource_pressure: daemon::ResourcePressure::Unspecified as i32,
            endpoint_status: daemon::HealthStatus::Unspecified as i32,
            endpoint_schema_version: 0,
        };

        let legacy = parse_health(response.clone(), 2).expect("minor two uses legacy defaults");
        assert_eq!(legacy.catalog_status, HealthStatus::Healthy);
        assert_eq!(legacy.generation_status, HealthStatus::NotConfigured);
        assert_eq!(legacy.resource_pressure, ResourcePressure::Unknown);
        assert!(matches!(
            parse_health(response, 3),
            Err(ClientError::InvalidHealthStatus)
        ));
    }

    fn support_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let output = Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(output);
        let options =
            zip::write::SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for (name, contents) in entries {
            writer
                .start_file(*name, options)
                .expect("test ZIP entry starts");
            std::io::Write::write_all(&mut writer, contents).expect("test ZIP entry writes");
        }
        writer.finish().expect("test ZIP finishes").into_inner()
    }

    fn valid_support_archive() -> Vec<u8> {
        let input = rootlight_observability::SupportBundleInput {
            protocol_version: rootlight_observability::ProtocolVersion::V1_3,
            operating_system: rootlight_observability::OperatingSystem::Windows,
            architecture: rootlight_observability::Architecture::X86_64,
            health: SupportHealth {
                ready: true,
                lifecycle: rootlight_observability::DaemonLifecycle::Ready,
                accepting_operations: true,
                active_connections: 1,
                connection_limit: 8,
                admitted_operations: 0,
                queued_operations: 0,
                running_operations: 0,
                operation_queue_limit: 8,
                catalog_status: rootlight_observability::HealthStatus::Healthy,
                catalog_schema_version: 2,
                generation_status: rootlight_observability::HealthStatus::NotConfigured,
                adapter_status: rootlight_observability::HealthStatus::NotConfigured,
                watcher_status: rootlight_observability::HealthStatus::NotConfigured,
                endpoint_status: rootlight_observability::HealthStatus::Healthy,
                endpoint_schema_version: 2,
                resource_pressure: rootlight_observability::ResourcePressure::Unknown,
            },
            diagnostics: SupportDiagnosticsQuick {
                schema_version: 1,
                overall_status: rootlight_observability::HealthStatus::Healthy,
                catalog_quick_check: rootlight_observability::DiagnosticOutcome::Passed,
                duration_ms: 1,
                error_code: None,
            },
            operations: SupportOperations {
                queued: 0,
                running: 0,
                cancelling: 0,
            },
            terminal_operations: Vec::new(),
            inventory: None,
            telemetry: None,
        };
        rootlight_observability::build_support_bundle(&input)
            .expect("test support bundle builds")
            .archive()
            .to_vec()
    }

    fn support_response(archive: Vec<u8>) -> daemon::SupportBundleResponse {
        support_response_with_schema(archive, SUPPORT_BUNDLE_SCHEMA_VERSION)
    }

    fn support_response_with_schema(
        archive: Vec<u8>,
        schema_version: u32,
    ) -> daemon::SupportBundleResponse {
        let digest: [u8; 32] = Sha256::digest(&archive);
        daemon::SupportBundleResponse {
            schema_version,
            archive_bytes: u64::try_from(archive.len()).expect("test archive fits u64"),
            archive,
            sha256: digest.to_vec(),
            contains_source: false,
        }
    }

    fn valid_support_archive_v2() -> Vec<u8> {
        valid_telemetry_support_archive(
            rootlight_observability::ProtocolVersion::V1_4,
            SupportBundleSchema::V2,
        )
    }

    fn valid_support_archive_v3() -> Vec<u8> {
        valid_telemetry_support_archive(
            rootlight_observability::ProtocolVersion::V1_5,
            SupportBundleSchema::V3,
        )
    }

    fn valid_support_archive_v4() -> Vec<u8> {
        let mut input = telemetry_support_input(rootlight_observability::ProtocolVersion::V1_8);
        let mut inventory = test_support_inventory();
        clear_extended_storage_accounting(&mut inventory.storage);
        input.inventory = Some(inventory);
        build_support_bundle_for_schema(&input, SupportBundleSchema::V4)
            .expect("test production support bundle builds")
            .archive()
            .to_vec()
    }

    fn valid_support_archive_v5() -> Vec<u8> {
        let mut input = telemetry_support_input(rootlight_observability::ProtocolVersion::V1_12);
        let mut inventory = test_support_inventory();
        inventory.runtime.protocol_minor = 12;
        input.inventory = Some(inventory);
        build_support_bundle_for_schema(&input, SupportBundleSchema::V5)
            .expect("test storage-accounting support bundle builds")
            .archive()
            .to_vec()
    }

    fn valid_support_archive_v6() -> Vec<u8> {
        let mut input = telemetry_support_input(rootlight_observability::ProtocolVersion::V1_13);
        let mut inventory = test_support_inventory();
        inventory.runtime.protocol_minor = 13;
        inventory.languages = vec![
            rootlight_observability::SupportLanguageCapabilityInventory {
                language: "rust".to_owned(),
                suffixes: vec![".rs".to_owned()],
                aliases: Vec::new(),
                detectors: vec!["extension".to_owned()],
                maximum_tier: "tier_d".to_owned(),
                analyzers: vec!["treesitter".to_owned()],
            },
        ];
        input.inventory = Some(inventory);
        build_support_bundle_for_schema(&input, SupportBundleSchema::V6)
            .expect("test language-capability support bundle builds")
            .archive()
            .to_vec()
    }

    fn valid_support_archive_v7() -> Vec<u8> {
        let mut input = telemetry_support_input(rootlight_observability::ProtocolVersion::V1_14);
        let mut inventory = test_support_inventory();
        inventory.runtime.protocol_minor = 14;
        inventory.languages = vec![
            rootlight_observability::SupportLanguageCapabilityInventory {
                language: "rust".to_owned(),
                suffixes: vec![".rs".to_owned()],
                aliases: Vec::new(),
                detectors: vec!["extension".to_owned()],
                maximum_tier: "tier_d".to_owned(),
                analyzers: vec!["treesitter".to_owned()],
            },
        ];
        let storage = &mut inventory.storage;
        storage.active_generation_bytes = None;
        storage.pinned_bytes = Some(0);
        storage.effective_retention_generations = Some(8);
        storage.pinning_supported = Some(false);
        storage.accounting_state = Some(SupportStorageAccountingState::Unavailable);
        storage.maximum_repository_storage_bytes = Some(1024 * 1024);
        storage.maximum_durable_catalog_bytes = Some(2 * 1024 * 1024);
        storage.minimum_free_disk_bytes = Some(1024);
        storage.source_reservation_factor = Some(2);
        storage.oracle_reservation_factor = Some(3);
        input.inventory = Some(inventory);
        build_support_bundle_for_schema(&input, SupportBundleSchema::V7)
            .expect("test authoritative storage support bundle builds")
            .archive()
            .to_vec()
    }

    fn valid_support_archive_v9() -> Vec<u8> {
        let decoded = validate_support_archive(
            &valid_support_archive_v8(),
            SUPPORT_BUNDLE_SCHEMA_VERSION_V8,
        )
        .expect("frozen schema v8 remains valid");
        let mut input = telemetry_support_input(rootlight_observability::ProtocolVersion::V1_29);
        let mut inventory = decoded.inventory.expect("production inventory exists");
        inventory.runtime.protocol_minor = 29;
        inventory.language_capabilities_total =
            Some(u64::try_from(inventory.languages.len()).expect("fixture count fits"));
        input.inventory = Some(inventory);
        build_support_bundle_for_schema(&input, SupportBundleSchema::V9)
            .expect("complete language support archive builds")
            .archive()
            .to_vec()
    }

    fn valid_support_archive_v8() -> Vec<u8> {
        let mut input = telemetry_support_input(rootlight_observability::ProtocolVersion::V1_15);
        let mut inventory = test_support_inventory();
        inventory.runtime.protocol_minor = 15;
        inventory.languages = vec![
            rootlight_observability::SupportLanguageCapabilityInventory {
                language: "rust".to_owned(),
                suffixes: vec![".rs".to_owned()],
                aliases: Vec::new(),
                detectors: vec!["extension".to_owned()],
                maximum_tier: "tier_d".to_owned(),
                analyzers: vec!["treesitter".to_owned()],
            },
        ];
        let storage = &mut inventory.storage;
        storage.active_generation_bytes = None;
        storage.pinned_bytes = Some(0);
        storage.effective_retention_generations = Some(8);
        storage.pinning_supported = Some(false);
        storage.accounting_state = Some(SupportStorageAccountingState::Unavailable);
        storage.maximum_repository_storage_bytes = Some(1024 * 1024);
        storage.maximum_durable_catalog_bytes = Some(2 * 1024 * 1024);
        storage.minimum_free_disk_bytes = Some(1024);
        storage.source_reservation_factor = Some(2);
        storage.oracle_reservation_factor = Some(3);
        inventory.repository_capacity = Some(
            rootlight_observability::SupportRepositoryCapacityInventory {
                registered_repository_count: 2,
                pending_repository_count: 1,
                active_repository_count: 1,
                failed_repository_count: 0,
                pinned_repository_count: 0,
                reclaimable_repository_count: 1,
                pinning_supported: false,
                configured_maximum_repositories: 8,
                effective_maximum_repositories: 4,
                repository_headroom: 2,
            },
        );
        input.inventory = Some(inventory);
        build_support_bundle_for_schema(&input, SupportBundleSchema::V8)
            .expect("test repository-capacity support bundle builds")
            .archive()
            .to_vec()
    }

    fn clear_extended_storage_accounting(
        storage: &mut rootlight_observability::SupportStorageInventory,
    ) {
        storage.active_generation_bytes = None;
        storage.predecessor_generation_bytes = None;
        storage.shared_bytes = None;
        storage.pinned_bytes = None;
        storage.reclaimable_bytes = None;
        storage.total_storage_bytes = None;
        storage.catalog_accounted_bytes = None;
        storage.admission_margin_bytes = None;
        storage.effective_retention_generations = None;
    }

    fn valid_telemetry_support_archive(
        protocol_version: rootlight_observability::ProtocolVersion,
        schema: SupportBundleSchema,
    ) -> Vec<u8> {
        let input = telemetry_support_input(protocol_version);
        build_support_bundle_for_schema(&input, schema)
            .expect("test telemetry support bundle builds")
            .archive()
            .to_vec()
    }

    fn telemetry_support_input(
        protocol_version: rootlight_observability::ProtocolVersion,
    ) -> rootlight_observability::SupportBundleInput {
        let telemetry = rootlight_observability::Telemetry::default();
        telemetry.record_lifecycle(rootlight_observability::DaemonLifecycle::Ready);
        rootlight_observability::SupportBundleInput {
            protocol_version,
            operating_system: rootlight_observability::OperatingSystem::Windows,
            architecture: rootlight_observability::Architecture::X86_64,
            health: SupportHealth {
                ready: true,
                lifecycle: rootlight_observability::DaemonLifecycle::Ready,
                accepting_operations: true,
                active_connections: 1,
                connection_limit: 8,
                admitted_operations: 0,
                queued_operations: 0,
                running_operations: 0,
                operation_queue_limit: 8,
                catalog_status: rootlight_observability::HealthStatus::Healthy,
                catalog_schema_version: 2,
                generation_status: rootlight_observability::HealthStatus::NotConfigured,
                adapter_status: rootlight_observability::HealthStatus::NotConfigured,
                watcher_status: rootlight_observability::HealthStatus::NotConfigured,
                endpoint_status: rootlight_observability::HealthStatus::Healthy,
                endpoint_schema_version: 2,
                resource_pressure: rootlight_observability::ResourcePressure::Unknown,
            },
            diagnostics: SupportDiagnosticsQuick {
                schema_version: 1,
                overall_status: rootlight_observability::HealthStatus::Healthy,
                catalog_quick_check: rootlight_observability::DiagnosticOutcome::Passed,
                duration_ms: 1,
                error_code: None,
            },
            operations: SupportOperations {
                queued: 0,
                running: 0,
                cancelling: 0,
            },
            terminal_operations: Vec::new(),
            inventory: None,
            telemetry: Some(telemetry.snapshot()),
        }
    }

    fn test_support_inventory() -> rootlight_observability::SupportInventory {
        rootlight_observability::SupportInventory {
            language_capabilities_total: None,
            runtime: rootlight_observability::SupportRuntimeInventory {
                product_version: "0.1.0".to_owned(),
                binary_name: "rootlight-daemon".to_owned(),
                binary_sha256: Some("aa".repeat(32)),
                feature_profile: vec!["standard".to_owned()],
                protocol_major: 1,
                protocol_minor: 8,
                logical_processors: 8,
                physical_memory_bytes: None,
            },
            dependencies: vec![rootlight_observability::SupportDependencyInventory {
                name: "sqlite".to_owned(),
                version: "3.51.3".to_owned(),
                sha256: None,
            }],
            adapters: Vec::new(),
            languages: Vec::new(),
            repositories: Vec::new(),
            repository_capacity: None,
            generations: Vec::new(),
            configuration: rootlight_observability::SupportConfigurationInventory {
                schema_version: 1,
                connection_limit: 8,
                client_connection_limit: 2,
                control_queue_limit: 4,
                operation_queue_limit: 8,
                client_operation_limit: 2,
                operation_workers: 1,
                request_timeout_ms: 1_000,
                maintenance_interval_ms: 1_000,
                shutdown_grace_ms: 1_000,
            },
            storage: rootlight_observability::SupportStorageInventory {
                catalog_schema_version: 2,
                generation_format_version: None,
                sqlite_version: "3.51.3".to_owned(),
                persistent: false,
                defensive: true,
                foreign_keys: true,
                trusted_schema: false,
                catalog_allocated_bytes: 4096,
                maximum_catalog_bytes: 1024 * 1024,
                maximum_wal_bytes: 256 * 1024,
                maximum_shm_bytes: 64 * 1024,
                generation_disk_bytes: 0,
                unreclaimed_temporary_bytes: 0,
                disk_margin_bytes: None,
                active_generation_bytes: Some(0),
                predecessor_generation_bytes: None,
                other_retained_generation_bytes: None,
                source_pool_bytes: None,
                shared_bytes: None,
                pinned_bytes: None,
                reclaimable_bytes: None,
                total_storage_bytes: None,
                catalog_accounted_bytes: None,
                admission_margin_bytes: None,
                effective_retention_generations: None,
                repository_overhead_bytes: None,
                quarantine_bytes: None,
                pinning_supported: None,
                inflight_catalog_reservation_bytes: None,
                inflight_repository_reservation_bytes: None,
                repository_headroom_bytes: None,
                catalog_headroom_bytes: None,
                filesystem_headroom_bytes: None,
                accounting_state: None,
                maximum_repository_storage_bytes: None,
                maximum_durable_catalog_bytes: None,
                minimum_free_disk_bytes: None,
                source_reservation_factor: None,
                oracle_reservation_factor: None,
            },
        }
    }

    fn diagnostic_health(endpoint_status: HealthStatus) -> Health {
        Health {
            ready: true,
            active_operations: 0,
            admitted_operations: 0,
            protocol_version: "1.8".to_owned(),
            lifecycle: DaemonLifecycle::Ready,
            accepting_operations: true,
            active_connections: 1,
            connection_limit: 8,
            queued_operations: 0,
            running_operations: 0,
            operation_queue_limit: 8,
            journal_healthy: true,
            catalog_status: HealthStatus::Healthy,
            catalog_schema_version: 2,
            generation_status: HealthStatus::Healthy,
            adapter_status: HealthStatus::Healthy,
            watcher_status: HealthStatus::Healthy,
            resource_pressure: ResourcePressure::Normal,
            endpoint_status,
            endpoint_schema_version: 2,
        }
    }

    fn diagnostic_quick() -> DiagnosticsQuick {
        DiagnosticsQuick {
            schema_version: 1,
            overall_status: HealthStatus::Healthy,
            catalog: DiagnosticResult {
                outcome: DiagnosticOutcome::Passed,
                duration_ms: 2,
                error: None,
            },
        }
    }

    fn diagnostic_repository_status() -> RepositoryStatus {
        RepositoryStatus {
            repository_id: test_repository(),
            display_name: "fixture".to_owned(),
            alias: None,
            resolved_generation: test_generation(),
            active_generation: test_generation(),
            parent_generation: None,
            active_parent_generation: None,
            active_structural_freshness: "current".to_owned(),
            active_semantic_freshness: "current".to_owned(),
            structural_freshness: "current".to_owned(),
            semantic_freshness: "current".to_owned(),
            state: "ready".to_owned(),
            publication_state: "published".to_owned(),
            retained_durable_bytes: 4_096,
            logical_snapshot: None,
            coverage: vec![RepositoryCoverageEntry {
                language: "rust".to_owned(),
                tier: "tier_a".to_owned(),
                status: "complete".to_owned(),
                discovered_files: 1,
                indexed_files: 1,
            }],
            operations: Vec::new(),
        }
    }

    fn diagnostic_support(
        checksum_status: SupportChecksumStatus,
        terminal_operations: Vec<SupportTerminalOperation>,
    ) -> SupportBundle {
        let mut inventory = test_support_inventory();
        inventory.storage.persistent = true;
        inventory.repositories = vec![rootlight_observability::SupportRepositoryInventory {
            repository_id: support_evidence_id(test_repository().as_bytes()),
            root_fingerprint_sha256: None,
            languages: vec!["rust".to_owned()],
            tiers: vec!["tier_a".to_owned()],
            state: "ready".to_owned(),
            file_count: 1,
            symbol_count: 1,
            relationship_count: 0,
            generation_count: 1,
            storage_bytes: None,
            active_generation_bytes: None,
            predecessor_generation_bytes: None,
            other_retained_generation_bytes: None,
            source_pool_bytes: None,
            shared_source_bytes: None,
            temporary_bytes: None,
            reclaimable_bytes: None,
            repository_overhead_bytes: None,
            inflight_reservation_bytes: None,
            repository_headroom_bytes: None,
        }];
        inventory.generations = vec![rootlight_observability::SupportGenerationInventory {
            repository_id: support_evidence_id(test_repository().as_bytes()),
            generation_id: support_evidence_id(test_generation().as_bytes()),
            format_version: "1.2".to_owned(),
            checksum_status,
            disk_bytes: 4_096,
            state: "published".to_owned(),
        }];
        SupportBundle {
            schema_version: CURRENT_SUPPORT_BUNDLE_SCHEMA_VERSION,
            archive: Vec::new(),
            sha256: [0; 32],
            archive_bytes: 0,
            contains_source: false,
            telemetry: None,
            inventory: Some(inventory),
            terminal_operations,
        }
    }

    fn failed_recovery() -> SupportTerminalOperation {
        SupportTerminalOperation {
            operation_id: support_evidence_id(OperationId::from_bytes([3; 16]).as_bytes()),
            repository_id: Some(support_evidence_id(test_repository().as_bytes())),
            kind: SupportOperationKind::Recovery,
            state: SupportOperationState::Failed,
            stage: rootlight_observability::SupportOperationStage::Executing,
            revision: 2,
            progress: rootlight_observability::SupportOperationProgress {
                completed: 0,
                total: 1,
            },
            provider: Some("generation-restore".to_owned()),
            error: None,
        }
    }

    fn support_entries(archive: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut archive = zip::ZipArchive::new(Cursor::new(archive)).expect("test ZIP opens");
        (0..archive.len())
            .map(|index| {
                let mut entry = archive.by_index(index).expect("test ZIP entry opens");
                let name = entry
                    .name()
                    .expect("test ZIP entry name decodes")
                    .into_owned();
                let mut contents = Vec::new();
                entry
                    .read_to_end(&mut contents)
                    .expect("test ZIP entry reads");
                (name, contents)
            })
            .collect()
    }

    const END_OF_CENTRAL_DIRECTORY_SIGNATURE: &[u8; 4] = b"PK\x05\x06";

    fn end_of_central_directory_offset(archive: &[u8]) -> usize {
        archive
            .windows(END_OF_CENTRAL_DIRECTORY_SIGNATURE.len())
            .rposition(|window| window == END_OF_CENTRAL_DIRECTORY_SIGNATURE)
            .expect("test support ZIP has an end-of-central-directory record")
    }

    fn read_u16_le(bytes: &[u8], offset: usize) -> u16 {
        u16::from_le_bytes(
            bytes[offset..offset + 2]
                .try_into()
                .expect("test ZIP field has two bytes"),
        )
    }

    fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(
            bytes[offset..offset + 4]
                .try_into()
                .expect("test ZIP field has four bytes"),
        )
    }

    fn write_u16_le(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32_le(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn central_directory_offset(archive: &[u8]) -> usize {
        let end = end_of_central_directory_offset(archive);
        usize::try_from(read_u32_le(archive, end + 16))
            .expect("test ZIP central-directory offset fits usize")
    }

    fn increase_central_directory_size(archive: &mut [u8], increase: u32) {
        let end = end_of_central_directory_offset(archive);
        let size = read_u32_le(archive, end + 12);
        write_u32_le(
            archive,
            end + 12,
            size.checked_add(increase)
                .expect("test ZIP central-directory size remains bounded"),
        );
    }

    fn with_archive_comment(mut archive: Vec<u8>) -> Vec<u8> {
        let end = end_of_central_directory_offset(&archive);
        assert_eq!(read_u16_le(&archive, end + 20), 0);
        write_u16_le(&mut archive, end + 20, 1);
        archive.push(b'x');
        archive
    }

    fn with_first_entry_comment(mut archive: Vec<u8>) -> Vec<u8> {
        let central_directory = central_directory_offset(&archive);
        assert_eq!(
            &archive[central_directory..central_directory + 4],
            b"PK\x01\x02"
        );
        let name_length = usize::from(read_u16_le(&archive, central_directory + 28));
        let extra_length = usize::from(read_u16_le(&archive, central_directory + 30));
        assert_eq!(read_u16_le(&archive, central_directory + 32), 0);
        let comment_offset = central_directory + 46 + name_length + extra_length;
        write_u16_le(&mut archive, central_directory + 32, 1);
        archive.insert(comment_offset, b'x');
        increase_central_directory_size(&mut archive, 1);
        archive
    }

    fn with_first_entry_extra_field(mut archive: Vec<u8>) -> Vec<u8> {
        let central_directory = central_directory_offset(&archive);
        assert_eq!(
            &archive[central_directory..central_directory + 4],
            b"PK\x01\x02"
        );
        let name_length = usize::from(read_u16_le(&archive, central_directory + 28));
        let extra_length = read_u16_le(&archive, central_directory + 30);
        let extra_offset = central_directory + 46 + name_length;
        write_u16_le(
            &mut archive,
            central_directory + 30,
            extra_length
                .checked_add(4)
                .expect("test ZIP extra-field length remains bounded"),
        );
        archive.splice(extra_offset..extra_offset, [0xfe, 0xca, 0, 0]);
        increase_central_directory_size(&mut archive, 4);
        archive
    }

    #[test]
    fn support_bundle_decoder_enforces_privacy_size_digest_and_shape() {
        let valid = support_response(valid_support_archive());
        assert!(parse_support_bundle(valid.clone(), 3).is_ok());

        let mut contains_source = valid.clone();
        contains_source.contains_source = true;
        assert!(matches!(
            parse_support_bundle(contains_source, 3),
            Err(ClientError::InvalidSupportBundle)
        ));

        let mut wrong_digest = valid.clone();
        wrong_digest.sha256 = vec![0; 32];
        assert!(matches!(
            parse_support_bundle(wrong_digest, 3),
            Err(ClientError::InvalidSupportBundle)
        ));

        let mut wrong_length = valid;
        wrong_length.archive_bytes = 1;
        assert!(matches!(
            parse_support_bundle(wrong_length, 3),
            Err(ClientError::InvalidSupportBundle)
        ));

        let wrong_shape = support_response(support_archive(&[("source.rs", b"{}\n")]));
        assert!(matches!(
            parse_support_bundle(wrong_shape, 3),
            Err(ClientError::InvalidSupportBundle)
        ));

        let poisoned_json =
            serde_json::to_vec("PRIVATE_SOURCE_BODY").expect("poisoned JSON serializes");
        let poisoned = support_response(support_archive(&[
            ("diagnostics/quick.json", &poisoned_json),
            ("health.json", &poisoned_json),
            ("manifest.json", &poisoned_json),
            ("operations-summary.json", &poisoned_json),
            ("redaction-report.json", &poisoned_json),
        ]));
        assert!(matches!(
            parse_support_bundle(poisoned, 3),
            Err(ClientError::InvalidSupportBundle)
        ));

        let archive = valid_support_archive();
        let mut entries = support_entries(&archive);
        let health_index = entries
            .iter()
            .position(|(name, _)| name == "health.json")
            .expect("health entry exists");
        let mut health: serde_json::Value =
            serde_json::from_slice(&entries[health_index].1).expect("health JSON parses");
        health["source"] = serde_json::Value::String("PRIVATE_SOURCE_BODY".to_owned());
        entries[health_index].1 = serde_json::to_vec_pretty(&health).expect("health JSON writes");
        let manifest_index = entries
            .iter()
            .position(|(name, _)| name == "manifest.json")
            .expect("manifest entry exists");
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&entries[manifest_index].1).expect("manifest JSON parses");
        let health_record = manifest["entries"]
            .as_array_mut()
            .expect("manifest records exist")
            .iter_mut()
            .find(|entry| entry["name"] == "health.json")
            .expect("health manifest record exists");
        health_record["bytes"] = serde_json::Value::from(entries[health_index].1.len());
        health_record["sha256"] = serde_json::Value::String(
            hex_sha256(&entries[health_index].1).expect("test digest formatting succeeds"),
        );
        entries[manifest_index].1 =
            serde_json::to_vec_pretty(&manifest).expect("manifest JSON writes");
        let entry_refs = entries
            .iter()
            .map(|(name, contents)| (name.as_str(), contents.as_slice()))
            .collect::<Vec<_>>();
        let unknown_source = support_response(support_archive(&entry_refs));
        assert!(matches!(
            parse_support_bundle(unknown_source, 3),
            Err(ClientError::InvalidSupportBundle)
        ));
    }

    #[test]
    fn support_bundle_decoder_negotiates_telemetry_schema() {
        let v2 = support_response_with_schema(
            valid_support_archive_v2(),
            PREVIOUS_SUPPORT_BUNDLE_SCHEMA_VERSION,
        );
        let parsed = parse_support_bundle(v2.clone(), 4)
            .expect("protocol 1.4 accepts schema v2 support evidence");
        assert_eq!(
            parsed.schema_version,
            PREVIOUS_SUPPORT_BUNDLE_SCHEMA_VERSION
        );
        assert!(parsed.telemetry.is_some());
        assert!(matches!(
            parse_support_bundle(v2.clone(), 3),
            Err(ClientError::InvalidSupportBundle)
        ));
        assert!(matches!(
            parse_support_bundle(v2, 5),
            Err(ClientError::InvalidSupportBundle)
        ));

        let v3 = support_response_with_schema(
            valid_support_archive_v3(),
            SUPPORT_BUNDLE_SCHEMA_VERSION_V3,
        );
        let parsed = parse_support_bundle(v3.clone(), 5)
            .expect("protocol 1.5 accepts schema v3 support evidence");
        assert_eq!(parsed.schema_version, SUPPORT_BUNDLE_SCHEMA_VERSION_V3);
        assert!(parsed.telemetry.is_some());
        assert!(matches!(
            parse_support_bundle(v3.clone(), 4),
            Err(ClientError::InvalidSupportBundle)
        ));
        assert!(matches!(
            parse_support_bundle(v3, 8),
            Err(ClientError::InvalidSupportBundle)
        ));

        let v4 = support_response_with_schema(
            valid_support_archive_v4(),
            SUPPORT_BUNDLE_SCHEMA_VERSION_V4,
        );
        let parsed = parse_support_bundle(v4.clone(), 8)
            .expect("protocol 1.8 accepts schema v4 support evidence");
        assert_eq!(parsed.schema_version, SUPPORT_BUNDLE_SCHEMA_VERSION_V4);
        assert!(parsed.telemetry.is_some());
        assert!(parsed.inventory.is_some());
        assert!(parsed.terminal_operations.is_empty());
        assert!(matches!(
            parse_support_bundle(v4, 5),
            Err(ClientError::InvalidSupportBundle)
        ));

        let v5 = support_response_with_schema(
            valid_support_archive_v5(),
            SUPPORT_BUNDLE_SCHEMA_VERSION_V5,
        );
        let parsed = parse_support_bundle(v5.clone(), 12)
            .expect("protocol 1.12 accepts schema v5 support evidence");
        assert_eq!(parsed.schema_version, SUPPORT_BUNDLE_SCHEMA_VERSION_V5);
        assert_eq!(
            parsed
                .inventory
                .as_ref()
                .and_then(|inventory| inventory.storage.active_generation_bytes),
            Some(0)
        );
        assert!(matches!(
            parse_support_bundle(v5, 11),
            Err(ClientError::InvalidSupportBundle)
        ));

        let v6_archive = valid_support_archive_v6();
        let v6 = support_response_with_schema(v6_archive.clone(), SUPPORT_BUNDLE_SCHEMA_VERSION_V6);
        let parsed = parse_support_bundle(v6.clone(), 13)
            .expect("protocol 1.13 accepts schema v6 support evidence");
        assert_eq!(parsed.schema_version, SUPPORT_BUNDLE_SCHEMA_VERSION_V6);
        assert_eq!(parsed.archive, v6_archive);
        assert_eq!(
            parsed
                .inventory
                .as_ref()
                .and_then(|inventory| inventory.storage.catalog_accounted_bytes),
            None
        );
        assert_eq!(
            parsed
                .inventory
                .as_ref()
                .map(|inventory| inventory.languages.len()),
            Some(1)
        );
        assert!(matches!(
            parse_support_bundle(v6, 12),
            Err(ClientError::InvalidSupportBundle)
        ));

        let v7 = support_response_with_schema(
            valid_support_archive_v7(),
            SUPPORT_BUNDLE_SCHEMA_VERSION_V7,
        );
        let parsed = parse_support_bundle(v7.clone(), 14)
            .expect("protocol 1.14 accepts schema v7 support evidence");
        assert_eq!(parsed.schema_version, SUPPORT_BUNDLE_SCHEMA_VERSION_V7);
        assert_eq!(
            parsed
                .inventory
                .as_ref()
                .and_then(|inventory| inventory.storage.accounting_state),
            Some(SupportStorageAccountingState::Unavailable)
        );
        assert_eq!(
            parsed
                .inventory
                .as_ref()
                .and_then(|inventory| inventory.storage.catalog_accounted_bytes),
            None
        );
        assert!(matches!(
            parse_support_bundle(v7, 13),
            Err(ClientError::InvalidSupportBundle)
        ));

        let v8 = support_response_with_schema(
            valid_support_archive_v8(),
            SUPPORT_BUNDLE_SCHEMA_VERSION_V8,
        );
        let parsed = parse_support_bundle(v8.clone(), 15)
            .expect("protocol 1.15 accepts schema v8 support evidence");
        assert_eq!(parsed.schema_version, SUPPORT_BUNDLE_SCHEMA_VERSION_V8);
        assert_eq!(
            parsed
                .inventory
                .as_ref()
                .and_then(|inventory| inventory.repository_capacity.as_ref())
                .map(|capacity| capacity.registered_repository_count),
            Some(2)
        );
        assert!(matches!(
            parse_support_bundle(v8, 14),
            Err(ClientError::InvalidSupportBundle)
        ));
        assert!(matches!(
            parse_support_bundle(support_response(valid_support_archive()), 4),
            Err(ClientError::InvalidSupportBundle)
        ));
    }

    #[test]
    fn support_bundle_v9_requires_its_negotiated_complete_table() {
        let response = support_response_with_schema(
            valid_support_archive_v9(),
            CURRENT_SUPPORT_BUNDLE_SCHEMA_VERSION,
        );
        let parsed =
            parse_support_bundle(response.clone(), 29).expect("complete v9 archive decodes");
        let inventory = parsed.inventory.expect("v9 includes inventory");
        assert_eq!(inventory.language_capabilities_total, Some(1));
        assert_eq!(inventory.languages.len(), 1);
        assert!(matches!(
            parse_support_bundle(response, 28),
            Err(ClientError::InvalidSupportBundle)
        ));
        let legacy = support_response_with_schema(
            valid_support_archive_v8(),
            SUPPORT_BUNDLE_SCHEMA_VERSION_V8,
        );
        assert!(matches!(
            parse_support_bundle(legacy, 29),
            Err(ClientError::InvalidSupportBundle)
        ));
    }

    #[test]
    fn support_bundle_decoder_requires_canonical_zip_bytes() {
        let canonical = valid_support_archive();
        let mut trailing = canonical.clone();
        trailing.extend_from_slice(b"source-bearing trailing bytes");
        for archive in [
            trailing,
            with_archive_comment(canonical.clone()),
            with_first_entry_comment(canonical.clone()),
            with_first_entry_extra_field(canonical),
        ] {
            assert!(matches!(
                parse_support_bundle(support_response(archive), 3),
                Err(ClientError::InvalidSupportBundle)
            ));
        }
    }

    #[test]
    fn protocol_negotiation_rejects_obsolete_minor_and_unknown_major() {
        for version in [
            common::ContractVersion { major: 1, minor: 0 },
            common::ContractVersion { major: 2, minor: 0 },
        ] {
            let rejected = validate_server_hello(
                &daemon::ServerHello {
                    selected_protocol: Some(version),
                    capabilities: Vec::new(),
                    error: None,
                    instance_nonce: vec![7; 16],
                },
                [7; 16],
            );

            assert!(matches!(rejected, Err(ClientError::ProtocolMismatch)));
        }
    }

    #[test]
    fn public_error_decoder_preserves_message_and_retry_delay() {
        let parsed = parse_public_error_for_minor(
            common::PublicError {
                code: common::ErrorCode::ProtocolMismatch as i32,
                message: "client protocol range is missing".to_owned(),
                retryable: true,
                retry_after_ms: Some(250),
                repository: None,
                operation: None,
                generation: None,
                details: Default::default(),
                next_actions: vec![common::NextAction {
                    kind: common::next_action::Kind::SelectSupportedVersion as i32,
                    field: None,
                    configuration_key: None,
                }],
            },
            CURRENT_PROTOCOL_MINOR,
        )
        .expect("valid public error decodes");

        assert_eq!(parsed.message(), "client protocol range is missing");
        assert!(parsed.retryable());
        assert_eq!(parsed.retry_after_ms(), Some(250));
        assert_eq!(parsed.next_actions(), &[NextAction::SelectSupportedVersion]);
    }

    #[test]
    fn readiness_probe_preserves_protocol_and_security_failures() {
        let endpoint = test_endpoint("protocol");
        let client = Client::new(endpoint, [1; 16], [2; 16]);
        let identity = ReadyDaemonIdentity {
            pid: 1,
            instance_nonce: [1; 16],
        };
        assert!(matches!(
            classify_health_probe(client, identity, Err(ClientError::ProtocolMismatch)),
            Err(ClientError::ProtocolMismatch)
        ));
    }

    #[test]
    fn readiness_probe_preserves_recovering_client_for_typed_requests() {
        let client = Client::new(test_endpoint("recovery"), [1; 16], [2; 16]);
        let identity = ReadyDaemonIdentity {
            pid: 1,
            instance_nonce: [1; 16],
        };
        let probe = classify_health_probe(
            client,
            identity,
            Ok(Health {
                ready: false,
                active_operations: 0,
                admitted_operations: 0,
                protocol_version: "1.8".to_owned(),
                lifecycle: DaemonLifecycle::Starting,
                accepting_operations: false,
                active_connections: 0,
                connection_limit: 16,
                queued_operations: 0,
                running_operations: 0,
                operation_queue_limit: 64,
                journal_healthy: true,
                catalog_status: HealthStatus::Healthy,
                catalog_schema_version: 1,
                generation_status: HealthStatus::Unavailable,
                adapter_status: HealthStatus::Healthy,
                watcher_status: HealthStatus::NotConfigured,
                resource_pressure: ResourcePressure::Normal,
                endpoint_status: HealthStatus::Healthy,
                endpoint_schema_version: 2,
            }),
        )
        .expect("published recovering endpoint remains observable");

        let ProbeOutcome::Recovering(recovering) = probe else {
            panic!("recovering endpoint remains connectable");
        };
        assert_eq!(recovering.identity, identity);
    }

    #[test]
    fn readiness_probe_accepts_degraded_last_good_generation() {
        let client = Client::new(test_endpoint("degraded"), [1; 16], [2; 16]);
        let identity = ReadyDaemonIdentity {
            pid: 1,
            instance_nonce: [1; 16],
        };
        let mut health = diagnostic_health(HealthStatus::Healthy);
        health.generation_status = HealthStatus::Degraded;

        let probe = classify_health_probe(client, identity, Ok(health))
            .expect("degraded last-good generation remains ready");

        assert!(matches!(probe, ProbeOutcome::Ready(_)));
    }

    #[test]
    fn readiness_probe_only_treats_connection_absence_as_unavailable() {
        let endpoint = test_endpoint("absent");
        let client = Client::new(endpoint, [1; 16], [2; 16]);
        let identity = ReadyDaemonIdentity {
            pid: 1,
            instance_nonce: [1; 16],
        };
        let unavailable = classify_health_probe(
            client,
            identity,
            Err(ClientError::Ipc(IpcError::Transport(io::Error::new(
                io::ErrorKind::NotFound,
                "fixture is absent",
            )))),
        )
        .expect("absence is retryable");
        assert!(matches!(unavailable, ProbeOutcome::Unavailable));

        let endpoint = test_endpoint("busy");
        let client = Client::new(endpoint, [1; 16], [2; 16]);
        let unavailable = classify_health_probe(
            client,
            identity,
            Err(ClientError::Ipc(IpcError::Transport(io::Error::new(
                io::ErrorKind::WouldBlock,
                "fixture has no available pipe instance",
            )))),
        )
        .expect("temporary endpoint contention is retryable");
        assert!(matches!(unavailable, ProbeOutcome::Unavailable));

        let endpoint = test_endpoint("nonce");
        let client = Client::new(endpoint, [1; 16], [2; 16]);
        assert!(matches!(
            classify_health_probe(client, identity, Err(ClientError::NonceMismatch)),
            Err(ClientError::NonceMismatch)
        ));
    }

    #[test]
    fn public_error_decoder_rejects_source_shaped_message() {
        let result = parse_public_error_for_minor(
            common::PublicError {
                code: common::ErrorCode::Internal as i32,
                message: "/home/person/secret.rs".to_owned(),
                retryable: false,
                retry_after_ms: None,
                repository: None,
                operation: None,
                generation: None,
                details: Default::default(),
                next_actions: Vec::new(),
            },
            CURRENT_PROTOCOL_MINOR,
        );

        assert!(matches!(result, Err(ClientError::InvalidPublicError)));
    }

    #[test]
    fn public_error_decoder_accepts_every_registered_code_and_additive_detail() {
        for definition in rootlight_error::ERROR_REGISTRY {
            let parsed = parse_public_error_for_minor(
                common::PublicError {
                    code: definition.wire_number,
                    message: definition.message.to_owned(),
                    retryable: definition.retryable,
                    retry_after_ms: None,
                    repository: None,
                    operation: None,
                    generation: None,
                    details: [(
                        "extension_flag".to_owned(),
                        common::PublicValue {
                            value: Some(common::public_value::Value::Boolean(true)),
                        },
                    )]
                    .into(),
                    next_actions: Vec::new(),
                },
                CURRENT_PROTOCOL_MINOR,
            )
            .expect("registered code with additive detail decodes");

            assert_eq!(parsed.code(), definition.code);
            assert_eq!(parsed.message(), definition.message);
            assert_eq!(parsed.details().len(), 1);
        }

        let unknown = parse_public_error_for_minor(
            common::PublicError {
                code: 23,
                message: "unknown error code".to_owned(),
                retryable: false,
                retry_after_ms: None,
                repository: None,
                operation: None,
                generation: None,
                details: Default::default(),
                next_actions: Vec::new(),
            },
            CURRENT_PROTOCOL_MINOR,
        );
        assert!(matches!(unknown, Err(ClientError::InvalidPublicError)));
    }

    #[test]
    fn completeness_from_older_or_unknown_peers_fails_closed() {
        let absent = parse_result_completeness(None, Some(false), false)
            .expect("an older response remains readable");
        assert_eq!(absent.state, ResultCompletenessState::Indeterminate);
        assert_eq!(absent.continuation, ContinuationAvailability::Unavailable);

        let unknown = parse_result_completeness(
            Some(daemon::FirstSliceCompleteness {
                state: i32::MAX,
                limiting_resources: Vec::new(),
                continuation: i32::MAX,
                guidance: Vec::new(),
            }),
            None,
            true,
        )
        .expect("an additive peer state remains readable");
        assert_eq!(unknown.state, ResultCompletenessState::Indeterminate);
        assert_eq!(unknown.continuation, ContinuationAvailability::Available);
        assert_eq!(unknown.guidance, vec![ContinuationGuidance::UseCursor]);
    }

    #[test]
    fn completeness_rejects_optimistic_or_ambiguous_records() {
        let truncated_without_resource = daemon::FirstSliceCompleteness {
            state: daemon::FirstSliceCompletenessState::FirstSliceCompletenessTruncated as i32,
            limiting_resources: Vec::new(),
            continuation:
                daemon::FirstSliceContinuationAvailability::FirstSliceContinuationUnavailable as i32,
            guidance: vec![
                daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceNarrowScope as i32,
            ],
        };
        assert!(matches!(
            parse_result_completeness(Some(truncated_without_resource), Some(true), false),
            Err(ClientError::InvalidResponseCorrelation)
        ));

        let duplicate_resources = daemon::FirstSliceCompleteness {
            state: daemon::FirstSliceCompletenessState::FirstSliceCompletenessTruncated as i32,
            limiting_resources: vec![
                daemon::FirstSliceLimitingResource {
                    kind: daemon::FirstSliceLimitingResourceKind::FirstSliceLimitRows as i32,
                    limit: Some(10),
                    observed: Some(10),
                },
                daemon::FirstSliceLimitingResource {
                    kind: daemon::FirstSliceLimitingResourceKind::FirstSliceLimitRows as i32,
                    limit: Some(20),
                    observed: Some(20),
                },
            ],
            continuation:
                daemon::FirstSliceContinuationAvailability::FirstSliceContinuationUnavailable as i32,
            guidance: vec![
                daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceNarrowScope as i32,
            ],
        };
        assert!(matches!(
            parse_result_completeness(Some(duplicate_resources), Some(true), false),
            Err(ClientError::InvalidResponseCorrelation)
        ));
    }

    #[test]
    fn completeness_cursor_and_legacy_projection_must_agree() {
        let page = daemon::FirstSliceCompleteness {
            state: daemon::FirstSliceCompletenessState::FirstSliceCompletenessTruncated as i32,
            limiting_resources: vec![daemon::FirstSliceLimitingResource {
                kind: daemon::FirstSliceLimitingResourceKind::FirstSliceLimitPageSize as i32,
                limit: Some(10),
                observed: Some(10),
            }],
            continuation:
                daemon::FirstSliceContinuationAvailability::FirstSliceContinuationAvailable as i32,
            guidance: vec![
                daemon::FirstSliceContinuationGuidance::FirstSliceGuidanceUseCursor as i32,
            ],
        };
        let parsed = parse_result_completeness(Some(page.clone()), Some(true), true)
            .expect("consistent page completeness validates");
        assert_eq!(parsed.state, ResultCompletenessState::Truncated);
        assert!(matches!(
            parse_result_completeness(Some(page.clone()), Some(false), true),
            Err(ClientError::InvalidResponseCorrelation)
        ));
        assert!(matches!(
            parse_result_completeness(Some(page), Some(true), false),
            Err(ClientError::InvalidResponseCorrelation)
        ));
    }

    #[test]
    fn every_wire_limiting_resource_has_a_stable_client_mapping() {
        let cases = [
            (
                daemon::FirstSliceLimitingResourceKind::FirstSliceLimitRows,
                LimitingResourceKind::Rows,
            ),
            (
                daemon::FirstSliceLimitingResourceKind::FirstSliceLimitEdges,
                LimitingResourceKind::Edges,
            ),
            (
                daemon::FirstSliceLimitingResourceKind::FirstSliceLimitResults,
                LimitingResourceKind::Results,
            ),
            (
                daemon::FirstSliceLimitingResourceKind::FirstSliceLimitDepth,
                LimitingResourceKind::Depth,
            ),
            (
                daemon::FirstSliceLimitingResourceKind::FirstSliceLimitPaths,
                LimitingResourceKind::Paths,
            ),
            (
                daemon::FirstSliceLimitingResourceKind::FirstSliceLimitSourceBytes,
                LimitingResourceKind::SourceBytes,
            ),
            (
                daemon::FirstSliceLimitingResourceKind::FirstSliceLimitResponseBytes,
                LimitingResourceKind::ResponseBytes,
            ),
            (
                daemon::FirstSliceLimitingResourceKind::FirstSliceLimitMemoryBytes,
                LimitingResourceKind::MemoryBytes,
            ),
            (
                daemon::FirstSliceLimitingResourceKind::FirstSliceLimitDeadline,
                LimitingResourceKind::Deadline,
            ),
            (
                daemon::FirstSliceLimitingResourceKind::FirstSliceLimitEstimatedTokens,
                LimitingResourceKind::EstimatedTokens,
            ),
            (
                daemon::FirstSliceLimitingResourceKind::FirstSliceLimitCancellation,
                LimitingResourceKind::Cancellation,
            ),
            (
                daemon::FirstSliceLimitingResourceKind::FirstSliceLimitCapability,
                LimitingResourceKind::Capability,
            ),
            (
                daemon::FirstSliceLimitingResourceKind::FirstSliceLimitCoverage,
                LimitingResourceKind::Coverage,
            ),
            (
                daemon::FirstSliceLimitingResourceKind::FirstSliceLimitPageSize,
                LimitingResourceKind::PageSize,
            ),
        ];
        for (wire, expected) in cases {
            assert_eq!(parse_limiting_resource_kind(wire as i32), Some(expected));
        }
        assert_eq!(
            parse_limiting_resource_kind(
                daemon::FirstSliceLimitingResourceKind::FirstSliceLimitUnspecified as i32
            ),
            None
        );
    }

    #[test]
    fn full_diagnostics_are_bounded_and_failed_recovery_dominates() {
        let report = build_full_diagnostics(
            test_repository(),
            &diagnostic_health(HealthStatus::Healthy),
            diagnostic_quick(),
            &diagnostic_repository_status(),
            &diagnostic_support(SupportChecksumStatus::Verified, vec![failed_recovery()]),
        )
        .expect("validated support evidence builds full diagnostics");

        assert_eq!(report.mode, DiagnosticsMode::Full);
        assert_eq!(report.overall_status, HealthStatus::Failed);
        assert_eq!(report.repository, Some(test_repository()));
        assert!(report.bounded);
        assert!(!report.contains_source);
        assert_eq!(report.observations.len(), 7);
        let recovery = report
            .observations
            .iter()
            .find(|observation| observation.check == DiagnosticsCheck::Recovery)
            .expect("full diagnostics include recovery");
        assert_eq!(recovery.status, HealthStatus::Failed);
        assert_eq!(recovery.measurements.get("failed"), Some(&1));
        let encoded = serde_json::to_vec(&report).expect("diagnostics serialize");
        assert!(encoded.len() < 16 * 1024);
        assert!(!encoded.windows(3).any(|window| window == br#"src"#));
        assert!(!encoded.windows(3).any(|window| window == b":\\"));
    }

    #[test]
    fn storage_scrub_fails_on_scoped_generation_checksum_mismatch() {
        let mut support = diagnostic_support(SupportChecksumStatus::Failed, Vec::new());
        let inventory = support
            .inventory
            .as_mut()
            .expect("diagnostic inventory exists");
        let predecessor = GenerationId::from_bytes([8; 20]);
        inventory.repositories[0].generation_count = 2;
        inventory
            .generations
            .push(rootlight_observability::SupportGenerationInventory {
                repository_id: support_evidence_id(test_repository().as_bytes()),
                generation_id: support_evidence_id(predecessor.as_bytes()),
                format_version: "1.2".to_owned(),
                checksum_status: SupportChecksumStatus::Verified,
                disk_bytes: 2_048,
                state: "superseded".to_owned(),
            });
        inventory.storage.active_generation_bytes = None;
        inventory.storage.predecessor_generation_bytes = None;
        inventory.storage.total_storage_bytes = Some(8_192);
        inventory.storage.catalog_accounted_bytes = Some(12_288);
        inventory.storage.admission_margin_bytes = Some(1024 * 1024);
        inventory.storage.effective_retention_generations = Some(8);
        inventory.storage.other_retained_generation_bytes = Some(1_024);
        inventory.storage.source_pool_bytes = Some(2_048);
        inventory.storage.shared_bytes = Some(512);
        inventory.storage.repository_overhead_bytes = Some(256);
        inventory.storage.quarantine_bytes = Some(0);
        inventory.storage.pinned_bytes = Some(0);
        inventory.storage.pinning_supported = Some(false);
        inventory.storage.inflight_catalog_reservation_bytes = Some(128);
        inventory.storage.inflight_repository_reservation_bytes = Some(64);
        inventory.storage.repository_headroom_bytes = Some(1024 * 1024);
        inventory.storage.catalog_headroom_bytes = Some(2 * 1024 * 1024);
        inventory.storage.filesystem_headroom_bytes = Some(3 * 1024 * 1024);
        inventory.storage.accounting_state = Some(SupportStorageAccountingState::Reconciled);
        inventory.storage.maximum_repository_storage_bytes = Some(16 * 1024 * 1024);
        inventory.storage.maximum_durable_catalog_bytes = Some(64 * 1024 * 1024);
        inventory.storage.minimum_free_disk_bytes = Some(1024 * 1024);
        inventory.storage.source_reservation_factor = Some(2);
        inventory.storage.oracle_reservation_factor = Some(3);
        let mut status = diagnostic_repository_status();
        status.active_parent_generation = Some(predecessor);
        let report = build_storage_diagnostics(
            test_repository(),
            true,
            HealthStatus::Healthy,
            diagnostic_quick(),
            &status,
            &support,
        )
        .expect("validated support evidence builds storage diagnostics");

        assert_eq!(report.mode, DiagnosticsMode::Storage);
        assert_eq!(report.overall_status, HealthStatus::Failed);
        assert!(report.scrub);
        assert_eq!(report.observations.len(), 5);
        let checksums = report
            .observations
            .iter()
            .find(|observation| observation.check == DiagnosticsCheck::GenerationChecksums)
            .expect("storage diagnostics include generation checksums");
        assert_eq!(checksums.status, HealthStatus::Failed);
        assert_eq!(checksums.measurements.get("failed"), Some(&1));
        let accounting = report
            .observations
            .iter()
            .find(|observation| observation.check == DiagnosticsCheck::TemporaryStorage)
            .expect("storage diagnostics include accounting");
        assert_eq!(
            accounting.measurements.get("active_generation_bytes"),
            Some(&4096)
        );
        assert_eq!(
            accounting.measurements.get("predecessor_generation_bytes"),
            Some(&2048)
        );
        assert_eq!(
            accounting.measurements.get("total_storage_bytes"),
            Some(&8192)
        );
        assert_eq!(
            accounting.measurements.get("catalog_accounted_bytes"),
            Some(&12_288)
        );
        assert_eq!(
            accounting
                .measurements
                .get("effective_retention_generations"),
            Some(&8)
        );
        assert_eq!(
            accounting.measurements.get("source_pool_bytes"),
            Some(&2048)
        );
        assert_eq!(accounting.measurements.get("shared_bytes"), Some(&512));
        assert_eq!(
            accounting.measurements.get("accounting_reconciled"),
            Some(&1)
        );
        assert_eq!(
            accounting
                .measurements
                .get("inflight_catalog_reservation_bytes"),
            Some(&128)
        );
        assert_eq!(
            accounting
                .measurements
                .get("inflight_repository_reservation_bytes"),
            Some(&64)
        );
        let policy = report
            .observations
            .iter()
            .find(|observation| observation.check == DiagnosticsCheck::StoragePolicy)
            .expect("storage diagnostics include durable policy");
        assert_eq!(
            policy.measurements.get("maximum_durable_catalog_bytes"),
            Some(&(64 * 1024 * 1024))
        );
        assert_eq!(
            policy.measurements.get("source_reservation_factor"),
            Some(&2)
        );
    }

    #[test]
    fn adapter_diagnostics_use_validated_language_and_isolation_evidence() {
        assert_eq!(
            normalize_diagnostic_language(" C++ ").expect("language label validates"),
            "c++"
        );
        assert!(matches!(
            normalize_diagnostic_language("../rust"),
            Err(ClientError::InvalidDiagnosticsScope)
        ));

        let mut support = diagnostic_support(SupportChecksumStatus::Verified, Vec::new());
        support
            .inventory
            .as_mut()
            .expect("diagnostic inventory exists")
            .adapters = vec![rootlight_observability::SupportAdapterInventory {
            name: "rootlight-adapter-treesitter".to_owned(),
            version: Some("0.1.0".to_owned()),
            languages: vec!["rust".to_owned()],
            available: true,
            isolated: false,
            binary_sha256: None,
            artifact_sha256: None,
        }];
        let report = build_adapter_diagnostics(
            "rust".to_owned(),
            &diagnostic_health(HealthStatus::Healthy),
            &support,
        )
        .expect("validated support evidence builds adapter diagnostics");

        assert_eq!(report.mode, DiagnosticsMode::Adapter);
        assert_eq!(report.language.as_deref(), Some("rust"));
        assert_eq!(report.overall_status, HealthStatus::Degraded);
        assert_eq!(report.observations.len(), 2);
        assert_eq!(
            report.observations[1].check,
            DiagnosticsCheck::AdapterIsolation
        );
        assert_eq!(report.observations[1].status, HealthStatus::Degraded);
    }

    #[test]
    fn network_audit_propagates_endpoint_ownership_failure() {
        let report = build_network_diagnostics(&diagnostic_health(HealthStatus::Failed));

        assert_eq!(report.mode, DiagnosticsMode::NetworkAudit);
        assert_eq!(report.overall_status, HealthStatus::Failed);
        assert_eq!(report.observations.len(), 2);
        assert_eq!(
            report.observations[0].check,
            DiagnosticsCheck::EndpointOwnership
        );
        assert_eq!(
            report.observations[1].measurements.get("default_deny"),
            Some(&1)
        );
        assert!(report.bounded);
        assert!(!report.contains_source);
    }

    #[test]
    fn scoped_support_validation_rejects_cross_repository_evidence() {
        let mut support = diagnostic_support(SupportChecksumStatus::Verified, Vec::new());
        validate_scoped_support_bundle(&support, test_repository())
            .expect("exact repository evidence validates");

        support
            .inventory
            .as_mut()
            .expect("diagnostic inventory exists")
            .generations
            .push(rootlight_observability::SupportGenerationInventory {
                repository_id: support_evidence_id(RepositoryId::from_bytes([9; 16]).as_bytes()),
                generation_id: support_evidence_id(GenerationId::from_bytes([9; 20]).as_bytes()),
                format_version: "1.2".to_owned(),
                checksum_status: SupportChecksumStatus::Verified,
                disk_bytes: 1,
                state: "published".to_owned(),
            });
        assert!(matches!(
            validate_scoped_support_bundle(&support, test_repository()),
            Err(ClientError::InvalidSupportBundle)
        ));
    }
    #[test]
    fn source_transport_duration_preserves_omission_explicit_values_and_legacy_peers() {
        let request =
            daemon::request_envelope::Request::SourceRead(daemon::SourceReadRequest::default());
        assert_eq!(
            source_transport_timeout(&request, RequestOptions::new(), 28),
            None
        );
        assert_eq!(
            source_transport_timeout(&request, RequestOptions::new(), 27),
            Some(DEFAULT_REQUEST_TIMEOUT)
        );
        for duration in [Duration::from_secs(2), DEFAULT_REQUEST_TIMEOUT] {
            let options =
                RequestOptions::new().with_timeout(RequestTimeout::new(duration).unwrap());
            assert_eq!(
                source_transport_timeout(&request, options, 28),
                Some(duration)
            );
        }
        let health = daemon::request_envelope::Request::Health(daemon::HealthRequest {});
        assert_eq!(
            source_transport_timeout(&health, RequestOptions::new(), 28),
            Some(DEFAULT_REQUEST_TIMEOUT)
        );
        let legacy = EffectiveBudget::new(valid_effective_budget_limits()).unwrap();
        assert_eq!(legacy.source_verification_duration_explicit(), None);
        assert_eq!(
            source_transport_timeout(
                &request,
                RequestOptions::new().with_effective_budget(legacy),
                28
            ),
            Some(DEFAULT_REQUEST_TIMEOUT)
        );
        for explicit in [false, true] {
            let budget = legacy.with_source_verification_duration_explicit(explicit);
            let options = RequestOptions::new().with_effective_budget(budget);
            assert_eq!(
                source_transport_timeout(&request, options, 28),
                explicit.then_some(DEFAULT_REQUEST_TIMEOUT)
            );
            let wire = effective_budget_to_wire(Some(budget), None)
                .unwrap()
                .unwrap();
            assert_eq!(wire.source_verification_duration_explicit, Some(explicit));
            assert!(matches!(
                ensure_effective_budget_supported(Some(&wire), 27),
                Err(ClientError::ProtocolFeatureUnavailable)
            ));
            assert!(ensure_effective_budget_supported(Some(&wire), 28).is_ok());
            assert_eq!(
                source_transport_timeout(&health, options, 28),
                Some(DEFAULT_REQUEST_TIMEOUT)
            );
        }
    }
    #[tokio::test]
    async fn source_transport_waits_beyond_five_seconds_only_when_duration_is_omitted() {
        for explicit_seconds in [None, Some(2), Some(5)] {
            let (_temporary, endpoint) = async_test_endpoint("source-omitted-duration");
            let listener = AsyncLocalListener::bind(endpoint.clone()).unwrap();
            let instance_nonce = [31; 16];
            let client = Client::new(endpoint, instance_nonce, [32; 16]);
            let source = test_source(4, 0, 3);
            let response = wire_source_read(&source);
            let server = tokio::spawn(async move {
                let (mut stream, request) = receive_async_request(&listener, instance_nonce).await;
                assert_eq!(request.timeout_ms.is_some(), explicit_seconds.is_some());
                tokio::time::sleep(Duration::from_millis(5_200)).await;
                let sent = write_response_async(
                    FrameCodec::default(),
                    &mut stream,
                    &daemon::ResponseEnvelope {
                        request_id: request.request_id,
                        response: Some(daemon::response_envelope::Response::SourceRead(response)),
                    },
                )
                .await;
                if explicit_seconds.is_none() {
                    sent.unwrap();
                }
            });
            let mut options = RequestOptions::new();
            if let Some(seconds) = explicit_seconds {
                options = options
                    .with_timeout(RequestTimeout::new(Duration::from_secs(seconds)).unwrap());
            }
            let started = std::time::Instant::now();
            let result = client
                .source_read_async_with_options(
                    test_repository(),
                    GenerationSelector::Active,
                    &[source],
                    options,
                )
                .await;
            if explicit_seconds.is_none() {
                result.unwrap();
                assert!(started.elapsed() >= Duration::from_secs(5));
            } else {
                assert!(matches!(result, Err(ClientError::RequestTimedOut)));
            }
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn source_transport_legacy_peer_keeps_default_and_rejects_new_omission_marker() {
        for explicit_omission in [false, true] {
            let (_temporary, endpoint) = async_test_endpoint("source-legacy-duration");
            let listener = AsyncLocalListener::bind(endpoint.clone()).unwrap();
            let instance_nonce = [33; 16];
            let client = Client::new(endpoint, instance_nonce, [34; 16]);
            let source = test_source(4, 0, 3);
            let response = wire_source_read(&source);
            let server = tokio::spawn(async move {
                let mut stream = listener
                    .accept_timeout(Duration::from_secs(2))
                    .await
                    .unwrap();
                read_client_hello_async(FrameCodec::default(), &mut stream)
                    .await
                    .unwrap();
                let mut hello = async_server_hello(instance_nonce);
                hello.selected_protocol.as_mut().unwrap().minor = 27;
                write_server_hello_async(FrameCodec::default(), &mut stream, &hello)
                    .await
                    .unwrap();
                let request = read_request_async(FrameCodec::default(), &mut stream).await;
                if explicit_omission {
                    assert!(
                        request.is_err(),
                        "new omission semantics cannot be silently dropped"
                    );
                } else {
                    let request = request.unwrap();
                    assert!(
                        request
                            .timeout_ms
                            .is_some_and(|millis| millis > 0 && millis <= 5_000)
                    );
                    write_response_async(
                        FrameCodec::default(),
                        &mut stream,
                        &daemon::ResponseEnvelope {
                            request_id: request.request_id,
                            response: Some(daemon::response_envelope::Response::SourceRead(
                                response,
                            )),
                        },
                    )
                    .await
                    .unwrap();
                }
            });
            let mut options = RequestOptions::new();
            if explicit_omission {
                options = options.with_effective_budget(
                    EffectiveBudget::new(valid_effective_budget_limits())
                        .unwrap()
                        .with_source_verification_duration_explicit(false),
                );
            }
            let result = client
                .source_read_async_with_options(
                    test_repository(),
                    GenerationSelector::Active,
                    &[source],
                    options,
                )
                .await;
            if explicit_omission {
                assert!(matches!(
                    result,
                    Err(ClientError::ProtocolFeatureUnavailable)
                ));
            } else {
                result.unwrap();
            }
            server.await.unwrap();
        }
    }
}

#[cfg(test)]
mod code_occurrences_tests;
