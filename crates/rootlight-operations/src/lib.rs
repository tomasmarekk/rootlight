//! Durable bounded operation lifecycle and catalog-writer arbitration.
//!
//! This crate owns immutable submission metadata, monotonic lifecycle updates,
//! restart classification, bounded SQLite retention, and one-writer locking.

#![forbid(unsafe_code)]

mod repair;

pub use repair::{
    GenerationRepairCandidate, MAX_REPAIR_CANDIDATES, MAX_REPAIR_REQUIRED_BYTES,
    REPAIR_SCHEMA_VERSION, RepairAction, RepairBlockReason, RepairCatalogStatus, RepairError,
    RepairPlan, RepairPlanStatus, RepairRollback, RepairWrite, RepairWriteKind,
    plan_catalog_repair,
};

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, TryLockError},
    io,
    mem::size_of,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub use rootlight_cancel::{Cancellation, CancellationReason};
use rootlight_crypto::Sha256;
use rootlight_error::PublicError;
use rootlight_ids::{FactId, FileId, GenerationId, OperationId, RepositoryId};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction,
    config::DbConfig,
    hooks::{AuthAction, Authorization},
    params,
};

/// Maximum terminal operation records retained after pruning.
pub const MAX_OPERATION_HISTORY: usize = 10_000;
/// Maximum nonterminal records admitted across one catalog.
pub const MAX_NONTERMINAL_OPERATIONS: u32 = 65_536;
/// Maximum total rows accepted from one operation catalog.
pub const MAX_OPERATION_ROWS: usize = MAX_OPERATION_HISTORY + 65_536;
/// Maximum serialized public error retained for one terminal operation.
pub const MAX_PUBLIC_ERROR_BYTES: usize = 16 * 1024;
/// Maximum recent terminal operation records exposed to one support snapshot.
pub const MAX_RECENT_TERMINAL_OPERATIONS: usize = 32;
/// Maximum accepted size of the main SQLite catalog before opening it.
pub const MAX_CATALOG_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum accepted size of the SQLite write-ahead log before opening a catalog.
pub const MAX_CATALOG_WAL_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum accepted size of SQLite's shared-memory sidecar before opening a catalog.
pub const MAX_CATALOG_SHM_BYTES: u64 = 8 * 1024 * 1024;
/// Minimum bundled SQLite version required by the P1 catalog.
pub const MIN_SQLITE_VERSION_NUMBER: i32 = 3_051_003;
/// Current operation-journal schema version.
pub const OPERATION_SCHEMA_VERSION: u32 = 5;
/// SQLite application identifier for Rootlight's per-user catalog.
pub const CATALOG_APPLICATION_ID: u32 = 0x5254_4c54;
/// Bounded wait for transient catalog contention.
pub const CATALOG_BUSY_TIMEOUT: Duration = Duration::from_millis(250);

const OPERATION_SCHEMA_MIGRATION_ID: u32 = 5;
// SHA-256 of the three canonical schema statements in `migration_checksum_input`;
// change this reviewed ledger value rather than silently accepting schema drift.
const OPERATION_SCHEMA_MIGRATION_CHECKSUM: [u8; 32] = [
    0x19, 0xd2, 0xfb, 0xf2, 0x4b, 0xdc, 0x3a, 0x99, 0x99, 0x7e, 0x15, 0x0a, 0x17, 0x43, 0x72, 0xe1,
    0x10, 0x43, 0x65, 0xb9, 0xd3, 0x15, 0xcc, 0x6d, 0x85, 0x93, 0x47, 0xfc, 0x3a, 0xd0, 0xba, 0x73,
];
const VERSION_FOUR_MIGRATION_ID: u32 = 4;
const VERSION_FOUR_MIGRATION_CHECKSUM: [u8; 32] = [
    0x87, 0xc2, 0xa3, 0x13, 0xeb, 0x69, 0x7e, 0x2d, 0x12, 0x4d, 0x86, 0x95, 0x0d, 0x44, 0x15, 0xca,
    0x0b, 0x7f, 0x5c, 0x8d, 0xea, 0x0a, 0x41, 0xa8, 0xe1, 0xc5, 0x9d, 0xfa, 0xff, 0x6f, 0x94, 0xd3,
];
const VERSION_THREE_MIGRATION_ID: u32 = 3;
const VERSION_THREE_MIGRATION_CHECKSUM: [u8; 32] = [
    0x7e, 0x4d, 0xbe, 0x02, 0x6e, 0x5d, 0x52, 0x66, 0xf2, 0x65, 0x18, 0xec, 0x94, 0x92, 0x59, 0x97,
    0xc5, 0x3e, 0x7b, 0x45, 0x6f, 0x23, 0x54, 0x80, 0xd2, 0x65, 0xdf, 0xeb, 0xb9, 0xc7, 0x1a, 0xaf,
];
const VERSION_TWO_MIGRATION_ID: u32 = 2;
const VERSION_TWO_MIGRATION_CHECKSUM: [u8; 32] = [
    0x38, 0x93, 0xf3, 0xf0, 0x33, 0x07, 0xb8, 0x8e, 0x9c, 0x15, 0x64, 0xa5, 0x53, 0x6f, 0x76, 0x92,
    0x55, 0xe3, 0xbd, 0xc9, 0x36, 0x57, 0x73, 0x57, 0x4e, 0xfd, 0xfc, 0x8a, 0x09, 0xe6, 0x66, 0xfe,
];
// `application_meta` already belongs to schema two, so older schema-two binaries
// safely ignore this namespaced retry intent without a rollback-breaking DDL change.
const RELATIVE_TIMEOUT_META_PREFIX: &str = "operation_relative_timeout/";
const REPOSITORY_OPERATION_META_PREFIX: &str = "operation_repository_context/";
// A sidecar keeps the frozen v1-v7 repository-context bytes rollback-readable.
const REPOSITORY_OPERATION_PLANNING_META_PREFIX: &str = "operation_repository_planning/";
const VERSION_FIVE_REPOSITORY_OPERATION_CONTEXT_VERSION: u8 = 5;
const VERSION_SIX_REPOSITORY_OPERATION_CONTEXT_VERSION: u8 = 6;
const REPOSITORY_OPERATION_CONTEXT_VERSION: u8 = 7;
const LEGACY_REPOSITORY_OPERATION_CONTEXT_BYTES: usize = 71;
const VERSION_TWO_REPOSITORY_OPERATION_CONTEXT_BYTES: usize =
    LEGACY_REPOSITORY_OPERATION_CONTEXT_BYTES + 32;
const VERSION_THREE_REPOSITORY_OPERATION_CONTEXT_BYTES: usize =
    LEGACY_REPOSITORY_OPERATION_CONTEXT_BYTES + 1 + 32 + 1 + 20;
const VERSION_FOUR_REPOSITORY_OPERATION_CONTEXT_BYTES: usize =
    VERSION_THREE_REPOSITORY_OPERATION_CONTEXT_BYTES + 2 + (11 * size_of::<u64>());
const REPOSITORY_OPERATION_CONTEXT_BYTES: usize =
    VERSION_FOUR_REPOSITORY_OPERATION_CONTEXT_BYTES + size_of::<u64>();
const MAX_REPOSITORY_OPERATION_FACT_WORK_BYTES: usize = 16 * 1024;
/// Maximum fact-work groups retained in each durable collection.
pub const MAX_REPOSITORY_FACT_WORK_GROUPS: usize = 32;
/// Maximum distinct provider passes retained across both durable fact-work collections.
pub const MAX_REPOSITORY_FACT_WORK_PROVIDER_PASSES: usize = 16;
const MAX_REPOSITORY_FACT_WORK_PROVIDER_PASS_BYTES: usize = 128;
/// Maximum canonical identities sampled by one durable fact-work group.
pub const MAX_REPOSITORY_FACT_WORK_ID_SAMPLES: usize = 4;
const REPOSITORY_OPERATION_FACT_WORK_VERSION: u8 = 1;
/// Maximum dependency-key identities retained with pre-execution planning evidence.
pub const MAX_REPOSITORY_PLANNING_DEPENDENCY_KEYS: usize = 32;
const MAX_REPOSITORY_OPERATION_PLANNING_BYTES: usize = 1024;
const REPOSITORY_OPERATION_PLANNING_VERSION: u8 = 1;
const CONTROL_PROBE_PLAN_HASH: [u8; 32] = [0; 32];
const SYSTEM_CLIENT_INSTANCE_ID: [u8; 16] = [0; 16];
// Older journals used this marker before `error_json` stored typed public errors.
const LEGACY_PERSISTED_ERROR_SENTINEL: &str = "present";
const CATALOG_MUTATION_BATCH: usize = 256;
const MAX_RECOVERY_HISTORY_PER_REPOSITORY: usize = 4;

/// Checked client-declared identity carried over an OS-authorized local connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ClientInstanceId([u8; 16]);

impl ClientInstanceId {
    /// Reserved identity used only for internal legacy and standalone work.
    pub const SYSTEM: Self = Self(SYSTEM_CLIENT_INSTANCE_ID);

    /// Creates a non-reserved client-declared identity.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::InvalidClientInstanceId`] for the reserved zero value.
    pub fn new(bytes: [u8; 16]) -> Result<Self, OperationError> {
        if bytes == SYSTEM_CLIENT_INSTANCE_ID {
            return Err(OperationError::InvalidClientInstanceId);
        }
        Ok(Self(bytes))
    }

    /// Reconstructs an identity, including the reserved internal identity.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the stable binary representation.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 16] {
        self.0
    }
}

/// Named daemon authority for cancellation that does not originate from a
/// public cancel request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InternalCancellationAuthority {
    /// The owning client connection disappeared or abandoned its request.
    ClientDisconnect,
    /// The operation's authoritative deadline elapsed.
    Deadline,
    /// The daemon is shutting down or compensating abandoned work.
    Shutdown,
    /// A parent operation cancelled its dependent work.
    Parent,
    /// A bounded resource policy stopped the operation.
    ResourceLimit,
}

impl InternalCancellationAuthority {
    const fn reason(self) -> CancellationReason {
        match self {
            Self::ClientDisconnect => CancellationReason::ClientRequest,
            Self::Deadline => CancellationReason::DeadlineExceeded,
            Self::Shutdown => CancellationReason::Shutdown,
            Self::Parent => CancellationReason::ParentCancelled,
            Self::ResourceLimit => CancellationReason::ResourceLimit,
        }
    }
}

/// Authority presented to the atomic cancellation decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancellationAuthority {
    /// An authenticated client may cancel only operations it submitted.
    Client(ClientInstanceId),
    /// A named daemon lifecycle authority may cancel independent of ownership.
    Internal(InternalCancellationAuthority),
}

impl CancellationAuthority {
    const fn reason(self) -> CancellationReason {
        match self {
            Self::Client(_) => CancellationReason::ClientRequest,
            Self::Internal(authority) => authority.reason(),
        }
    }

    fn authorizes(self, owner: ClientInstanceId) -> bool {
        match self {
            Self::Client(actor) => actor == owner,
            Self::Internal(_) => true,
        }
    }
}

/// Canonical digest of immutable operation-plan inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PlanHash([u8; 32]);

impl PlanHash {
    /// Creates a plan hash from its canonical digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the canonical digest bytes.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 32] {
        self.0
    }
}

/// Durable operation kind supported by the current journal contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OperationKind {
    /// Deterministic infrastructure work used to prove lifecycle behavior.
    ControlProbe,
    /// Bounded repository indexing that may publish one immutable generation.
    RepositoryIndex,
    /// Durable restoration of repository generations into query-serving state.
    Recovery,
}

impl OperationKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::ControlProbe => "control_probe",
            Self::RepositoryIndex => "repository_index",
            Self::Recovery => "recovery",
        }
    }

    fn parse(value: &str) -> Result<Self, OperationError> {
        match value {
            "control_probe" => Ok(Self::ControlProbe),
            "repository_index" => Ok(Self::RepositoryIndex),
            "recovery" => Ok(Self::Recovery),
            _ => Err(OperationError::CorruptState),
        }
    }
}

/// Requested analysis mode retained with a repository-index operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RepositoryOperationMode {
    /// Publish structural coverage, then start a separately owned semantic refinement.
    Auto,
    /// Publish bounded structural coverage.
    Structural,
    /// Publish the best installed project-level semantic coverage.
    Deep,
}

impl RepositoryOperationMode {
    const fn tag(self) -> u8 {
        match self {
            Self::Auto => 3,
            Self::Structural => 1,
            Self::Deep => 2,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, OperationError> {
        match tag {
            1 => Ok(Self::Structural),
            2 => Ok(Self::Deep),
            3 => Ok(Self::Auto),
            _ => Err(OperationError::CorruptState),
        }
    }
}

/// Operation-local construction strategy retained as source-free evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

impl RepositoryBuildStrategy {
    const fn tag(self) -> u8 {
        match self {
            Self::Initial => 1,
            Self::DependencyDirected => 2,
            Self::ConservativeRepositoryRebuild => 3,
            Self::RetainedGeneration => 4,
            Self::CleanRebuild => 5,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, OperationError> {
        match tag {
            1 => Ok(Self::Initial),
            2 => Ok(Self::DependencyDirected),
            3 => Ok(Self::ConservativeRepositoryRebuild),
            4 => Ok(Self::RetainedGeneration),
            5 => Ok(Self::CleanRebuild),
            _ => Err(OperationError::CorruptState),
        }
    }

    fn from_v6_tag(tag: u8) -> Result<Self, OperationError> {
        match tag {
            1..=4 => Self::from_tag(tag),
            _ => Err(OperationError::CorruptState),
        }
    }
}

/// Source-free reason that fine-grained invalidation expanded to a full rebuild.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepositoryFallbackReason {
    /// A changed input had no declared dependent edge.
    MissingDependencyDeclaration,
    /// Fixed-point dependency traversal reached its configured work ceiling.
    ClosureWorkExceeded,
}

impl RepositoryFallbackReason {
    const fn tag(self) -> u8 {
        match self {
            Self::MissingDependencyDeclaration => 1,
            Self::ClosureWorkExceeded => 2,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, OperationError> {
        match tag {
            1 => Ok(Self::MissingDependencyDeclaration),
            2 => Ok(Self::ClosureWorkExceeded),
            _ => Err(OperationError::CorruptState),
        }
    }
}

/// One typed source-free dependency key selected by incremental planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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

impl RepositoryPlanningDependencyKey {
    const fn tag(self) -> u8 {
        match self {
            Self::FileContent(_) => 1,
            Self::FilePath(_) => 2,
            Self::FileParserRoute(_) => 15,
            Self::PublicSurface(_) => 3,
            Self::BodySummary(_) => 4,
            Self::ImportSet(_) => 5,
            Self::BuildTarget(_) => 6,
            Self::CompilerOptions(_) => 7,
            Self::DependencyVersion(_) => 8,
            Self::GrammarVersion(_) => 9,
            Self::AdapterVersion(_) => 10,
            Self::ResolverVersion => 11,
            Self::ConfigurationRevision => 12,
            Self::SearchRevision => 13,
            Self::DerivedPlan(_) => 14,
        }
    }
}

/// Bounded canonical identities for dependency keys that selected a closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryPlanningDependencyKeys {
    /// Exact number of selected dependency keys.
    pub total: u64,
    /// Canonical ascending identity sample.
    pub samples: Vec<RepositoryPlanningDependencyKey>,
    /// Whether the sample contains every selected key.
    pub complete: bool,
}

/// Durable source-free estimates selected before repository fact construction.
#[derive(Debug, Clone, PartialEq, Eq)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RepositoryFactWorkDisposition {
    /// The scope was selected for rebuilding.
    Rebuild,
    /// Existing work was retained after a complete dependency match.
    Reuse,
}

impl RepositoryFactWorkDisposition {
    const fn tag(self) -> u8 {
        match self {
            Self::Rebuild => 1,
            Self::Reuse => 2,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, OperationError> {
        match tag {
            1 => Ok(Self::Rebuild),
            2 => Ok(Self::Reuse),
            _ => Err(OperationError::CorruptState),
        }
    }
}

/// Source-free cause attributed to planned or normalized fact work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RepositoryFactWorkCause {
    /// No committed parent generation existed.
    InitialGeneration,
    /// A declared dependency closure selected the scope.
    DependencyClosure,
    /// The complete dependency match retained the scope.
    CompleteDependencyMatch,
    /// Missing dependency evidence selected a repository-wide rebuild.
    ConservativeFallback,
    /// Generation ownership required fresh normalized facts.
    GenerationBoundLowering,
    /// Repository-wide resolution produced or retained normalized facts.
    Resolution,
    /// The caller explicitly requested a complete rebuild.
    UserRequestedCleanRebuild,
}

impl RepositoryFactWorkCause {
    const fn tag(self) -> u8 {
        match self {
            Self::InitialGeneration => 1,
            Self::DependencyClosure => 2,
            Self::CompleteDependencyMatch => 3,
            Self::ConservativeFallback => 4,
            Self::GenerationBoundLowering => 5,
            Self::Resolution => 6,
            Self::UserRequestedCleanRebuild => 7,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, OperationError> {
        match tag {
            1 => Ok(Self::InitialGeneration),
            2 => Ok(Self::DependencyClosure),
            3 => Ok(Self::CompleteDependencyMatch),
            4 => Ok(Self::ConservativeFallback),
            5 => Ok(Self::GenerationBoundLowering),
            6 => Ok(Self::Resolution),
            7 => Ok(Self::UserRequestedCleanRebuild),
            _ => Err(OperationError::CorruptState),
        }
    }

    fn from_v6_tag(tag: u8) -> Result<Self, OperationError> {
        match tag {
            1..=6 => Self::from_tag(tag),
            _ => Err(OperationError::CorruptState),
        }
    }
}

/// Logical domain selected by incremental planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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

impl RepositoryPlannedFactDomain {
    const fn tag(self) -> u8 {
        match self {
            Self::Syntax => 1,
            Self::PublicSurface => 2,
            Self::Body => 3,
            Self::Resolution => 4,
            Self::Search => 5,
            Self::DerivedGraph => 6,
            Self::Tests => 7,
            Self::Services => 8,
            Self::History => 9,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, OperationError> {
        match tag {
            1 => Ok(Self::Syntax),
            2 => Ok(Self::PublicSurface),
            3 => Ok(Self::Body),
            4 => Ok(Self::Resolution),
            5 => Ok(Self::Search),
            6 => Ok(Self::DerivedGraph),
            7 => Ok(Self::Tests),
            8 => Ok(Self::Services),
            9 => Ok(Self::History),
            _ => Err(OperationError::CorruptState),
        }
    }
}

/// Normalized IR record domain completed by incremental construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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

impl RepositoryNormalizedFactDomain {
    const fn tag(self) -> u8 {
        match self {
            Self::Files => 1,
            Self::Entities => 2,
            Self::Occurrences => 3,
            Self::Relations => 4,
            Self::Provenance => 5,
            Self::SourceMappings => 6,
            Self::Diagnostics => 7,
            Self::Extensions => 8,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, OperationError> {
        match tag {
            1 => Ok(Self::Files),
            2 => Ok(Self::Entities),
            3 => Ok(Self::Occurrences),
            4 => Ok(Self::Relations),
            5 => Ok(Self::Provenance),
            6 => Ok(Self::SourceMappings),
            7 => Ok(Self::Diagnostics),
            8 => Ok(Self::Extensions),
            _ => Err(OperationError::CorruptState),
        }
    }
}

/// Bounded canonical file identities affected by one fact-work group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryAffectedFileIds {
    /// Exact number of distinct affected files.
    pub total: u64,
    /// Canonical ascending identity sample.
    pub samples: Vec<FileId>,
    /// Whether the sample contains every affected file identity.
    pub complete: bool,
}

/// Bounded canonical analysis-unit identities affected by one fact-work group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryAffectedAnalysisUnitIds {
    /// Exact number of distinct affected analysis units.
    pub total: u64,
    /// Canonical ascending identity sample backed by domain-separated fact IDs.
    pub samples: Vec<FactId>,
    /// Whether the sample contains every affected analysis-unit identity.
    pub complete: bool,
}

/// One canonical logical work scope selected before fact construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryPlannedFactWorkGroup {
    /// Whether the planner selected rebuild or reuse.
    pub disposition: RepositoryFactWorkDisposition,
    /// Logical incremental fact domain.
    pub domain: RepositoryPlannedFactDomain,
    /// Source-free provider pass.
    pub provider_pass: String,
    /// Dependency or construction cause.
    pub cause: RepositoryFactWorkCause,
    /// Exact fact count when the phase can authoritatively provide it.
    pub fact_count: Option<u64>,
    /// Exact count and bounded identities for affected files.
    pub affected_files: RepositoryAffectedFileIds,
    /// Exact count and bounded identities for affected analysis units.
    pub affected_analysis_units: RepositoryAffectedAnalysisUnitIds,
}

/// One canonical normalized record group completed by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryNormalizedFactWorkGroup {
    /// Whether normalized records were rebuilt or reused.
    pub disposition: RepositoryFactWorkDisposition,
    /// Normalized IR record domain.
    pub domain: RepositoryNormalizedFactDomain,
    /// Source-free provider pass.
    pub provider_pass: String,
    /// Construction or verified-reuse cause.
    pub cause: RepositoryFactWorkCause,
    /// Exact normalized fact count.
    pub fact_count: Option<u64>,
    /// Exact count and bounded identities for affected files.
    pub affected_files: RepositoryAffectedFileIds,
    /// Exact count and bounded identities for affected analysis units.
    pub affected_analysis_units: RepositoryAffectedAnalysisUnitIds,
}

/// Bounded planned fact-work groups and collection completeness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryPlannedFactWorkCollection {
    /// Canonically ordered retained groups.
    pub groups: Vec<RepositoryPlannedFactWorkGroup>,
    /// Exact total number of groups before response bounding.
    pub total_groups: u64,
    /// Whether all groups are retained.
    pub complete: bool,
}

/// Bounded normalized fact-work groups and collection completeness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryNormalizedFactWorkCollection {
    /// Canonically ordered retained groups.
    pub groups: Vec<RepositoryNormalizedFactWorkGroup>,
    /// Exact total number of groups before response bounding.
    pub total_groups: u64,
    /// Whether all groups are retained.
    pub complete: bool,
}

/// Durable grouped evidence for planned and normalized incremental fact work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryIncrementalFactWorkEvidence {
    /// Planned logical work groups.
    pub planned: RepositoryPlannedFactWorkCollection,
    /// Completed normalized record groups.
    pub normalized: RepositoryNormalizedFactWorkCollection,
}

/// Durable source-free reuse, rebuild, I/O, and memory evidence for one index.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// Optional grouped incremental fact-work evidence.
    pub fact_work: Option<RepositoryIncrementalFactWorkEvidence>,
}

/// Immutable repository context submitted atomically with repository-scoped work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepositoryOperationSubmission {
    /// Repository reserved by admission.
    pub repository: RepositoryId,
    /// Generation active when admission completed.
    pub parent_generation: Option<GenerationId>,
    /// Wall-clock start timestamp retained for public status.
    pub started_unix_ms: u64,
    /// Conservative disk reservation computed during admission.
    pub estimated_disk_bytes: u64,
    /// Requested auto, structural, or deep analysis mode.
    pub mode: RepositoryOperationMode,
    /// Canonical repository-root identity retained for registration recovery.
    pub root_identity: Option<[u8; 32]>,
}

impl RepositoryOperationSubmission {
    /// Creates checked immutable repository-operation metadata.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::InvalidSubmission`] when the start timestamp is zero.
    pub const fn new(
        repository: RepositoryId,
        parent_generation: Option<GenerationId>,
        started_unix_ms: u64,
        estimated_disk_bytes: u64,
        mode: RepositoryOperationMode,
    ) -> Result<Self, OperationError> {
        if started_unix_ms == 0 {
            return Err(OperationError::InvalidSubmission);
        }
        Ok(Self {
            repository,
            parent_generation,
            started_unix_ms,
            estimated_disk_bytes,
            mode,
            root_identity: None,
        })
    }

    /// Attaches the canonical root identity required to recover registration.
    #[must_use]
    pub const fn with_root_identity(mut self, root_identity: [u8; 32]) -> Self {
        self.root_identity = Some(root_identity);
        self
    }
}

/// Durable repository context and live monotonic observations for one operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryOperationContext {
    /// Stable operation handle.
    pub operation: OperationId,
    /// Repository reserved by admission.
    pub repository: RepositoryId,
    /// Generation active when admission completed.
    pub parent_generation: Option<GenerationId>,
    /// Wall-clock start timestamp retained for public status.
    pub started_unix_ms: u64,
    /// Conservative disk reservation computed during admission.
    pub estimated_disk_bytes: u64,
    /// Requested auto, structural, or deep analysis mode.
    pub mode: RepositoryOperationMode,
    /// Canonical repository-root identity retained for registration recovery.
    pub root_identity: Option<[u8; 32]>,
    /// Source files examined so far.
    pub files_examined: u64,
    /// Source bytes examined so far.
    pub bytes_examined: u64,
    /// Generation durably published by a successful operation.
    pub published_generation: Option<GenerationId>,
    /// Final source-free reuse, rebuild, I/O, and memory evidence.
    pub evidence: Option<RepositoryOperationEvidence>,
    /// Durable pre-execution closure and cost estimates.
    pub planning: Option<RepositoryOperationPlanning>,
}

impl RepositoryOperationContext {
    fn submission(self) -> RepositoryOperationSubmission {
        RepositoryOperationSubmission {
            repository: self.repository,
            parent_generation: self.parent_generation,
            started_unix_ms: self.started_unix_ms,
            estimated_disk_bytes: self.estimated_disk_bytes,
            mode: self.mode,
            root_identity: self.root_identity,
        }
    }
}

/// Monotonic stage within an operation kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OperationStage {
    /// The operation is durably accepted.
    Accepted,
    /// The operation owns execution capacity.
    Executing,
    /// The operation is releasing temporary resources.
    Cleanup,
}

impl OperationStage {
    fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Executing => "executing",
            Self::Cleanup => "cleanup",
        }
    }

    fn parse(value: &str) -> Result<Self, OperationError> {
        match value {
            "accepted" => Ok(Self::Accepted),
            "executing" => Ok(Self::Executing),
            "cleanup" => Ok(Self::Cleanup),
            _ => Err(OperationError::CorruptState),
        }
    }
}

/// Stable recovery classification assigned to terminal interrupted work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecoveryClass {
    /// Recovery classification does not apply.
    NotApplicable,
    /// Nonterminal work was interrupted by restart or shutdown.
    InterruptedByRestart,
    /// The submitted deadline elapsed.
    DeadlineElapsed,
    /// An attached-client lease elapsed.
    LeaseExpired,
}

impl RecoveryClass {
    fn as_str(self) -> &'static str {
        match self {
            Self::NotApplicable => "not_applicable",
            Self::InterruptedByRestart => "interrupted_by_restart",
            Self::DeadlineElapsed => "deadline_elapsed",
            Self::LeaseExpired => "lease_expired",
        }
    }

    fn parse(value: &str) -> Result<Self, OperationError> {
        match value {
            "not_applicable" => Ok(Self::NotApplicable),
            "interrupted_by_restart" => Ok(Self::InterruptedByRestart),
            "deadline_elapsed" => Ok(Self::DeadlineElapsed),
            "lease_expired" => Ok(Self::LeaseExpired),
            _ => Err(OperationError::CorruptState),
        }
    }
}

/// Immutable metadata accepted with one durable operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationSubmission {
    /// Stable operation handle.
    pub operation: OperationId,
    /// Bounded operation kind.
    pub kind: OperationKind,
    /// Canonical plan digest.
    pub plan_hash: PlanHash,
    /// Authenticated submitting client identity.
    pub owner: ClientInstanceId,
    /// Whether work may outlive the submitting client lease.
    pub detached: bool,
    /// Optional wall-clock deadline used for admission and recovery.
    pub deadline_unix_ms: Option<u64>,
    /// Required wall-clock lease expiry for attached work.
    pub lease_expires_unix_ms: Option<u64>,
    /// Optional repository context committed atomically with index admission.
    pub repository_context: Option<RepositoryOperationSubmission>,
}

/// Retry comparison for a newly prepared operation deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadlineRetry {
    /// Requires the submitted absolute deadline to match durable metadata exactly.
    Exact,
    /// Matches detached work whose identical relative timeout was re-anchored.
    ReanchoredRelative {
        /// Original relative timeout, before conversion to an audit wall-clock deadline.
        timeout_ms: u64,
    },
}

impl DeadlineRetry {
    const fn relative_timeout_ms(self) -> Option<u64> {
        match self {
            Self::Exact => None,
            Self::ReanchoredRelative { timeout_ms } => Some(timeout_ms),
        }
    }
}

impl OperationSubmission {
    /// Creates a checked immutable submission.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::InvalidSubmission`] when detached and lease
    /// metadata disagree or an explicit timestamp is zero.
    pub fn new(
        operation: OperationId,
        kind: OperationKind,
        plan_hash: PlanHash,
        owner: ClientInstanceId,
        detached: bool,
        deadline_unix_ms: Option<u64>,
        lease_expires_unix_ms: Option<u64>,
    ) -> Result<Self, OperationError> {
        if deadline_unix_ms == Some(0)
            || lease_expires_unix_ms == Some(0)
            || detached == lease_expires_unix_ms.is_some()
        {
            return Err(OperationError::InvalidSubmission);
        }
        Ok(Self {
            operation,
            kind,
            plan_hash,
            owner,
            detached,
            deadline_unix_ms,
            lease_expires_unix_ms,
            repository_context: None,
        })
    }

    /// Attaches immutable repository context to repository-scoped work.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::InvalidSubmission`] for a non-repository operation kind.
    pub const fn with_repository_context(
        mut self,
        context: RepositoryOperationSubmission,
    ) -> Result<Self, OperationError> {
        if !matches!(
            self.kind,
            OperationKind::RepositoryIndex | OperationKind::Recovery
        ) {
            return Err(OperationError::InvalidSubmission);
        }
        self.repository_context = Some(context);
        Ok(self)
    }

    /// Creates the internal legacy control-probe submission.
    #[must_use]
    pub const fn control_probe(operation: OperationId) -> Self {
        Self {
            operation,
            kind: OperationKind::ControlProbe,
            plan_hash: PlanHash::from_bytes(CONTROL_PROBE_PLAN_HASH),
            owner: ClientInstanceId::SYSTEM,
            detached: true,
            deadline_unix_ms: None,
            lease_expires_unix_ms: None,
            repository_context: None,
        }
    }
}

/// Durable lifecycle state for one long-running operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OperationState {
    /// Accepted and waiting for execution capacity.
    Queued,
    /// Work has started.
    Running,
    /// Cooperative cancellation has been requested.
    Cancelling,
    /// Work completed and its durable effects are valid.
    Succeeded,
    /// Work failed with a stable public error.
    Failed,
    /// Cooperative cancellation completed before publication commit.
    Cancelled,
    /// Work did not reach a valid terminal result before restart or shutdown.
    Interrupted,
}

impl OperationState {
    /// Reports whether no further state transition is legal.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::Interrupted
        )
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Cancelling => "cancelling",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Interrupted => "interrupted",
        }
    }

    fn parse(value: &str) -> Result<Self, OperationError> {
        match value {
            "queued" => Ok(Self::Queued),
            "running" => Ok(Self::Running),
            "cancelling" => Ok(Self::Cancelling),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            "interrupted" => Ok(Self::Interrupted),
            _ => Err(OperationError::CorruptState),
        }
    }
}

/// Monotonic progress associated with an operation state revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    /// Completed bounded work units.
    pub completed: u32,
    /// Total bounded work units, zero when not yet known.
    pub total: u32,
}

impl Progress {
    /// Creates progress when completion does not exceed a known total.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::InvalidProgress`] for inconsistent values.
    pub const fn new(completed: u32, total: u32) -> Result<Self, OperationError> {
        if total != 0 && completed > total {
            return Err(OperationError::InvalidProgress);
        }
        Ok(Self { completed, total })
    }
}

/// Durable source-redacted state for one operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationRecord {
    /// Stable operation handle.
    pub operation: OperationId,
    /// Submitted operation kind.
    pub kind: OperationKind,
    /// Canonical operation-plan digest.
    pub plan_hash: PlanHash,
    /// Authenticated submitting client identity.
    pub owner: ClientInstanceId,
    /// Whether work may outlive its submitting client.
    pub detached: bool,
    /// Optional durable wall-clock deadline.
    pub deadline_unix_ms: Option<u64>,
    /// Optional attached-client lease expiry.
    pub lease_expires_unix_ms: Option<u64>,
    /// Current lifecycle state.
    pub state: OperationState,
    /// Current monotonic operation stage.
    pub stage: OperationStage,
    /// Whether cancellation durably won the request race.
    pub cancellation_requested: bool,
    /// First durable cancellation reason.
    pub cancellation_reason: Option<CancellationReason>,
    /// Restart or expiry classification.
    pub recovery_class: RecoveryClass,
    /// Monotonically increasing lifecycle, progress, or resource revision.
    pub revision: u64,
    /// Monotonic progress snapshot.
    pub progress: Progress,
    /// Peak resident bytes observed so far for the operation.
    pub peak_rss_bytes: u64,
    /// Cumulative confirmed durable bytes written by the operation.
    pub written_bytes: u64,
    /// Stable public terminal failure.
    pub error: Option<PublicError>,
    /// Reports that a persisted failure envelope exists after restart.
    pub has_persisted_error: bool,
}

/// Source-free SQLite and storage facts exposed to diagnostic evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationJournalSupportSnapshot {
    /// Current operation-journal schema version.
    pub schema_version: u32,
    /// Bundled SQLite runtime version.
    pub sqlite_version: String,
    /// Whether the journal is persistent or isolated in memory.
    pub persistent: bool,
    /// Current SQLite page size in bytes.
    pub page_size_bytes: u64,
    /// Current number of allocated catalog pages.
    pub page_count: u64,
    /// Allocated catalog bytes derived from page size and page count.
    pub allocated_bytes: u64,
    /// Maximum accepted main catalog bytes.
    pub maximum_catalog_bytes: u64,
    /// Maximum accepted write-ahead-log bytes.
    pub maximum_wal_bytes: u64,
    /// Maximum accepted shared-memory sidecar bytes.
    pub maximum_shm_bytes: u64,
}

/// Result of retry-safe durable submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmissionOutcome {
    /// Whether this call inserted the durable record.
    pub inserted: bool,
    /// Durable state after submission.
    pub operation: OperationRecord,
}

/// Durable result class for one authorized cancellation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancellationDisposition {
    /// This request first established durable cancellation.
    Accepted,
    /// The same authority replayed an already durable cancellation.
    Replayed,
}

/// Result of a durable cancellation request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancellationOutcome {
    /// Whether this request established or replayed durable cancellation.
    pub disposition: CancellationDisposition,
    /// Durable record after the request.
    pub operation: OperationRecord,
}

impl CancellationOutcome {
    /// Reports whether this request first established durable cancellation.
    #[must_use]
    pub const fn accepted(&self) -> bool {
        matches!(self.disposition, CancellationDisposition::Accepted)
    }
}

/// Bounded operation counts for source-free health reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationCounts {
    /// Operations waiting for execution capacity.
    pub queued: u32,
    /// Operations currently executing.
    pub running: u32,
    /// Operations completing cancellation cleanup.
    pub cancelling: u32,
}

impl OperationCounts {
    /// Returns all durable nonterminal records.
    #[must_use]
    pub const fn active(self) -> u32 {
        self.queued
            .saturating_add(self.running)
            .saturating_add(self.cancelling)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CatalogStorage {
    Persistent,
    Memory,
}

impl CatalogStorage {
    const fn journal_mode(self) -> &'static str {
        match self {
            Self::Persistent => "wal",
            Self::Memory => "memory",
        }
    }
}

/// Durable SQLite operation journal.
#[derive(Debug)]
pub struct OperationJournal {
    connection: Mutex<Connection>,
    cancellations: Mutex<BTreeMap<OperationId, Cancellation>>,
    errors: Mutex<BTreeMap<OperationId, PublicError>>,
    #[cfg(test)]
    cancellation_signal_hook: Mutex<Option<CancellationSignalHook>>,
}

#[cfg(test)]
#[derive(Debug)]
struct CancellationSignalHook {
    committed: std::sync::mpsc::SyncSender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

impl OperationJournal {
    /// Opens or creates a journal and classifies abandoned nonterminal work.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError`] for SQLite version, schema, integrity, or recovery failures.
    pub fn open(path: &Path) -> Result<Self, OperationError> {
        validate_catalog_file_sizes(path)?;
        let connection = Connection::open(path).map_err(map_sqlite_error)?;
        Self::initialize(connection, CatalogStorage::Persistent, unix_time_ms()?)
    }

    /// Opens an isolated in-memory journal for standalone composition and tests.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError`] for SQLite setup failures.
    pub fn open_in_memory() -> Result<Self, OperationError> {
        let connection = Connection::open_in_memory().map_err(map_sqlite_error)?;
        Self::initialize(connection, CatalogStorage::Memory, unix_time_ms()?)
    }

    fn initialize(
        mut connection: Connection,
        storage: CatalogStorage,
        now_unix_ms: u64,
    ) -> Result<Self, OperationError> {
        verify_sqlite(&connection)?;
        configure_catalog_connection(&connection, storage)?;
        migrate_schema(&mut connection, storage)?;
        validate_catalog_identity(&connection)?;
        validate_operation_row_limit(&connection)?;
        install_catalog_authorizer(&connection)?;
        let journal = Self {
            connection: Mutex::new(connection),
            cancellations: Mutex::new(BTreeMap::new()),
            errors: Mutex::new(BTreeMap::new()),
            #[cfg(test)]
            cancellation_signal_hook: Mutex::new(None),
        };
        journal.recover_nonterminal(now_unix_ms)?;
        journal.prune_to(MAX_OPERATION_HISTORY)?;
        {
            let connection = journal.lock_connection()?;
            reconcile_relative_timeout_intents(&connection)?;
            reconcile_repository_operation_contexts(&connection)?;
        }
        Ok(journal)
    }

    /// Submits immutable operation metadata with retry-safe idempotency.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::SubmissionConflict`] when the operation ID is
    /// reused with different immutable metadata, or a typed storage error.
    pub fn submit(
        &self,
        submission: OperationSubmission,
    ) -> Result<SubmissionOutcome, OperationError> {
        self.submit_with_deadline_retry(submission, DeadlineRetry::Exact)
    }

    /// Submits immutable operation metadata with an explicit deadline-retry policy.
    ///
    /// Re-anchored matching is reserved for detached relative timeouts. It preserves
    /// the first durable absolute deadline while still rejecting timed/untimed reuse.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::SubmissionConflict`] when immutable metadata is
    /// incompatible, or a typed validation or storage error.
    pub fn submit_with_deadline_retry(
        &self,
        submission: OperationSubmission,
        deadline_retry: DeadlineRetry,
    ) -> Result<SubmissionOutcome, OperationError> {
        validate_submission_with_retry(submission, deadline_retry)?;
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        if let Some((existing, stored_timeout_ms)) =
            load_record_with_retry_intent(&transaction, submission.operation)?
        {
            let stored_repository_context =
                load_repository_operation_context(&transaction, submission.operation)?
                    .map(RepositoryOperationContext::submission);
            if submission_matches(
                &existing,
                stored_timeout_ms,
                stored_repository_context,
                submission,
                deadline_retry,
            ) {
                transaction.commit().map_err(map_sqlite_error)?;
                return Ok(SubmissionOutcome {
                    inserted: false,
                    operation: existing,
                });
            }
            return Err(OperationError::SubmissionConflict);
        }
        ensure_operation_row_capacity(&transaction)?;
        let sequence = next_sequence(&transaction)?;
        transaction
            .execute(
                "INSERT INTO operations (
                    operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                    lease_expires_unix_ms, state, stage, cancellation_requested,
                    cancellation_reason, recovery_class, revision, completed, total,
                    error_json, sequence
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'queued', 'accepted', 0,
                           NULL, 'not_applicable', 1, 0, 0, NULL, ?8)",
                params![
                    submission.operation.as_bytes().as_slice(),
                    submission.kind.as_str(),
                    submission.plan_hash.as_bytes().as_slice(),
                    submission.owner.as_bytes().as_slice(),
                    bool_to_i64(submission.detached),
                    optional_u64_to_i64(submission.deadline_unix_ms)?,
                    optional_u64_to_i64(submission.lease_expires_unix_ms)?,
                    sequence,
                ],
            )
            .map_err(map_sqlite_error)?;
        store_relative_timeout_intent(
            &transaction,
            submission.operation,
            deadline_retry.relative_timeout_ms(),
        )?;
        if let Some(context) = submission.repository_context {
            store_repository_operation_context(
                &transaction,
                &RepositoryOperationContext {
                    operation: submission.operation,
                    repository: context.repository,
                    parent_generation: context.parent_generation,
                    started_unix_ms: context.started_unix_ms,
                    estimated_disk_bytes: context.estimated_disk_bytes,
                    mode: context.mode,
                    root_identity: context.root_identity,
                    files_examined: 0,
                    bytes_examined: 0,
                    published_generation: None,
                    evidence: None,
                    planning: None,
                },
            )?;
        }
        transaction.commit().map_err(map_sqlite_error)?;
        self.lock_cancellations()?
            .insert(submission.operation, Cancellation::new());
        drop(connection);
        self.prune_to(MAX_OPERATION_HISTORY)?;
        Ok(SubmissionOutcome {
            inserted: true,
            operation: self.status(submission.operation)?,
        })
    }

    /// Atomically admits and activates a bounded set of startup recovery operations.
    ///
    /// Every record becomes visible as `running/executing` with zero-of-two
    /// progress in the same transaction. The units distinguish active-generation
    /// availability from retained-history verification.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::InvalidSubmission`] unless the batch is nonempty,
    /// bounded, detached, repository-scoped recovery work. Existing operation IDs,
    /// elapsed deadlines, catalog capacity, and storage failures remain typed.
    pub fn start_recovery_batch_before(
        &self,
        submissions: &[OperationSubmission],
        deadline: Instant,
    ) -> Result<Vec<(OperationRecord, Cancellation)>, OperationError> {
        if submissions.is_empty() || submissions.len() > CATALOG_MUTATION_BATCH {
            return Err(OperationError::InvalidSubmission);
        }
        let mut operation_ids = BTreeMap::new();
        let mut repositories = BTreeMap::new();
        for submission in submissions {
            validate_submission(*submission)?;
            let repository = submission
                .repository_context
                .map(|context| context.repository)
                .ok_or(OperationError::InvalidSubmission)?;
            if submission.kind != OperationKind::Recovery
                || !submission.detached
                || operation_ids.insert(submission.operation, ()).is_some()
                || repositories.insert(repository, ()).is_some()
            {
                return Err(OperationError::InvalidSubmission);
            }
        }
        if Instant::now() >= deadline {
            return Err(OperationError::StartDeadlineElapsed);
        }

        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        prune_terminal_recovery_history(
            &transaction,
            &repositories,
            MAX_RECOVERY_HISTORY_PER_REPOSITORY.saturating_sub(1),
        )?;
        let mut records = Vec::with_capacity(submissions.len());
        for submission in submissions {
            if Instant::now() >= deadline {
                return Err(OperationError::StartDeadlineElapsed);
            }
            if load_record(&transaction, submission.operation)?.is_some() {
                return Err(OperationError::SubmissionConflict);
            }
            ensure_operation_row_capacity(&transaction)?;
            let sequence = next_sequence(&transaction)?;
            transaction
                .execute(
                    "INSERT INTO operations (
                        operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                        lease_expires_unix_ms, state, stage, cancellation_requested,
                        cancellation_reason, recovery_class, revision, completed, total,
                        error_json, sequence
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'running', 'executing', 0,
                               NULL, 'not_applicable', 2, 0, 2, NULL, ?8)",
                    params![
                        submission.operation.as_bytes().as_slice(),
                        submission.kind.as_str(),
                        submission.plan_hash.as_bytes().as_slice(),
                        submission.owner.as_bytes().as_slice(),
                        bool_to_i64(submission.detached),
                        optional_u64_to_i64(submission.deadline_unix_ms)?,
                        optional_u64_to_i64(submission.lease_expires_unix_ms)?,
                        sequence,
                    ],
                )
                .map_err(map_sqlite_error)?;
            store_relative_timeout_intent(&transaction, submission.operation, None)?;
            let context = submission
                .repository_context
                .ok_or(OperationError::InvalidSubmission)?;
            store_repository_operation_context(
                &transaction,
                &RepositoryOperationContext {
                    operation: submission.operation,
                    repository: context.repository,
                    parent_generation: context.parent_generation,
                    started_unix_ms: context.started_unix_ms,
                    estimated_disk_bytes: context.estimated_disk_bytes,
                    mode: context.mode,
                    root_identity: context.root_identity,
                    files_examined: 0,
                    bytes_examined: 0,
                    published_generation: None,
                    evidence: None,
                    planning: None,
                },
            )?;
            records.push(
                load_record(&transaction, submission.operation)?
                    .ok_or(OperationError::CorruptState)?,
            );
        }
        if Instant::now() >= deadline {
            return Err(OperationError::StartDeadlineElapsed);
        }

        let mut cancellations = self.lock_cancellations()?;
        transaction.commit().map_err(map_sqlite_error)?;
        let activated = records
            .into_iter()
            .map(|record| {
                let cancellation = Cancellation::new();
                cancellations.insert(record.operation, cancellation.clone());
                (record, cancellation)
            })
            .collect();
        drop(cancellations);
        drop(connection);
        self.prune_to(MAX_OPERATION_HISTORY)?;
        Ok(activated)
    }

    /// Returns an existing retry-compatible record without inserting new work.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::SubmissionConflict`] when immutable metadata differs,
    /// or [`OperationError::NotFound`] when capacity is still required for a new record.
    pub fn retry_status(
        &self,
        submission: OperationSubmission,
    ) -> Result<OperationRecord, OperationError> {
        self.retry_status_with_deadline_retry(submission, DeadlineRetry::Exact)
    }

    /// Returns retry-compatible work using an explicit deadline-retry policy.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::SubmissionConflict`] when immutable metadata is
    /// incompatible, or [`OperationError::NotFound`] when no durable record exists.
    pub fn retry_status_with_deadline_retry(
        &self,
        submission: OperationSubmission,
        deadline_retry: DeadlineRetry,
    ) -> Result<OperationRecord, OperationError> {
        validate_submission_with_retry(submission, deadline_retry)?;
        let connection = self.lock_connection()?;
        let (existing, stored_timeout_ms) =
            load_record_with_retry_intent(&connection, submission.operation)?
                .ok_or(OperationError::NotFound)?;
        let stored_repository_context =
            load_repository_operation_context(&connection, submission.operation)?
                .map(RepositoryOperationContext::submission);
        if submission_matches(
            &existing,
            stored_timeout_ms,
            stored_repository_context,
            submission,
            deadline_retry,
        ) {
            Ok(existing)
        } else {
            Err(OperationError::SubmissionConflict)
        }
    }

    /// Inserts a legacy internal control probe and returns its cancellation token.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::AlreadyExists`] for any reused operation ID.
    pub fn enqueue(&self, operation: OperationId) -> Result<Cancellation, OperationError> {
        if self.status(operation).is_ok() {
            return Err(OperationError::AlreadyExists);
        }
        match self.submit(OperationSubmission::control_probe(operation)) {
            Ok(_) => self.cancellation_token(operation),
            Err(OperationError::SubmissionConflict) => Err(OperationError::AlreadyExists),
            Err(error) => Err(error),
        }
    }

    /// Applies one legal revision-guarded state transition.
    ///
    /// # Errors
    ///
    /// Returns a typed error for invalid, cancelled, stale, or unknown work.
    pub fn transition(
        &self,
        operation: OperationId,
        next: OperationState,
        error: Option<&PublicError>,
    ) -> Result<OperationRecord, OperationError> {
        let current = self.status(operation)?;
        if current.state == OperationState::Interrupted && next == OperationState::Succeeded {
            return Ok(current);
        }
        if current.cancellation_requested && matches!(next, OperationState::Succeeded) {
            return Err(OperationError::CancellationWon);
        }
        if !legal_transition(current.state, next) {
            return Err(OperationError::IllegalTransition {
                from: current.state,
                to: next,
            });
        }
        if next == OperationState::Failed && error.is_none()
            || next != OperationState::Failed && error.is_some()
        {
            return Err(OperationError::InvalidTerminalError);
        }
        let error_json = error.map(serialize_public_error).transpose()?;
        let revision = next_revision(current.revision)?;
        let updated = {
            let connection = self.lock_connection()?;
            connection
                .execute(
                    "UPDATE operations
                     SET state = ?1, revision = ?2, error_json = ?3
                     WHERE operation = ?4 AND revision = ?5
                       AND NOT (?1 = 'succeeded' AND cancellation_requested = 1)",
                    params![
                        next.as_str(),
                        u64_to_i64(revision)?,
                        error_json,
                        operation.as_bytes().as_slice(),
                        u64_to_i64(current.revision)?,
                    ],
                )
                .map_err(map_sqlite_error)?
        };
        if updated != 1 {
            let observed = self.status(operation)?;
            if observed.state == OperationState::Interrupted && next == OperationState::Succeeded {
                return Ok(observed);
            }
            if observed.cancellation_requested && next == OperationState::Succeeded {
                return Err(OperationError::CancellationWon);
            }
            return Err(OperationError::ConcurrentUpdate);
        }
        if let Some(error) = error {
            self.lock_errors()?.insert(operation, error.clone());
        } else {
            self.lock_errors()?.remove(&operation);
        }
        if next.is_terminal() {
            self.lock_cancellations()?.remove(&operation);
            self.prune_to(MAX_OPERATION_HISTORY)?;
        }
        self.status(operation)
    }

    /// Atomically fails active work only while its durable revision is unchanged.
    ///
    /// The revision guard and cancellation predicate share the failure mutation,
    /// so a cancellation that commits first cannot be overwritten. Running work
    /// enters cleanup in the same durable revision as the terminal failure.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::CancellationWon`] when cancellation committed
    /// first, [`OperationError::ConcurrentUpdate`] when the revision changed, or
    /// a typed lifecycle or storage error.
    pub fn fail_if_revision(
        &self,
        operation: OperationId,
        expected_revision: u64,
        error: &PublicError,
    ) -> Result<OperationRecord, OperationError> {
        let error_json = serialize_public_error(error)?;
        let revision = next_revision(expected_revision)?;
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        let updated = transaction
            .execute(
                "UPDATE operations
                 SET state = 'failed',
                     stage = CASE WHEN state = 'running' THEN 'cleanup' ELSE stage END,
                     revision = ?1,
                     error_json = ?2
                 WHERE operation = ?3 AND revision = ?4
                   AND cancellation_requested = 0
                   AND state IN ('queued', 'running')",
                params![
                    u64_to_i64(revision)?,
                    error_json,
                    operation.as_bytes().as_slice(),
                    u64_to_i64(expected_revision)?,
                ],
            )
            .map_err(map_sqlite_error)?;
        if updated != 1 {
            let observed = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
            if observed.cancellation_requested {
                return Err(OperationError::CancellationWon);
            }
            if observed.revision != expected_revision {
                return Err(OperationError::ConcurrentUpdate);
            }
            if !matches!(
                observed.state,
                OperationState::Queued | OperationState::Running
            ) {
                return Err(OperationError::IllegalTransition {
                    from: observed.state,
                    to: OperationState::Failed,
                });
            }
            return Err(OperationError::ConcurrentUpdate);
        }
        let record = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        transaction.commit().map_err(map_sqlite_error)?;
        drop(connection);
        self.lock_errors()?.insert(operation, error.clone());
        self.lock_cancellations()?.remove(&operation);
        self.prune_to(MAX_OPERATION_HISTORY)?;
        Ok(record)
    }

    /// Atomically marks queued work as running at its executing stage.
    ///
    /// Worker scheduling depends on both fields advancing together. A crash must
    /// never leave durable `running/accepted` work that no worker can own.
    ///
    /// # Errors
    ///
    /// Returns a typed error for stale, cancelled, terminal, or unknown work.
    pub fn start_execution(
        &self,
        operation: OperationId,
    ) -> Result<OperationRecord, OperationError> {
        self.start_execution_with(
            operation,
            || true,
            || Ok(()),
            |recovery, reason| self.interrupt_started(operation, recovery, reason),
        )
    }

    /// Atomically starts queued work before a monotonic deadline.
    ///
    /// The deadline remains authoritative while the journal writer is blocked.
    /// A start that cannot commit in time is rolled back or durably interrupted
    /// before this method reports the elapsed deadline.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::StartDeadlineElapsed`] when durable worker
    /// ownership cannot be established before `deadline`, or another typed
    /// lifecycle or storage error.
    pub fn start_execution_before(
        &self,
        operation: OperationId,
        deadline: Instant,
    ) -> Result<OperationRecord, OperationError> {
        self.start_execution_with(
            operation,
            || Instant::now() < deadline,
            || Ok(()),
            |recovery, reason| self.interrupt_started(operation, recovery, reason),
        )
    }

    fn start_execution_with(
        &self,
        operation: OperationId,
        mut can_start: impl FnMut() -> bool,
        mut after_commit: impl FnMut() -> Result<(), OperationError>,
        mut compensate: impl FnMut(
            RecoveryClass,
            CancellationReason,
        ) -> Result<OperationRecord, OperationError>,
    ) -> Result<OperationRecord, OperationError> {
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        let current = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        if current.cancellation_requested {
            return Err(OperationError::CancellationWon);
        }
        if current.state != OperationState::Queued || current.stage != OperationStage::Accepted {
            return Err(OperationError::IllegalTransition {
                from: current.state,
                to: OperationState::Running,
            });
        }
        if !can_start() {
            return Err(OperationError::StartDeadlineElapsed);
        }
        let revision = next_revision(current.revision)?;
        let updated = transaction
            .execute(
                "UPDATE operations
                 SET state = 'running', stage = 'executing', revision = ?1
                 WHERE operation = ?2 AND revision = ?3
                   AND state = 'queued' AND stage = 'accepted'
                   AND cancellation_requested = 0",
                params![
                    u64_to_i64(revision)?,
                    operation.as_bytes().as_slice(),
                    u64_to_i64(current.revision)?,
                ],
            )
            .map_err(map_sqlite_error)?;
        if updated != 1 {
            let observed = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
            if observed.cancellation_requested {
                return Err(OperationError::CancellationWon);
            }
            return Err(OperationError::ConcurrentUpdate);
        }
        if !can_start() {
            return Err(OperationError::StartDeadlineElapsed);
        }
        let started = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        if started.state != OperationState::Running
            || started.stage != OperationStage::Executing
            || started.revision != revision
            || started.cancellation_requested
        {
            return Err(OperationError::CorruptState);
        }
        if !can_start() {
            return Err(OperationError::StartDeadlineElapsed);
        }
        transaction.commit().map_err(map_sqlite_error)?;
        drop(connection);
        if let Err(error) = after_commit() {
            compensate(
                RecoveryClass::InterruptedByRestart,
                CancellationReason::Shutdown,
            )
            .map_err(|_| OperationError::CommittedStartCompensationFailed)?;
            return Err(error);
        }
        if can_start() {
            return Ok(started);
        }
        let compensated = compensate(
            RecoveryClass::DeadlineElapsed,
            CancellationReason::DeadlineExceeded,
        )
        .map_err(|_| OperationError::CommittedStartCompensationFailed)?;
        if compensated.cancellation_requested {
            Err(OperationError::CancellationWon)
        } else {
            Err(OperationError::StartDeadlineElapsed)
        }
    }

    /// Interrupts a durable start whose worker acknowledgement was lost.
    ///
    /// This fail-closed transition is only valid after a successful start. It
    /// prevents actor or worker teardown from leaving ownerless running work.
    ///
    /// # Errors
    ///
    /// Returns a typed lifecycle or storage error when the operation is neither
    /// active nor already terminal.
    pub fn interrupt_unacknowledged_start(
        &self,
        operation: OperationId,
    ) -> Result<OperationRecord, OperationError> {
        self.interrupt_started(
            operation,
            RecoveryClass::InterruptedByRestart,
            CancellationReason::Shutdown,
        )
        .map_err(|_| OperationError::CommittedStartCompensationFailed)
    }

    /// Advances the monotonic operation stage.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::InvalidStage`] for regression, terminal work, or
    /// a stage that does not agree with the lifecycle state.
    pub fn update_stage(
        &self,
        operation: OperationId,
        stage: OperationStage,
    ) -> Result<OperationRecord, OperationError> {
        let current = self.status(operation)?;
        if current.state.is_terminal()
            || stage <= current.stage
            || stage == OperationStage::Executing && current.state != OperationState::Running
            || stage == OperationStage::Cleanup
                && !matches!(
                    current.state,
                    OperationState::Running | OperationState::Cancelling
                )
        {
            return Err(OperationError::InvalidStage);
        }
        let revision = next_revision(current.revision)?;
        let connection = self.lock_connection()?;
        let updated = connection
            .execute(
                "UPDATE operations SET stage = ?1, revision = ?2
                 WHERE operation = ?3 AND revision = ?4",
                params![
                    stage.as_str(),
                    u64_to_i64(revision)?,
                    operation.as_bytes().as_slice(),
                    u64_to_i64(current.revision)?,
                ],
            )
            .map_err(map_sqlite_error)?;
        drop(connection);
        if updated != 1 {
            return Err(OperationError::ConcurrentUpdate);
        }
        self.status(operation)
    }

    /// Advances progress without allowing completed units to move backward.
    ///
    /// # Errors
    ///
    /// Returns a typed error for invalid, regressing, terminal, or unknown work.
    pub fn update_progress(
        &self,
        operation: OperationId,
        progress: Progress,
    ) -> Result<OperationRecord, OperationError> {
        let current = self.status(operation)?;
        if current.state == OperationState::Interrupted {
            return Ok(current);
        }
        if current.state.is_terminal()
            || progress.completed < current.progress.completed
            || current.progress.total != 0 && current.progress.total != progress.total
        {
            return Err(OperationError::InvalidProgress);
        }
        let revision = next_revision(current.revision)?;
        let connection = self.lock_connection()?;
        let updated = connection
            .execute(
                "UPDATE operations SET revision = ?1, completed = ?2, total = ?3
                 WHERE operation = ?4 AND revision = ?5",
                params![
                    u64_to_i64(revision)?,
                    progress.completed,
                    progress.total,
                    operation.as_bytes().as_slice(),
                    u64_to_i64(current.revision)?,
                ],
            )
            .map_err(map_sqlite_error)?;
        drop(connection);
        if updated != 1 {
            let observed = self.status(operation)?;
            if observed.state == OperationState::Interrupted {
                return Ok(observed);
            }
            return Err(OperationError::ConcurrentUpdate);
        }
        self.status(operation)
    }

    /// Persists monotonic operation resource high-water marks.
    ///
    /// Stale samples are accepted idempotently: each stored value remains the
    /// maximum ever observed for the operation.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::ResourceUsageOverflow`] when either value
    /// exceeds the durable SQLite range, or a typed storage error.
    pub fn update_resources(
        &self,
        operation: OperationId,
        peak_rss_bytes: u64,
        written_bytes: u64,
    ) -> Result<OperationRecord, OperationError> {
        let peak_rss_bytes = resource_bytes_to_i64(peak_rss_bytes)?;
        let written_bytes = resource_bytes_to_i64(written_bytes)?;
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        let current = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        let current_peak_rss_bytes = resource_bytes_to_i64(current.peak_rss_bytes)?;
        let current_written_bytes = resource_bytes_to_i64(current.written_bytes)?;
        let peak_rss_bytes = peak_rss_bytes.max(current_peak_rss_bytes);
        let written_bytes = written_bytes.max(current_written_bytes);
        if peak_rss_bytes == current_peak_rss_bytes && written_bytes == current_written_bytes {
            return Ok(current);
        }
        let revision = next_revision(current.revision)?;
        let updated = transaction
            .execute(
                "UPDATE operations
                 SET revision = ?1, peak_rss_bytes = ?2, written_bytes = ?3
                 WHERE operation = ?4 AND revision = ?5",
                params![
                    u64_to_i64(revision)?,
                    peak_rss_bytes,
                    written_bytes,
                    operation.as_bytes().as_slice(),
                    u64_to_i64(current.revision)?,
                ],
            )
            .map_err(map_sqlite_error)?;
        if updated != 1 {
            return Err(OperationError::ConcurrentUpdate);
        }
        let updated = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        transaction.commit().map_err(map_sqlite_error)?;
        Ok(updated)
    }

    /// Durably authorizes and requests cancellation before signalling workers.
    ///
    /// Queued work becomes terminal immediately; running work first enters
    /// `Cancelling` and reaches cleanup only during cooperative finalization.
    /// A same-owner replay of an established cancellation is idempotent.
    /// Completed work and repository-index cleanup reject cancellation without
    /// mutation. Repository-index work additionally closes cancellation
    /// admission once publication commits.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::CancellationDenied`] for a foreign client,
    /// [`OperationError::CancellationTooLate`] after completion or publication
    /// cleanup, [`OperationError::NotFound`] for unknown work, or a typed
    /// storage failure.
    pub fn request_cancellation(
        &self,
        operation: OperationId,
        authority: CancellationAuthority,
    ) -> Result<CancellationOutcome, OperationError> {
        self.request_cancellation_with(operation, authority, || {})
    }

    fn request_cancellation_with(
        &self,
        operation: OperationId,
        authority: CancellationAuthority,
        mut after_commit: impl FnMut(),
    ) -> Result<CancellationOutcome, OperationError> {
        let reason = authority.reason();
        let reason_text = cancellation_reason_as_str(reason)?;
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        let current = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        if !authority.authorizes(current.owner) {
            return Err(OperationError::CancellationDenied);
        }
        if current.cancellation_requested {
            transaction.commit().map_err(map_sqlite_error)?;
            drop(connection);
            if let Some(durable_reason) = current.cancellation_reason {
                // An idempotent caller waits behind an in-flight first writer
                // and replays the durable reason before acknowledging it.
                if let Some(token) = self.lock_cancellations()?.get(&operation) {
                    let _ = token.cancel(durable_reason);
                }
            }
            return Ok(CancellationOutcome {
                disposition: CancellationDisposition::Replayed,
                operation: current,
            });
        }
        if current.state.is_terminal()
            || current.kind == OperationKind::RepositoryIndex
                && current.stage == OperationStage::Cleanup
        {
            return Err(OperationError::CancellationTooLate);
        }
        let next_state = match current.state {
            OperationState::Queued => OperationState::Cancelled,
            OperationState::Running => OperationState::Cancelling,
            OperationState::Cancelling => OperationState::Cancelling,
            OperationState::Succeeded
            | OperationState::Failed
            | OperationState::Cancelled
            | OperationState::Interrupted => return Err(OperationError::CancellationTooLate),
        };
        let revision = next_revision(current.revision)?;
        let updated = transaction
            .execute(
                "UPDATE operations
                 SET state = ?1, cancellation_requested = 1,
                     cancellation_reason = ?2, revision = ?3
                 WHERE operation = ?4 AND revision = ?5
                   AND cancellation_requested = 0
                   AND NOT (kind = 'repository_index' AND stage = 'cleanup')
                   AND state IN ('queued', 'running', 'cancelling')",
                params![
                    next_state.as_str(),
                    reason_text,
                    u64_to_i64(revision)?,
                    operation.as_bytes().as_slice(),
                    u64_to_i64(current.revision)?,
                ],
            )
            .map_err(map_sqlite_error)?;
        if updated != 1 {
            return Err(OperationError::ConcurrentUpdate);
        }
        // The token-map guard spans COMMIT and signal so terminal compensation
        // cannot remove the last process-local token in that gap.
        let mut cancellations = self.lock_cancellations()?;
        let token = cancellations
            .get(&operation)
            .cloned()
            .ok_or(OperationError::NotFound)?;
        transaction.commit().map_err(map_sqlite_error)?;
        #[cfg(test)]
        self.pause_after_cancellation_commit()?;
        drop(connection);
        after_commit();
        let _ = token.cancel(reason);
        if next_state.is_terminal() {
            cancellations.remove(&operation);
        }
        drop(cancellations);
        if next_state.is_terminal() {
            self.prune_to(MAX_OPERATION_HISTORY)?;
        }
        Ok(CancellationOutcome {
            disposition: CancellationDisposition::Accepted,
            operation: self.status(operation)?,
        })
    }

    #[cfg(test)]
    fn install_cancellation_signal_hook(
        &self,
        committed: std::sync::mpsc::SyncSender<()>,
        release: std::sync::mpsc::Receiver<()>,
    ) -> Result<(), OperationError> {
        *self
            .cancellation_signal_hook
            .lock()
            .map_err(|_| OperationError::MutexPoisoned)? =
            Some(CancellationSignalHook { committed, release });
        Ok(())
    }

    #[cfg(test)]
    fn pause_after_cancellation_commit(&self) -> Result<(), OperationError> {
        let hook = self
            .cancellation_signal_hook
            .lock()
            .map_err(|_| OperationError::MutexPoisoned)?
            .take();
        let Some(hook) = hook else {
            return Ok(());
        };
        hook.committed
            .send(())
            .map_err(|_| OperationError::CorruptState)?;
        hook.release
            .recv()
            .map_err(|_| OperationError::CorruptState)
    }

    /// Atomically commits repository-index publication at one monotonic instant.
    ///
    /// The journal serialization point checks the live cancellation token and
    /// durable state together. A deadline or cancellation that already won is
    /// terminalized before this method returns. Success, final progress, and
    /// cleanup are one durable transaction, so a deadline cannot win between
    /// the publication decision and terminal completion.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::CancellationWon`] after persisting an elapsed
    /// deadline or cancellation, or a typed state/storage failure.
    pub fn complete_repository_publication(
        &self,
        operation: OperationId,
    ) -> Result<OperationRecord, OperationError> {
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        let current = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        if current.kind != OperationKind::RepositoryIndex {
            return Err(OperationError::InvalidStage);
        }
        if matches!(
            current.state,
            OperationState::Cancelled | OperationState::Interrupted
        ) {
            return Err(OperationError::CancellationWon);
        }
        if current.state.is_terminal() {
            return if current.state == OperationState::Succeeded {
                Ok(current)
            } else {
                Err(OperationError::InvalidStage)
            };
        }
        let mut cancellations = self.lock_cancellations()?;
        let cancellation = cancellations
            .get(&operation)
            .ok_or(OperationError::CorruptState)?;
        if let Some(reason) = cancellation.reason() {
            match reason {
                CancellationReason::DeadlineExceeded => {
                    if update_interrupted(&transaction, operation, RecoveryClass::DeadlineElapsed)?
                        != 1
                    {
                        return Err(OperationError::ConcurrentUpdate);
                    }
                }
                CancellationReason::ClientRequest
                | CancellationReason::ParentCancelled
                | CancellationReason::Shutdown
                | CancellationReason::ResourceLimit => {
                    if !matches!(
                        current.state,
                        OperationState::Running | OperationState::Cancelling
                    ) || current.stage != OperationStage::Executing
                    {
                        return Err(OperationError::InvalidStage);
                    }
                    let revision = if current.state == OperationState::Cancelling {
                        next_revision(next_revision(current.revision)?)?
                    } else {
                        next_revision(next_revision(next_revision(current.revision)?)?)?
                    };
                    let updated = transaction
                        .execute(
                            "UPDATE operations
                             SET state = 'cancelled', stage = 'cleanup',
                                 cancellation_requested = 1,
                                 cancellation_reason = ?1, revision = ?2
                             WHERE operation = ?3 AND revision = ?4
                               AND state IN ('running', 'cancelling')
                               AND stage = 'executing'",
                            params![
                                cancellation_reason_as_str(reason)?,
                                u64_to_i64(revision)?,
                                operation.as_bytes().as_slice(),
                                u64_to_i64(current.revision)?,
                            ],
                        )
                        .map_err(map_sqlite_error)?;
                    if updated != 1 {
                        return Err(OperationError::ConcurrentUpdate);
                    }
                }
                _ => return Err(OperationError::UnsupportedCancellationReason),
            }
            transaction.commit().map_err(map_sqlite_error)?;
            cancellations.remove(&operation);
            drop(cancellations);
            drop(connection);
            self.prune_to(MAX_OPERATION_HISTORY)?;
            return Err(OperationError::CancellationWon);
        }
        if current.state != OperationState::Running
            || current.stage != OperationStage::Executing
            || current.cancellation_requested
        {
            return Err(OperationError::CancellationWon);
        }
        let revision = next_revision(current.revision)?;
        let revision = next_revision(revision)?;
        let revision = next_revision(revision)?;
        let updated = transaction
            .execute(
                "UPDATE operations
                 SET state = 'succeeded', stage = 'cleanup',
                     completed = CASE WHEN total = 0 THEN 1 ELSE total END,
                     total = CASE WHEN total = 0 THEN 1 ELSE total END,
                     revision = ?1
                 WHERE operation = ?2 AND revision = ?3
                   AND kind = 'repository_index'
                   AND state = 'running' AND stage = 'executing'
                   AND cancellation_requested = 0",
                params![
                    u64_to_i64(revision)?,
                    operation.as_bytes().as_slice(),
                    u64_to_i64(current.revision)?,
                ],
            )
            .map_err(map_sqlite_error)?;
        if updated != 1 {
            return Err(OperationError::ConcurrentUpdate);
        }
        transaction.commit().map_err(map_sqlite_error)?;
        cancellations.remove(&operation);
        drop(cancellations);
        drop(connection);
        self.prune_to(MAX_OPERATION_HISTORY)?;
        self.status(operation)
    }

    /// Durably closes cancellation admission before external publication.
    ///
    /// This is the prepare phase for publication that spans the operation
    /// journal and another durable store. A caller must publish its external
    /// commit marker and then call
    /// [`Self::finish_authorized_repository_publication`]. If the process
    /// stops first, ordinary journal recovery leaves this operation
    /// interrupted.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::CancellationWon`] after persisting an elapsed
    /// deadline or cancellation, or a typed state/storage failure.
    pub fn authorize_repository_publication(
        &self,
        operation: OperationId,
    ) -> Result<OperationRecord, OperationError> {
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        let current = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        if current.kind != OperationKind::RepositoryIndex {
            return Err(OperationError::InvalidStage);
        }
        if matches!(
            current.state,
            OperationState::Cancelled | OperationState::Interrupted
        ) {
            return Err(OperationError::CancellationWon);
        }
        if current.state.is_terminal() {
            return if current.state == OperationState::Succeeded {
                Ok(current)
            } else {
                Err(OperationError::InvalidStage)
            };
        }
        if current.state == OperationState::Running
            && current.stage == OperationStage::Cleanup
            && !current.cancellation_requested
        {
            return Ok(current);
        }

        let mut cancellations = self.lock_cancellations()?;
        let cancellation = cancellations
            .get(&operation)
            .ok_or(OperationError::CorruptState)?;
        if let Some(reason) = cancellation.reason() {
            match reason {
                CancellationReason::DeadlineExceeded => {
                    if update_interrupted(&transaction, operation, RecoveryClass::DeadlineElapsed)?
                        != 1
                    {
                        return Err(OperationError::ConcurrentUpdate);
                    }
                }
                CancellationReason::ClientRequest
                | CancellationReason::ParentCancelled
                | CancellationReason::Shutdown
                | CancellationReason::ResourceLimit => {
                    if !matches!(
                        current.state,
                        OperationState::Running | OperationState::Cancelling
                    ) || current.stage != OperationStage::Executing
                    {
                        return Err(OperationError::InvalidStage);
                    }
                    let revision = if current.state == OperationState::Cancelling {
                        next_revision(next_revision(current.revision)?)?
                    } else {
                        next_revision(next_revision(next_revision(current.revision)?)?)?
                    };
                    let updated = transaction
                        .execute(
                            "UPDATE operations
                             SET state = 'cancelled', stage = 'cleanup',
                                 cancellation_requested = 1,
                                 cancellation_reason = ?1, revision = ?2
                             WHERE operation = ?3 AND revision = ?4
                               AND state IN ('running', 'cancelling')
                               AND stage = 'executing'",
                            params![
                                cancellation_reason_as_str(reason)?,
                                u64_to_i64(revision)?,
                                operation.as_bytes().as_slice(),
                                u64_to_i64(current.revision)?,
                            ],
                        )
                        .map_err(map_sqlite_error)?;
                    if updated != 1 {
                        return Err(OperationError::ConcurrentUpdate);
                    }
                }
                _ => return Err(OperationError::UnsupportedCancellationReason),
            }
            transaction.commit().map_err(map_sqlite_error)?;
            cancellations.remove(&operation);
            drop(cancellations);
            drop(connection);
            self.prune_to(MAX_OPERATION_HISTORY)?;
            return Err(OperationError::CancellationWon);
        }
        if current.state != OperationState::Running
            || current.stage != OperationStage::Executing
            || current.cancellation_requested
        {
            return Err(OperationError::CancellationWon);
        }

        let revision = next_revision(current.revision)?;
        let updated = transaction
            .execute(
                "UPDATE operations
                 SET stage = 'cleanup', revision = ?1
                 WHERE operation = ?2 AND revision = ?3
                   AND kind = 'repository_index'
                   AND state = 'running' AND stage = 'executing'
                   AND cancellation_requested = 0",
                params![
                    u64_to_i64(revision)?,
                    operation.as_bytes().as_slice(),
                    u64_to_i64(current.revision)?,
                ],
            )
            .map_err(map_sqlite_error)?;
        if updated != 1 {
            return Err(OperationError::ConcurrentUpdate);
        }
        transaction.commit().map_err(map_sqlite_error)?;
        cancellations.remove(&operation);
        drop(cancellations);
        drop(connection);
        self.status(operation)
    }

    /// Finishes a repository publication whose external commit marker exists.
    ///
    /// # Errors
    ///
    /// Returns a typed lifecycle or storage failure when publication was not
    /// authorized or another terminal outcome already won.
    pub fn finish_authorized_repository_publication(
        &self,
        operation: OperationId,
    ) -> Result<OperationRecord, OperationError> {
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        let current = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        if current.kind != OperationKind::RepositoryIndex {
            return Err(OperationError::InvalidStage);
        }
        if current.state == OperationState::Succeeded {
            return Ok(current);
        }
        if current.state != OperationState::Running
            || current.stage != OperationStage::Cleanup
            || current.cancellation_requested
        {
            return Err(OperationError::InvalidStage);
        }
        let revision = next_revision(next_revision(current.revision)?)?;
        let updated = transaction
            .execute(
                "UPDATE operations
                 SET state = 'succeeded',
                     completed = CASE WHEN total = 0 THEN 1 ELSE total END,
                     total = CASE WHEN total = 0 THEN 1 ELSE total END,
                     revision = ?1
                 WHERE operation = ?2 AND revision = ?3
                   AND kind = 'repository_index'
                   AND state = 'running' AND stage = 'cleanup'
                   AND cancellation_requested = 0",
                params![
                    u64_to_i64(revision)?,
                    operation.as_bytes().as_slice(),
                    u64_to_i64(current.revision)?,
                ],
            )
            .map_err(map_sqlite_error)?;
        if updated != 1 {
            return Err(OperationError::ConcurrentUpdate);
        }
        transaction.commit().map_err(map_sqlite_error)?;
        drop(connection);
        self.prune_to(MAX_OPERATION_HISTORY)?;
        self.status(operation)
    }

    /// Reconciles a durable external publication after finalization ambiguity.
    ///
    /// The caller may invoke this only for an operation identity recovered
    /// from a validated immutable publication marker. That marker is external
    /// commit proof whether the journal is still in authorized cleanup or was
    /// interrupted there by restart.
    ///
    /// # Errors
    ///
    /// Returns a typed lifecycle or storage failure when the operation is not
    /// an authorized cleanup phase of repository publication.
    pub fn reconcile_committed_repository_publication(
        &self,
        operation: OperationId,
    ) -> Result<OperationRecord, OperationError> {
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        let current = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        if current.kind != OperationKind::RepositoryIndex {
            return Err(OperationError::InvalidStage);
        }
        if current.state == OperationState::Succeeded {
            return Ok(current);
        }
        if !matches!(
            current.state,
            OperationState::Running | OperationState::Interrupted
        ) || current.stage != OperationStage::Cleanup
            || current.cancellation_requested
            || current.error.is_some()
        {
            return Err(OperationError::InvalidStage);
        }
        let revision = next_revision(next_revision(current.revision)?)?;
        let updated = transaction
            .execute(
                "UPDATE operations
                 SET state = 'succeeded',
                     completed = CASE WHEN total = 0 THEN 1 ELSE total END,
                     total = CASE WHEN total = 0 THEN 1 ELSE total END,
                     recovery_class = 'not_applicable', revision = ?1
                 WHERE operation = ?2 AND revision = ?3
                   AND kind = 'repository_index'
                   AND state IN ('running', 'interrupted') AND stage = 'cleanup'
                   AND cancellation_requested = 0 AND error_json IS NULL",
                params![
                    u64_to_i64(revision)?,
                    operation.as_bytes().as_slice(),
                    u64_to_i64(current.revision)?,
                ],
            )
            .map_err(map_sqlite_error)?;
        if updated != 1 {
            return Err(OperationError::ConcurrentUpdate);
        }
        transaction.commit().map_err(map_sqlite_error)?;
        drop(connection);
        self.prune_to(MAX_OPERATION_HISTORY)?;
        self.status(operation)
    }

    /// Requests authenticated client cancellation and returns state.
    ///
    /// # Errors
    ///
    /// Returns a typed authorization, lifecycle, or journal error.
    pub fn cancel(
        &self,
        operation: OperationId,
        actor: ClientInstanceId,
    ) -> Result<CancellationOutcome, OperationError> {
        self.request_cancellation(operation, CancellationAuthority::Client(actor))
    }

    /// Returns the in-memory cancellation notification for active work.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::NotFound`] when no active token exists.
    pub fn cancellation_token(
        &self,
        operation: OperationId,
    ) -> Result<Cancellation, OperationError> {
        self.lock_cancellations()?
            .get(&operation)
            .cloned()
            .ok_or(OperationError::NotFound)
    }

    #[cfg(test)]
    fn renew_lease(
        &self,
        operation: OperationId,
        owner: ClientInstanceId,
        expiry_unix_ms: u64,
    ) -> Result<OperationRecord, OperationError> {
        let connection = self.lock_connection()?;
        let current = load_record(&connection, operation)?.ok_or(OperationError::NotFound)?;
        if current.detached || current.owner != owner {
            return Err(OperationError::LeaseOwnerMismatch);
        }
        if current.cancellation_requested {
            return Err(OperationError::CancellationWon);
        }
        if current.lease_expires_unix_ms == Some(expiry_unix_ms) {
            return Ok(current);
        }
        if current.state.is_terminal() {
            return Err(OperationError::LeaseOwnerMismatch);
        }
        if expiry_unix_ms == 0 || expiry_unix_ms <= unix_time_ms()? {
            return Err(OperationError::InvalidLease);
        }
        if current
            .lease_expires_unix_ms
            .is_some_and(|existing| expiry_unix_ms < existing)
        {
            return Err(OperationError::InvalidLease);
        }
        let revision = next_revision(current.revision)?;
        let updated = connection
            .execute(
                "UPDATE operations SET lease_expires_unix_ms = ?1, revision = ?2
                 WHERE operation = ?3 AND revision = ?4 AND detached = 0 AND owner = ?5",
                params![
                    u64_to_i64(expiry_unix_ms)?,
                    u64_to_i64(revision)?,
                    operation.as_bytes().as_slice(),
                    u64_to_i64(current.revision)?,
                    owner.as_bytes().as_slice(),
                ],
            )
            .map_err(map_sqlite_error)?;
        if updated != 1 {
            return Err(OperationError::ConcurrentUpdate);
        }
        drop(connection);
        self.status(operation)
    }

    /// Interrupts active work after its process-local deadline elapses.
    ///
    /// The process-local scheduler decides when the deadline is due. Persisted
    /// wall-clock timestamps remain audit and restart-classification metadata.
    ///
    /// # Errors
    ///
    /// Returns a typed storage or concurrency error.
    pub fn interrupt_deadline(
        &self,
        operation: OperationId,
    ) -> Result<OperationRecord, OperationError> {
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        let current = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        if current.state.is_terminal()
            || current.cancellation_requested
            || current.kind == OperationKind::RepositoryIndex
                && current.stage == OperationStage::Cleanup
        {
            transaction.commit().map_err(map_sqlite_error)?;
            return Ok(current);
        }
        let updated = update_interrupted(&transaction, operation, RecoveryClass::DeadlineElapsed)?;
        if updated != 1 {
            return Err(OperationError::ConcurrentUpdate);
        }
        transaction.commit().map_err(map_sqlite_error)?;
        if let Some(token) = self.lock_cancellations()?.remove(&operation) {
            let _ = token.cancel(CancellationReason::DeadlineExceeded);
        }
        drop(connection);
        self.prune_to(MAX_OPERATION_HISTORY)?;
        self.status(operation)
    }

    /// Interrupts an attached operation when the selected lease expiry wins.
    ///
    /// The expected persisted expiry prevents an already-selected stale timer from
    /// interrupting a lease that was renewed before this transition committed.
    ///
    /// # Errors
    ///
    /// Returns a typed storage or concurrency error.
    pub fn interrupt_lease(
        &self,
        operation: OperationId,
        expected_expiry_unix_ms: u64,
    ) -> Result<OperationRecord, OperationError> {
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        let current = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        if current.state.is_terminal()
            || current.cancellation_requested
            || current.lease_expires_unix_ms != Some(expected_expiry_unix_ms)
            || current.kind == OperationKind::RepositoryIndex
                && current.stage == OperationStage::Cleanup
        {
            transaction.commit().map_err(map_sqlite_error)?;
            return Ok(current);
        }
        if current.detached {
            return Err(OperationError::CorruptState);
        }
        let updated = transaction
            .execute(
                "UPDATE operations
                 SET state = 'interrupted', recovery_class = 'lease_expired',
                     revision = revision + 1
                 WHERE operation = ?1
                   AND lease_expires_unix_ms = ?2
                   AND cancellation_requested = 0
                   AND state IN ('queued', 'running', 'cancelling')",
                params![
                    operation.as_bytes().as_slice(),
                    u64_to_i64(expected_expiry_unix_ms)?,
                ],
            )
            .map_err(map_sqlite_error)?;
        if updated != 1 {
            return Err(OperationError::ConcurrentUpdate);
        }
        transaction.commit().map_err(map_sqlite_error)?;
        if let Some(token) = self.lock_cancellations()?.remove(&operation) {
            let _ = token.cancel(CancellationReason::ParentCancelled);
        }
        drop(connection);
        self.prune_to(MAX_OPERATION_HISTORY)?;
        self.status(operation)
    }

    /// Interrupts at most `max_records` remaining nonterminal operations.
    ///
    /// One call is additionally capped to the journal's fixed mutation batch so
    /// a hostile caller cannot turn shutdown into an attacker-sized allocation.
    ///
    /// # Errors
    ///
    /// Returns a typed storage or bound error.
    pub fn interrupt_nonterminal(&self, max_records: usize) -> Result<u32, OperationError> {
        if max_records == 0 {
            return Ok(0);
        }
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        let ids = select_operation_ids(
            &transaction,
            "state IN ('queued', 'running', 'cancelling')",
            max_records,
            &[],
        )?;
        let mut interruptions = Vec::with_capacity(ids.len());
        for operation in ids {
            if update_interrupted(&transaction, operation, RecoveryClass::InterruptedByRestart)?
                == 1
            {
                interruptions.push(PendingInterruption {
                    operation,
                    reason: CancellationReason::Shutdown,
                    lease_expires_unix_ms: None,
                });
            }
        }
        let mut cancellations = self.lock_cancellations()?;
        transaction.commit().map_err(map_sqlite_error)?;
        for interruption in &interruptions {
            if let Some(token) = cancellations.remove(&interruption.operation) {
                let _ = token.cancel(interruption.reason);
            }
        }
        drop(cancellations);
        drop(connection);
        self.prune_to(MAX_OPERATION_HISTORY)?;
        u32::try_from(interruptions.len()).map_err(|_| OperationError::CorruptState)
    }

    /// Checkpoints the SQLite write-ahead log before orderly shutdown.
    ///
    /// # Errors
    ///
    /// Returns a typed SQLite failure.
    pub fn checkpoint(&self) -> Result<(), OperationError> {
        self.lock_connection()?
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(map_sqlite_error)
    }

    /// Loads one durable operation state.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::NotFound`] or a typed corruption/storage error.
    pub fn status(&self, operation: OperationId) -> Result<OperationRecord, OperationError> {
        let connection = self.lock_connection()?;
        let mut record = load_record(&connection, operation)?.ok_or(OperationError::NotFound)?;
        drop(connection);
        if let Some(error) = self.lock_errors()?.get(&operation).cloned() {
            record.error = Some(error);
        }
        Ok(record)
    }

    /// Loads durable repository context for one index operation.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::NotFound`] when the operation or its repository
    /// context is absent, or a typed corruption/storage failure.
    pub fn repository_operation_context(
        &self,
        operation: OperationId,
    ) -> Result<RepositoryOperationContext, OperationError> {
        let connection = self.lock_connection()?;
        let record = load_record(&connection, operation)?.ok_or(OperationError::NotFound)?;
        if !matches!(
            record.kind,
            OperationKind::RepositoryIndex | OperationKind::Recovery
        ) {
            return Err(OperationError::NotFound);
        }
        load_repository_operation_context(&connection, operation)?.ok_or(OperationError::NotFound)
    }

    /// Loads all retained repository contexts in newest-to-oldest order.
    ///
    /// The result is bounded by the operation journal's fixed row ceiling.
    ///
    /// # Errors
    ///
    /// Returns a typed corruption, allocation, or SQLite storage failure.
    pub fn repository_operation_contexts(
        &self,
    ) -> Result<Vec<RepositoryOperationContext>, OperationError> {
        let connection = self.lock_connection()?;
        load_repository_operation_contexts(&connection)
    }

    /// Loads retained repository-index contexts in newest-to-oldest order.
    ///
    /// Recovery history remains available through
    /// [`Self::repository_operation_contexts`], but is excluded here because it
    /// must not be reconstructed as schedulable index work during daemon startup.
    ///
    /// # Errors
    ///
    /// Returns a typed corruption, allocation, or SQLite storage failure.
    pub fn repository_index_operation_contexts(
        &self,
    ) -> Result<Vec<RepositoryOperationContext>, OperationError> {
        let connection = self.lock_connection()?;
        load_repository_operation_contexts_for_kind(
            &connection,
            Some(OperationKind::RepositoryIndex),
        )
    }

    /// Deletes terminal operation history owned by one repository.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::RepositoryBusy`] while matching work is
    /// nonterminal, or a typed corruption/storage failure.
    pub fn delete_repository_history(
        &self,
        repository: RepositoryId,
    ) -> Result<u32, OperationError> {
        let removed = {
            let mut connection = self.lock_connection()?;
            let transaction = connection.transaction().map_err(map_sqlite_error)?;
            let contexts = load_repository_operation_contexts(&transaction)?;
            let operations = contexts
                .into_iter()
                .filter_map(|context| {
                    (context.repository == repository).then_some(context.operation)
                })
                .collect::<Vec<_>>();
            for operation in &operations {
                let record =
                    load_record(&transaction, *operation)?.ok_or(OperationError::CorruptState)?;
                if !record.state.is_terminal() {
                    return Err(OperationError::RepositoryBusy);
                }
            }
            for operation in &operations {
                transaction
                    .execute(
                        "DELETE FROM application_meta
                         WHERE key IN (
                             ?1 || lower(hex(?4)),
                             ?2 || lower(hex(?4)),
                             ?3 || lower(hex(?4))
                         )",
                        params![
                            RELATIVE_TIMEOUT_META_PREFIX,
                            REPOSITORY_OPERATION_META_PREFIX,
                            REPOSITORY_OPERATION_PLANNING_META_PREFIX,
                            operation.as_bytes().as_slice()
                        ],
                    )
                    .map_err(map_sqlite_error)?;
                if transaction
                    .execute(
                        "DELETE FROM operations WHERE operation = ?1",
                        [operation.as_bytes().as_slice()],
                    )
                    .map_err(map_sqlite_error)?
                    != 1
                {
                    return Err(OperationError::CorruptState);
                }
            }
            transaction.commit().map_err(map_sqlite_error)?;
            operations
        };
        {
            let mut errors = self.lock_errors()?;
            for operation in &removed {
                errors.remove(operation);
            }
        }
        {
            let mut cancellations = self.lock_cancellations()?;
            for operation in &removed {
                cancellations.remove(operation);
            }
        }
        u32::try_from(removed.len()).map_err(|_| OperationError::CatalogRowLimitExceeded)
    }

    /// Persists monotonic source-file and source-byte observations.
    ///
    /// Stale observations are idempotent. A changed observation advances the
    /// operation revision in the same transaction as the durable context.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::NotFound`] without retained repository context,
    /// or a typed lifecycle, range, corruption, or storage failure.
    pub fn update_repository_observation(
        &self,
        operation: OperationId,
        files_examined: u64,
        bytes_examined: u64,
    ) -> Result<RepositoryOperationContext, OperationError> {
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        let record = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        if !matches!(
            record.kind,
            OperationKind::RepositoryIndex | OperationKind::Recovery
        ) {
            return Err(OperationError::NotFound);
        }
        let mut context = load_repository_operation_context(&transaction, operation)?
            .ok_or(OperationError::NotFound)?;
        let next_files = context.files_examined.max(files_examined);
        let next_bytes = context.bytes_examined.max(bytes_examined);
        if next_files == context.files_examined && next_bytes == context.bytes_examined {
            transaction.commit().map_err(map_sqlite_error)?;
            return Ok(context);
        }
        context.files_examined = next_files;
        context.bytes_examined = next_bytes;
        store_repository_operation_context(&transaction, &context)?;
        let updated = transaction
            .execute(
                "UPDATE operations SET revision = ?1
                 WHERE operation = ?2 AND revision = ?3",
                params![
                    u64_to_i64(next_revision(record.revision)?)?,
                    operation.as_bytes().as_slice(),
                    u64_to_i64(record.revision)?,
                ],
            )
            .map_err(map_sqlite_error)?;
        if updated != 1 {
            return Err(OperationError::ConcurrentUpdate);
        }
        transaction.commit().map_err(map_sqlite_error)?;
        Ok(context)
    }

    /// Persists immutable pre-execution closure and cost estimates.
    ///
    /// Matching retries are idempotent. A new planning record advances the
    /// operation revision atomically so status waiters can observe it while the
    /// operation is still running.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::NotFound`] without retained index context,
    /// [`OperationError::IllegalTransition`] outside running execution, or a
    /// typed conflict, corruption, allocation, or storage failure.
    pub fn record_repository_planning(
        &self,
        operation: OperationId,
        planning: RepositoryOperationPlanning,
    ) -> Result<RepositoryOperationContext, OperationError> {
        validate_repository_operation_planning(&planning)?;
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        let record = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        if record.kind != OperationKind::RepositoryIndex {
            return Err(OperationError::NotFound);
        }
        if record.state != OperationState::Running {
            return Err(OperationError::IllegalTransition {
                from: record.state,
                to: OperationState::Running,
            });
        }
        if record.stage != OperationStage::Executing {
            return Err(OperationError::InvalidStage);
        }
        let mut context = load_repository_operation_context(&transaction, operation)?
            .ok_or(OperationError::NotFound)?;
        match &context.planning {
            Some(existing) if existing != &planning => {
                return Err(OperationError::SubmissionConflict);
            }
            Some(_) => {
                transaction.commit().map_err(map_sqlite_error)?;
                return Ok(context);
            }
            None => {}
        }
        store_repository_operation_planning(&transaction, operation, &planning)?;
        let updated = transaction
            .execute(
                "UPDATE operations SET revision = ?1
                 WHERE operation = ?2 AND revision = ?3
                   AND state = 'running' AND stage = 'executing'",
                params![
                    u64_to_i64(next_revision(record.revision)?)?,
                    operation.as_bytes().as_slice(),
                    u64_to_i64(record.revision)?,
                ],
            )
            .map_err(map_sqlite_error)?;
        if updated != 1 {
            return Err(OperationError::ConcurrentUpdate);
        }
        transaction.commit().map_err(map_sqlite_error)?;
        context.planning = Some(planning);
        Ok(context)
    }

    /// Persists the immutable generation published by a successful index operation.
    ///
    /// This projection outlives generation-retention pruning, so operation
    /// status remains reconstructible for the full journal-retention window.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::NotFound`] without retained repository context,
    /// [`OperationError::IllegalTransition`] before durable success, or a typed
    /// conflict, corruption, allocation, or storage failure.
    pub fn record_repository_publication(
        &self,
        operation: OperationId,
        generation: GenerationId,
    ) -> Result<RepositoryOperationContext, OperationError> {
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        let record = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        if record.kind != OperationKind::RepositoryIndex {
            return Err(OperationError::NotFound);
        }
        if record.state != OperationState::Succeeded {
            return Err(OperationError::IllegalTransition {
                from: record.state,
                to: OperationState::Succeeded,
            });
        }
        let mut context = load_repository_operation_context(&transaction, operation)?
            .ok_or(OperationError::NotFound)?;
        match context.published_generation {
            Some(existing) if existing != generation => {
                return Err(OperationError::SubmissionConflict);
            }
            Some(_) => {
                transaction.commit().map_err(map_sqlite_error)?;
                return Ok(context);
            }
            None => {}
        }
        context.published_generation = Some(generation);
        store_repository_operation_context(&transaction, &context)?;
        transaction.commit().map_err(map_sqlite_error)?;
        Ok(context)
    }

    /// Persists immutable source-free evidence for a successful index operation.
    ///
    /// Matching retries are idempotent. Conflicting evidence is rejected so a
    /// terminal receipt cannot silently change after clients have observed it.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::NotFound`] without retained index context,
    /// [`OperationError::IllegalTransition`] before durable success, or a typed
    /// conflict, corruption, allocation, or storage failure.
    pub fn record_repository_evidence(
        &self,
        operation: OperationId,
        evidence: RepositoryOperationEvidence,
    ) -> Result<RepositoryOperationContext, OperationError> {
        validate_repository_operation_evidence(&evidence)?;
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        let record = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        if record.kind != OperationKind::RepositoryIndex {
            return Err(OperationError::NotFound);
        }
        if record.state != OperationState::Succeeded {
            return Err(OperationError::IllegalTransition {
                from: record.state,
                to: OperationState::Succeeded,
            });
        }
        let mut context = load_repository_operation_context(&transaction, operation)?
            .ok_or(OperationError::NotFound)?;
        if let Some(planning) = &context.planning {
            validate_repository_planning_outcome(planning, &evidence)?;
        }
        match &context.evidence {
            Some(existing) if existing != &evidence => {
                return Err(OperationError::SubmissionConflict);
            }
            Some(_) => {
                transaction.commit().map_err(map_sqlite_error)?;
                return Ok(context);
            }
            None => {}
        }
        context.evidence = Some(evidence);
        store_repository_operation_context(&transaction, &context)?;
        transaction.commit().map_err(map_sqlite_error)?;
        Ok(context)
    }

    /// Loads the newest bounded terminal records in newest-to-oldest order.
    ///
    /// The caller-provided limit is capped by [`MAX_RECENT_TERMINAL_OPERATIONS`]
    /// so diagnostic collection cannot allocate in proportion to catalog history.
    ///
    /// # Errors
    ///
    /// Returns a typed corruption or SQLite storage failure.
    pub fn recent_terminal(
        &self,
        max_records: usize,
    ) -> Result<Vec<OperationRecord>, OperationError> {
        let connection = self.lock_connection()?;
        let ids = select_recent_terminal_operation_ids(&connection, max_records)?;
        drop(connection);
        ids.into_iter()
            .map(|operation| self.status(operation))
            .collect()
    }

    /// Returns bounded source-free SQLite and catalog allocation facts.
    ///
    /// # Errors
    ///
    /// Returns a typed corruption or SQLite storage failure.
    pub fn support_snapshot(&self) -> Result<OperationJournalSupportSnapshot, OperationError> {
        let connection = self.lock_connection()?;
        let storage = catalog_storage(&connection)?;
        let sqlite_version = connection
            .query_row("SELECT sqlite_version()", [], |row| row.get::<_, String>(0))
            .map_err(map_sqlite_error)?;
        let page_size_bytes = nonnegative_i64_to_u64(
            connection
                .query_row("PRAGMA page_size", [], |row| row.get(0))
                .map_err(map_sqlite_error)?,
        )?;
        let page_count = nonnegative_i64_to_u64(
            connection
                .query_row("PRAGMA page_count", [], |row| row.get(0))
                .map_err(map_sqlite_error)?,
        )?;
        let allocated_bytes = page_size_bytes
            .checked_mul(page_count)
            .ok_or(OperationError::CorruptState)?;
        Ok(OperationJournalSupportSnapshot {
            schema_version: OPERATION_SCHEMA_VERSION,
            sqlite_version,
            persistent: storage == CatalogStorage::Persistent,
            page_size_bytes,
            page_count,
            allocated_bytes,
            maximum_catalog_bytes: MAX_CATALOG_BYTES,
            maximum_wal_bytes: MAX_CATALOG_WAL_BYTES,
            maximum_shm_bytes: MAX_CATALOG_SHM_BYTES,
        })
    }

    /// Returns bounded nonterminal operation counts.
    ///
    /// # Errors
    ///
    /// Returns a typed SQLite or integer-conversion failure.
    pub fn counts(&self) -> Result<OperationCounts, OperationError> {
        let connection = self.lock_connection()?;
        query_operation_counts(&connection)
    }

    /// Reads source-free counts from a persistent catalog under a monotonic timeout.
    ///
    /// The probe uses an independent read-only connection and validates the
    /// Rootlight catalog identity and schema before reading aggregate state. It
    /// neither runs recovery nor mutates the catalog.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::DiagnosticTimedOut`] when `timeout` is zero or
    /// elapses, or another [`OperationError`] for open, policy, identity, schema,
    /// integrity, or integer-conversion failures.
    pub fn counts_path_with_timeout(
        path: &Path,
        timeout: Duration,
    ) -> Result<OperationCounts, OperationError> {
        if timeout.is_zero() {
            return Err(OperationError::DiagnosticTimedOut);
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(OperationError::DiagnosticTimedOut)?;
        Self::counts_path_until(path, deadline)
    }

    /// Reads source-free counts from a persistent catalog before a monotonic deadline.
    ///
    /// The probe uses an independent read-only connection and validates the
    /// Rootlight catalog identity and schema before reading aggregate state. It
    /// neither runs recovery nor mutates the catalog.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::DiagnosticTimedOut`] when `deadline` has elapsed,
    /// or another [`OperationError`] for open, policy, identity, schema, integrity,
    /// or integer-conversion failures.
    pub fn counts_path_until(
        path: &Path,
        deadline: Instant,
    ) -> Result<OperationCounts, OperationError> {
        let connection = open_validated_read_only_catalog(path, deadline)?;
        let counts = map_diagnostic_timeout(query_operation_counts(&connection))?;
        check_diagnostic_deadline(deadline)?;
        Ok(counts)
    }

    /// Returns the number of durable nonterminal operations.
    ///
    /// # Errors
    ///
    /// Returns a typed SQLite or integer-conversion failure.
    pub fn active_count(&self) -> Result<u32, OperationError> {
        Ok(self.counts()?.active())
    }

    /// Revalidates catalog identity, schema, connection policy, and page integrity.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError`] when the catalog is foreign, tampered, corrupt,
    /// or no longer uses the configured defensive SQLite policy.
    pub fn quick_check(&self) -> Result<(), OperationError> {
        let connection = self.lock_connection()?;
        let storage = catalog_storage(&connection)?;
        validate_catalog_identity(&connection)?;
        validate_schema(&connection, storage)?;
        validate_operation_row_limit(&connection)?;
        validate_relative_timeout_intents(&connection)?;
        validate_repository_operation_contexts(&connection)
    }

    /// Revalidates a persistent catalog through a separate read-only connection.
    ///
    /// This path never acquires the journal's writer mutex, so bounded diagnostics
    /// cannot block status, cancellation, or durable completion on that lock.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError`] for open, policy, identity, schema, or integrity failures.
    pub fn quick_check_path(path: &Path) -> Result<(), OperationError> {
        Self::quick_check_path_with_timeout(path, CATALOG_BUSY_TIMEOUT)
    }

    /// Revalidates a persistent catalog with a monotonic SQLite progress deadline.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError`] for open, timeout, policy, identity, schema, or
    /// integrity failures.
    pub fn quick_check_path_with_timeout(
        path: &Path,
        timeout: Duration,
    ) -> Result<(), OperationError> {
        if timeout.is_zero() {
            return Err(OperationError::DiagnosticTimedOut);
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(OperationError::DiagnosticTimedOut)?;
        Self::quick_check_path_until(path, deadline)
    }

    /// Revalidates a persistent catalog against an existing monotonic deadline.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError`] for an expired deadline, open, policy, identity,
    /// schema, or integrity failure.
    pub fn quick_check_path_until(path: &Path, deadline: Instant) -> Result<(), OperationError> {
        open_validated_read_only_catalog(path, deadline).map(|_| ())
    }

    fn recover_nonterminal(&self, now_unix_ms: u64) -> Result<(), OperationError> {
        let mut recovered = 0_usize;
        loop {
            let changed = self.recover_nonterminal_batch(now_unix_ms, CATALOG_MUTATION_BATCH)?;
            if changed == 0 {
                return Ok(());
            }
            recovered = recovered
                .checked_add(usize::try_from(changed).map_err(|_| OperationError::CorruptState)?)
                .ok_or(OperationError::CorruptState)?;
            if recovered > MAX_OPERATION_ROWS {
                return Err(OperationError::CatalogRowLimitExceeded);
            }
        }
    }

    fn interrupt_started(
        &self,
        operation: OperationId,
        recovery: RecoveryClass,
        reason: CancellationReason,
    ) -> Result<OperationRecord, OperationError> {
        self.interrupt_started_with(operation, recovery, reason, || {})
    }

    fn interrupt_started_with(
        &self,
        operation: OperationId,
        recovery: RecoveryClass,
        reason: CancellationReason,
        mut after_commit: impl FnMut(),
    ) -> Result<OperationRecord, OperationError> {
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        let current = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        if current.state.is_terminal() {
            transaction.commit().map_err(map_sqlite_error)?;
            return Ok(current);
        }
        if !matches!(
            current.state,
            OperationState::Running | OperationState::Cancelling
        ) {
            return Err(OperationError::ConcurrentUpdate);
        }
        let updated = if current.cancellation_requested {
            transaction
                .execute(
                    "UPDATE operations
                     SET state = 'cancelled', revision = ?1
                     WHERE operation = ?2 AND revision = ?3
                       AND state = 'cancelling' AND cancellation_requested = 1",
                    params![
                        u64_to_i64(next_revision(current.revision)?)?,
                        operation.as_bytes().as_slice(),
                        u64_to_i64(current.revision)?,
                    ],
                )
                .map_err(map_sqlite_error)?
        } else {
            transaction
                .execute(
                    "UPDATE operations
                     SET state = 'interrupted', recovery_class = ?1, revision = ?2
                     WHERE operation = ?3 AND revision = ?4
                       AND state = 'running' AND cancellation_requested = 0",
                    params![
                        recovery.as_str(),
                        u64_to_i64(next_revision(current.revision)?)?,
                        operation.as_bytes().as_slice(),
                        u64_to_i64(current.revision)?,
                    ],
                )
                .map_err(map_sqlite_error)?
        };
        if updated != 1 {
            return Err(OperationError::ConcurrentUpdate);
        }
        let interrupted = load_record(&transaction, operation)?.ok_or(OperationError::NotFound)?;
        transaction.commit().map_err(map_sqlite_error)?;
        drop(connection);
        after_commit();
        if let Some(token) = self.lock_cancellations()?.remove(&operation)
            && !current.cancellation_requested
        {
            let _ = token.cancel(reason);
        }
        self.prune_to(MAX_OPERATION_HISTORY)?;
        Ok(interrupted)
    }

    fn recover_nonterminal_batch(
        &self,
        now_unix_ms: u64,
        max_records: usize,
    ) -> Result<u32, OperationError> {
        let max_records = max_records.min(CATALOG_MUTATION_BATCH);
        if max_records == 0 {
            return Ok(0);
        }
        let mut connection = self.lock_connection()?;
        let transaction = connection.transaction().map_err(map_sqlite_error)?;
        let ids = select_operation_ids(
            &transaction,
            "state IN ('queued', 'running', 'cancelling')",
            max_records,
            &[],
        )?;
        let mut changed = 0_u32;
        for operation in &ids {
            let record =
                load_record(&transaction, *operation)?.ok_or(OperationError::CorruptState)?;
            let recovery = recovery_for(&record, now_unix_ms);
            changed = changed
                .checked_add(update_interrupted(&transaction, *operation, recovery)?)
                .ok_or(OperationError::CorruptState)?;
        }
        if changed != u32::try_from(ids.len()).map_err(|_| OperationError::CorruptState)? {
            return Err(OperationError::CorruptState);
        }
        transaction.commit().map_err(map_sqlite_error)?;
        Ok(changed)
    }

    fn prune_to(&self, limit: usize) -> Result<(), OperationError> {
        if limit > MAX_OPERATION_ROWS {
            return Err(OperationError::CorruptState);
        }
        let mut pruned_total = 0_usize;
        loop {
            let pruned = self.prune_batch(limit, CATALOG_MUTATION_BATCH)?;
            if pruned == 0 {
                return Ok(());
            }
            pruned_total = pruned_total
                .checked_add(pruned)
                .ok_or(OperationError::CorruptState)?;
            if pruned_total > MAX_OPERATION_ROWS {
                return Err(OperationError::CatalogRowLimitExceeded);
            }
        }
    }

    fn prune_batch(&self, limit: usize, batch: usize) -> Result<usize, OperationError> {
        let batch = batch.min(CATALOG_MUTATION_BATCH);
        if batch == 0 {
            return Ok(0);
        }
        let pruned = {
            let mut connection = self.lock_connection()?;
            let transaction = connection.transaction().map_err(map_sqlite_error)?;
            let pruned = select_prunable_operation_ids(&transaction, limit, batch)?;
            for operation in &pruned {
                transaction
                    .execute(
                        "DELETE FROM application_meta
                         WHERE key IN (
                             ?1 || lower(hex(?4)),
                             ?2 || lower(hex(?4)),
                             ?3 || lower(hex(?4))
                         )",
                        params![
                            RELATIVE_TIMEOUT_META_PREFIX,
                            REPOSITORY_OPERATION_META_PREFIX,
                            REPOSITORY_OPERATION_PLANNING_META_PREFIX,
                            operation.as_bytes().as_slice()
                        ],
                    )
                    .map_err(map_sqlite_error)?;
                let deleted = transaction
                    .execute(
                        "DELETE FROM operations WHERE operation = ?1",
                        [operation.as_bytes().as_slice()],
                    )
                    .map_err(map_sqlite_error)?;
                if deleted != 1 {
                    return Err(OperationError::CorruptState);
                }
            }
            transaction.commit().map_err(map_sqlite_error)?;
            pruned
        };
        let mut errors = self.lock_errors()?;
        for operation in &pruned {
            errors.remove(operation);
        }
        Ok(pruned.len())
    }

    fn lock_connection(&self) -> Result<std::sync::MutexGuard<'_, Connection>, OperationError> {
        self.connection
            .lock()
            .map_err(|_| OperationError::MutexPoisoned)
    }

    fn lock_cancellations(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<OperationId, Cancellation>>, OperationError>
    {
        self.cancellations
            .lock()
            .map_err(|_| OperationError::MutexPoisoned)
    }

    fn lock_errors(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<OperationId, PublicError>>, OperationError> {
        self.errors
            .lock()
            .map_err(|_| OperationError::MutexPoisoned)
    }
}

fn validate_catalog_file_sizes(path: &Path) -> Result<(), OperationError> {
    for (candidate, maximum) in [
        (path.to_path_buf(), MAX_CATALOG_BYTES),
        (sqlite_sidecar_path(path, "-wal"), MAX_CATALOG_WAL_BYTES),
        (sqlite_sidecar_path(path, "-shm"), MAX_CATALOG_SHM_BYTES),
    ] {
        match fs::metadata(candidate) {
            Ok(metadata) if metadata.len() > maximum => {
                return Err(OperationError::CatalogTooLarge);
            }
            Ok(_) => {}
            Err(source) if source.kind() == io::ErrorKind::NotFound => {}
            Err(source) => return Err(OperationError::CatalogInspection(source)),
        }
    }
    Ok(())
}

fn sqlite_sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut sidecar = path.as_os_str().to_os_string();
    sidecar.push(suffix);
    PathBuf::from(sidecar)
}

fn validate_operation_row_limit(connection: &Connection) -> Result<(), OperationError> {
    let offset = i64::try_from(MAX_OPERATION_ROWS).map_err(|_| OperationError::CorruptState)?;
    let excess = connection
        .query_row(
            "SELECT 1 FROM operations ORDER BY sequence ASC LIMIT 1 OFFSET ?1",
            [offset],
            |_| Ok(()),
        )
        .optional()
        .map_err(map_sqlite_error)?;
    if excess.is_some() {
        Err(OperationError::CatalogRowLimitExceeded)
    } else {
        Ok(())
    }
}

fn ensure_operation_row_capacity(connection: &Connection) -> Result<(), OperationError> {
    let last_available =
        i64::try_from(MAX_OPERATION_ROWS - 1).map_err(|_| OperationError::CorruptState)?;
    let at_capacity = connection
        .query_row(
            "SELECT 1 FROM operations ORDER BY sequence ASC LIMIT 1 OFFSET ?1",
            [last_available],
            |_| Ok(()),
        )
        .optional()
        .map_err(map_sqlite_error)?;
    if at_capacity.is_some() {
        Err(OperationError::CatalogRowLimitExceeded)
    } else {
        Ok(())
    }
}

/// Exclusive operating-system lock for the writable catalog.
///
/// The private file may remain after shutdown. Ownership follows the file handle,
/// so process termination releases the lock without PID probing or stale deletion.
#[derive(Debug)]
pub struct CatalogWriterLock {
    file: File,
}

impl CatalogWriterLock {
    /// Acquires the exclusive catalog writer.
    ///
    /// # Errors
    ///
    /// Returns [`OperationError::WriterBusy`] while another process owns the lock.
    pub fn acquire(path: &Path, _nonce: [u8; 16]) -> Result<Self, OperationError> {
        let file = private_lock_file(path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(OperationError::WriterBusy),
            Err(TryLockError::Error(source)) => return Err(OperationError::LockIo(source)),
        }
        Ok(Self { file })
    }
}

impl Drop for CatalogWriterLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn configure_catalog_connection(
    connection: &Connection,
    storage: CatalogStorage,
) -> Result<(), OperationError> {
    connection
        .busy_timeout(CATALOG_BUSY_TIMEOUT)
        .map_err(map_sqlite_error)?;
    for (config, enabled) in [
        (DbConfig::SQLITE_DBCONFIG_ENABLE_FKEY, true),
        (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
        (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
        (DbConfig::SQLITE_DBCONFIG_DQS_DDL, false),
        (DbConfig::SQLITE_DBCONFIG_DQS_DML, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_ATTACH_CREATE, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_ATTACH_WRITE, false),
    ] {
        let observed = connection
            .set_db_config(config, enabled)
            .map_err(map_sqlite_error)?;
        if observed != enabled {
            return Err(OperationError::UnsupportedSqliteConfiguration);
        }
    }
    let requested_mode = match storage {
        CatalogStorage::Persistent => "WAL",
        CatalogStorage::Memory => "MEMORY",
    };
    let journal_mode: String = connection
        .pragma_update_and_check(None, "journal_mode", requested_mode, |row| row.get(0))
        .map_err(map_sqlite_error)?;
    if !journal_mode.eq_ignore_ascii_case(storage.journal_mode()) {
        return Err(OperationError::UnsupportedSqliteConfiguration);
    }
    connection
        .execute_batch(
            "PRAGMA synchronous = FULL;
             PRAGMA wal_autocheckpoint = 256;
             PRAGMA temp_store = MEMORY;",
        )
        .map_err(map_sqlite_error)?;
    validate_catalog_connection(connection, storage)
}

fn remaining_diagnostic_time(deadline: Instant) -> Result<Duration, OperationError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or(OperationError::DiagnosticTimedOut)
}

fn open_validated_read_only_catalog(
    path: &Path,
    deadline: Instant,
) -> Result<Connection, OperationError> {
    check_diagnostic_deadline(deadline)?;
    let file_sizes = validate_catalog_file_sizes(path);
    check_diagnostic_deadline(deadline)?;
    file_sizes?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    let connection = Connection::open_with_flags(path, flags).map_err(map_sqlite_error)?;
    connection.busy_handler(None).map_err(map_sqlite_error)?;
    connection
        .progress_handler(1_000, Some(move || Instant::now() >= deadline))
        .map_err(map_sqlite_error)?;
    configure_read_only_diagnostic_connection(&connection)?;
    check_diagnostic_deadline(deadline)?;
    map_diagnostic_timeout(validate_catalog_identity(&connection))?;
    check_diagnostic_deadline(deadline)?;
    map_diagnostic_timeout(validate_schema(&connection, CatalogStorage::Persistent))?;
    check_diagnostic_deadline(deadline)?;
    map_diagnostic_timeout(validate_operation_row_limit(&connection))?;
    check_diagnostic_deadline(deadline)?;
    map_diagnostic_timeout(validate_relative_timeout_intents(&connection))?;
    check_diagnostic_deadline(deadline)?;
    map_diagnostic_timeout(validate_repository_operation_contexts(&connection))?;
    check_diagnostic_deadline(deadline)?;
    Ok(connection)
}

fn check_diagnostic_deadline(deadline: Instant) -> Result<(), OperationError> {
    remaining_diagnostic_time(deadline).map(|_| ())
}

fn map_diagnostic_timeout<T>(result: Result<T, OperationError>) -> Result<T, OperationError> {
    match result {
        Err(OperationError::Sqlite(error))
            if error.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted) =>
        {
            Err(OperationError::DiagnosticTimedOut)
        }
        result => result,
    }
}

fn configure_read_only_diagnostic_connection(
    connection: &Connection,
) -> Result<(), OperationError> {
    for (config, enabled) in [
        (DbConfig::SQLITE_DBCONFIG_ENABLE_FKEY, true),
        (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
        (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
        (DbConfig::SQLITE_DBCONFIG_DQS_DDL, false),
        (DbConfig::SQLITE_DBCONFIG_DQS_DML, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_ATTACH_CREATE, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_ATTACH_WRITE, false),
    ] {
        let observed = connection
            .set_db_config(config, enabled)
            .map_err(map_sqlite_error)?;
        if observed != enabled {
            return Err(OperationError::UnsupportedSqliteConfiguration);
        }
    }
    connection
        .execute_batch("PRAGMA query_only = ON; PRAGMA temp_store = MEMORY;")
        .map_err(map_sqlite_error)?;
    install_catalog_authorizer(connection)?;
    Ok(())
}

fn query_operation_counts(connection: &Connection) -> Result<OperationCounts, OperationError> {
    let (queued, running, cancelling): (i64, i64, i64) = connection
        .query_row(
            "SELECT
                COALESCE(SUM(CASE WHEN state = 'queued' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN state = 'running' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN state = 'cancelling' THEN 1 ELSE 0 END), 0)
             FROM operations",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(map_sqlite_error)?;
    Ok(OperationCounts {
        queued: nonnegative_i64_to_u32(queued)?,
        running: nonnegative_i64_to_u32(running)?,
        cancelling: nonnegative_i64_to_u32(cancelling)?,
    })
}

fn catalog_storage(connection: &Connection) -> Result<CatalogStorage, OperationError> {
    let journal_mode: String = connection
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .map_err(map_sqlite_error)?;
    if journal_mode.eq_ignore_ascii_case(CatalogStorage::Persistent.journal_mode()) {
        Ok(CatalogStorage::Persistent)
    } else if journal_mode.eq_ignore_ascii_case(CatalogStorage::Memory.journal_mode()) {
        Ok(CatalogStorage::Memory)
    } else {
        Err(OperationError::UnsupportedSqliteConfiguration)
    }
}

fn validate_catalog_connection(
    connection: &Connection,
    storage: CatalogStorage,
) -> Result<(), OperationError> {
    let journal_mode: String = connection
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .map_err(map_sqlite_error)?;
    let synchronous: i64 = connection
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
        .map_err(map_sqlite_error)?;
    let foreign_keys: i64 = connection
        .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
        .map_err(map_sqlite_error)?;
    let trusted_schema: i64 = connection
        .query_row("PRAGMA trusted_schema", [], |row| row.get(0))
        .map_err(map_sqlite_error)?;
    if !journal_mode.eq_ignore_ascii_case(storage.journal_mode())
        || synchronous != 2
        || foreign_keys != 1
        || trusted_schema != 0
        || !connection
            .db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE)
            .map_err(map_sqlite_error)?
        || connection
            .db_config(DbConfig::SQLITE_DBCONFIG_DQS_DDL)
            .map_err(map_sqlite_error)?
        || connection
            .db_config(DbConfig::SQLITE_DBCONFIG_DQS_DML)
            .map_err(map_sqlite_error)?
        || connection
            .db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_ATTACH_CREATE)
            .map_err(map_sqlite_error)?
        || connection
            .db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_ATTACH_WRITE)
            .map_err(map_sqlite_error)?
    {
        return Err(OperationError::UnsupportedSqliteConfiguration);
    }
    Ok(())
}

fn install_catalog_authorizer(connection: &Connection) -> Result<(), OperationError> {
    connection
        .authorizer(Some(
            |context: rusqlite::hooks::AuthContext<'_>| match context.action {
                AuthAction::Attach { .. }
                | AuthAction::Detach { .. }
                | AuthAction::CreateTempIndex { .. }
                | AuthAction::CreateTempTable { .. }
                | AuthAction::CreateTempTrigger { .. }
                | AuthAction::CreateTempView { .. }
                | AuthAction::DropTempIndex { .. }
                | AuthAction::DropTempTable { .. }
                | AuthAction::DropTempTrigger { .. }
                | AuthAction::DropTempView { .. }
                | AuthAction::CreateVtable { .. }
                | AuthAction::DropVtable { .. } => Authorization::Deny,
                _ => Authorization::Allow,
            },
        ))
        .map_err(map_sqlite_error)
}

fn migrate_schema(
    connection: &mut Connection,
    storage: CatalogStorage,
) -> Result<(), OperationError> {
    let observed_application_id = pragma_u32(connection, "application_id")?;
    let observed = pragma_u32(connection, "user_version")?;
    let has_rootlight_tables = table_exists(connection, "operations")?
        || table_exists(connection, "application_meta")?
        || table_exists(connection, "migrations")?;
    if observed_application_id != 0 && observed_application_id != CATALOG_APPLICATION_ID {
        return Err(OperationError::ForeignCatalog);
    }
    if observed_application_id == 0
        && !has_rootlight_tables
        && database_has_user_tables(connection)?
    {
        return Err(OperationError::ForeignCatalog);
    }
    if observed > OPERATION_SCHEMA_VERSION {
        return Err(OperationError::UnsupportedSchemaVersion { observed });
    }
    if observed == OPERATION_SCHEMA_VERSION {
        validate_schema(connection, storage)?;
        return Ok(());
    }

    let transaction = connection.transaction().map_err(map_sqlite_error)?;
    match observed {
        0 if !table_exists(&transaction, "operations")? => create_schema(&transaction)?,
        0 if is_prototype_schema(&transaction)? => migrate_prototype(&transaction)?,
        1 if is_version_one_operations_schema(&transaction)? => migrate_version_one(&transaction)?,
        2 if is_version_two_operations_schema(&transaction)? => migrate_version_two(&transaction)?,
        3 if is_version_three_operations_schema(&transaction)? => {
            migrate_version_three(&transaction)?
        }
        4 if is_version_four_operations_schema(&transaction)? => {
            migrate_version_four(&transaction)?
        }
        _ => return Err(OperationError::UnsupportedLegacySchema),
    }
    record_catalog_metadata(&transaction)?;
    transaction
        .pragma_update(None, "application_id", CATALOG_APPLICATION_ID)
        .map_err(map_sqlite_error)?;
    transaction
        .pragma_update(None, "user_version", OPERATION_SCHEMA_VERSION)
        .map_err(map_sqlite_error)?;
    transaction.commit().map_err(map_sqlite_error)?;
    validate_schema(connection, storage)
}

const APPLICATION_META_SCHEMA_SQL: &str = "CREATE TABLE application_meta (
                key TEXT PRIMARY KEY NOT NULL,
                value BLOB NOT NULL
            ) STRICT";
const MIGRATIONS_SCHEMA_SQL: &str = "CREATE TABLE migrations (
                migration_id INTEGER PRIMARY KEY NOT NULL,
                checksum BLOB NOT NULL CHECK(length(checksum) = 32)
            ) STRICT";
const VERSION_ONE_OPERATIONS_SCHEMA_SQL: &str = "CREATE TABLE operations (
                operation BLOB PRIMARY KEY NOT NULL CHECK(length(operation) = 16),
                kind TEXT NOT NULL CHECK(kind IN ('control_probe')),
                plan_hash BLOB NOT NULL CHECK(length(plan_hash) = 32),
                owner BLOB NOT NULL CHECK(length(owner) = 16),
                detached INTEGER NOT NULL CHECK(detached IN (0, 1)),
                deadline_unix_ms INTEGER CHECK(deadline_unix_ms > 0),
                lease_expires_unix_ms INTEGER CHECK(lease_expires_unix_ms > 0),
                state TEXT NOT NULL CHECK(state IN (
                    'queued', 'running', 'cancelling', 'succeeded', 'failed',
                    'cancelled', 'interrupted'
                )),
                stage TEXT NOT NULL CHECK(stage IN ('accepted', 'executing', 'cleanup')),
                cancellation_requested INTEGER NOT NULL CHECK(cancellation_requested IN (0, 1)),
                cancellation_reason TEXT CHECK(cancellation_reason IN (
                    'client_request', 'parent_cancelled', 'deadline_exceeded',
                    'shutdown', 'resource_limit'
                )),
                recovery_class TEXT NOT NULL CHECK(recovery_class IN (
                    'not_applicable', 'interrupted_by_restart', 'deadline_elapsed', 'lease_expired'
                )),
                revision INTEGER NOT NULL CHECK(revision >= 1),
                completed INTEGER NOT NULL CHECK(completed >= 0 AND completed <= 4294967295),
                total INTEGER NOT NULL CHECK(total >= 0 AND total <= 4294967295),
                error_json TEXT CHECK(length(error_json) <= 16384),
                sequence INTEGER NOT NULL UNIQUE CHECK(sequence >= 1),
                CHECK(total = 0 OR completed <= total),
                CHECK((detached = 1 AND lease_expires_unix_ms IS NULL)
                   OR (detached = 0 AND lease_expires_unix_ms IS NOT NULL)),
                CHECK((cancellation_requested = 0 AND cancellation_reason IS NULL)
                   OR (cancellation_requested = 1 AND cancellation_reason IS NOT NULL)),
                CHECK((state = 'failed' AND error_json IS NOT NULL)
                   OR (state != 'failed' AND error_json IS NULL)),
                CHECK((state = 'interrupted' AND recovery_class != 'not_applicable')
                   OR (state != 'interrupted' AND recovery_class = 'not_applicable'))
            )";
const VERSION_TWO_OPERATIONS_SCHEMA_SQL: &str = "CREATE TABLE operations (
                operation BLOB PRIMARY KEY NOT NULL CHECK(length(operation) = 16),
                kind TEXT NOT NULL CHECK(kind IN ('control_probe')),
                plan_hash BLOB NOT NULL CHECK(length(plan_hash) = 32),
                owner BLOB NOT NULL CHECK(length(owner) = 16),
                detached INTEGER NOT NULL CHECK(detached IN (0, 1)),
                deadline_unix_ms INTEGER CHECK(deadline_unix_ms > 0),
                lease_expires_unix_ms INTEGER CHECK(lease_expires_unix_ms > 0),
                state TEXT NOT NULL CHECK(state IN (
                    'queued', 'running', 'cancelling', 'succeeded', 'failed',
                    'cancelled', 'interrupted'
                )),
                stage TEXT NOT NULL CHECK(stage IN ('accepted', 'executing', 'cleanup')),
                cancellation_requested INTEGER NOT NULL CHECK(cancellation_requested IN (0, 1)),
                cancellation_reason TEXT CHECK(cancellation_reason IN (
                    'client_request', 'parent_cancelled', 'deadline_exceeded',
                    'shutdown', 'resource_limit'
                )),
                recovery_class TEXT NOT NULL CHECK(recovery_class IN (
                    'not_applicable', 'interrupted_by_restart', 'deadline_elapsed', 'lease_expired'
                )),
                revision INTEGER NOT NULL CHECK(revision >= 1),
                completed INTEGER NOT NULL CHECK(completed >= 0 AND completed <= 4294967295),
                total INTEGER NOT NULL CHECK(total >= 0 AND total <= 4294967295),
                error_json TEXT CHECK(length(error_json) <= 16384),
                sequence INTEGER NOT NULL UNIQUE CHECK(sequence >= 1),
                CHECK(total = 0 OR completed <= total),
                CHECK((detached = 1 AND lease_expires_unix_ms IS NULL)
                   OR (detached = 0 AND lease_expires_unix_ms IS NOT NULL)),
                CHECK((cancellation_requested = 0 AND cancellation_reason IS NULL)
                   OR (cancellation_requested = 1 AND cancellation_reason IS NOT NULL)),
                CHECK((state = 'failed' AND error_json IS NOT NULL)
                   OR (state != 'failed' AND error_json IS NULL)),
                CHECK((state = 'interrupted' AND recovery_class != 'not_applicable')
                   OR (state != 'interrupted' AND recovery_class = 'not_applicable'))
            ) STRICT";
const VERSION_THREE_OPERATIONS_SCHEMA_SQL: &str = "CREATE TABLE operations (
                operation BLOB PRIMARY KEY NOT NULL CHECK(length(operation) = 16),
                kind TEXT NOT NULL CHECK(kind IN ('control_probe', 'repository_index')),
                plan_hash BLOB NOT NULL CHECK(length(plan_hash) = 32),
                owner BLOB NOT NULL CHECK(length(owner) = 16),
                detached INTEGER NOT NULL CHECK(detached IN (0, 1)),
                deadline_unix_ms INTEGER CHECK(deadline_unix_ms > 0),
                lease_expires_unix_ms INTEGER CHECK(lease_expires_unix_ms > 0),
                state TEXT NOT NULL CHECK(state IN (
                    'queued', 'running', 'cancelling', 'succeeded', 'failed',
                    'cancelled', 'interrupted'
                )),
                stage TEXT NOT NULL CHECK(stage IN ('accepted', 'executing', 'cleanup')),
                cancellation_requested INTEGER NOT NULL CHECK(cancellation_requested IN (0, 1)),
                cancellation_reason TEXT CHECK(cancellation_reason IN (
                    'client_request', 'parent_cancelled', 'deadline_exceeded',
                    'shutdown', 'resource_limit'
                )),
                recovery_class TEXT NOT NULL CHECK(recovery_class IN (
                    'not_applicable', 'interrupted_by_restart', 'deadline_elapsed', 'lease_expired'
                )),
                revision INTEGER NOT NULL CHECK(revision >= 1),
                completed INTEGER NOT NULL CHECK(completed >= 0 AND completed <= 4294967295),
                total INTEGER NOT NULL CHECK(total >= 0 AND total <= 4294967295),
                error_json TEXT CHECK(length(error_json) <= 16384),
                sequence INTEGER NOT NULL UNIQUE CHECK(sequence >= 1),
                CHECK(total = 0 OR completed <= total),
                CHECK((detached = 1 AND lease_expires_unix_ms IS NULL)
                   OR (detached = 0 AND lease_expires_unix_ms IS NOT NULL)),
                CHECK((cancellation_requested = 0 AND cancellation_reason IS NULL)
                   OR (cancellation_requested = 1 AND cancellation_reason IS NOT NULL)),
                CHECK((state = 'failed' AND error_json IS NOT NULL)
                   OR (state != 'failed' AND error_json IS NULL)),
                CHECK((state = 'interrupted' AND recovery_class != 'not_applicable')
                   OR (state != 'interrupted' AND recovery_class = 'not_applicable'))
            ) STRICT";
const VERSION_FOUR_OPERATIONS_SCHEMA_SQL: &str = "CREATE TABLE operations (
                operation BLOB PRIMARY KEY NOT NULL CHECK(length(operation) = 16),
                kind TEXT NOT NULL CHECK(kind IN ('control_probe', 'repository_index')),
                plan_hash BLOB NOT NULL CHECK(length(plan_hash) = 32),
                owner BLOB NOT NULL CHECK(length(owner) = 16),
                detached INTEGER NOT NULL CHECK(detached IN (0, 1)),
                deadline_unix_ms INTEGER CHECK(deadline_unix_ms > 0),
                lease_expires_unix_ms INTEGER CHECK(lease_expires_unix_ms > 0),
                state TEXT NOT NULL CHECK(state IN (
                    'queued', 'running', 'cancelling', 'succeeded', 'failed',
                    'cancelled', 'interrupted'
                )),
                stage TEXT NOT NULL CHECK(stage IN ('accepted', 'executing', 'cleanup')),
                cancellation_requested INTEGER NOT NULL CHECK(cancellation_requested IN (0, 1)),
                cancellation_reason TEXT CHECK(cancellation_reason IN (
                    'client_request', 'parent_cancelled', 'deadline_exceeded',
                    'shutdown', 'resource_limit'
                )),
                recovery_class TEXT NOT NULL CHECK(recovery_class IN (
                    'not_applicable', 'interrupted_by_restart', 'deadline_elapsed', 'lease_expired'
                )),
                revision INTEGER NOT NULL CHECK(revision >= 1),
                completed INTEGER NOT NULL CHECK(completed >= 0 AND completed <= 4294967295),
                total INTEGER NOT NULL CHECK(total >= 0 AND total <= 4294967295),
                error_json TEXT CHECK(length(error_json) <= 16384),
                sequence INTEGER NOT NULL UNIQUE CHECK(sequence >= 1),
                peak_rss_bytes INTEGER NOT NULL DEFAULT 0 CHECK(peak_rss_bytes >= 0),
                written_bytes INTEGER NOT NULL DEFAULT 0 CHECK(written_bytes >= 0),
                CHECK(total = 0 OR completed <= total),
                CHECK((detached = 1 AND lease_expires_unix_ms IS NULL)
                   OR (detached = 0 AND lease_expires_unix_ms IS NOT NULL)),
                CHECK((cancellation_requested = 0 AND cancellation_reason IS NULL)
                   OR (cancellation_requested = 1 AND cancellation_reason IS NOT NULL)),
                CHECK((state = 'failed' AND error_json IS NOT NULL)
                   OR (state != 'failed' AND error_json IS NULL)),
                CHECK((state = 'interrupted' AND recovery_class != 'not_applicable')
                   OR (state != 'interrupted' AND recovery_class = 'not_applicable'))
            ) STRICT";
const OPERATIONS_SCHEMA_SQL: &str = "CREATE TABLE operations (
                operation BLOB PRIMARY KEY NOT NULL CHECK(length(operation) = 16),
                kind TEXT NOT NULL CHECK(kind IN ('control_probe', 'repository_index', 'recovery')),
                plan_hash BLOB NOT NULL CHECK(length(plan_hash) = 32),
                owner BLOB NOT NULL CHECK(length(owner) = 16),
                detached INTEGER NOT NULL CHECK(detached IN (0, 1)),
                deadline_unix_ms INTEGER CHECK(deadline_unix_ms > 0),
                lease_expires_unix_ms INTEGER CHECK(lease_expires_unix_ms > 0),
                state TEXT NOT NULL CHECK(state IN (
                    'queued', 'running', 'cancelling', 'succeeded', 'failed',
                    'cancelled', 'interrupted'
                )),
                stage TEXT NOT NULL CHECK(stage IN ('accepted', 'executing', 'cleanup')),
                cancellation_requested INTEGER NOT NULL CHECK(cancellation_requested IN (0, 1)),
                cancellation_reason TEXT CHECK(cancellation_reason IN (
                    'client_request', 'parent_cancelled', 'deadline_exceeded',
                    'shutdown', 'resource_limit'
                )),
                recovery_class TEXT NOT NULL CHECK(recovery_class IN (
                    'not_applicable', 'interrupted_by_restart', 'deadline_elapsed', 'lease_expired'
                )),
                revision INTEGER NOT NULL CHECK(revision >= 1),
                completed INTEGER NOT NULL CHECK(completed >= 0 AND completed <= 4294967295),
                total INTEGER NOT NULL CHECK(total >= 0 AND total <= 4294967295),
                error_json TEXT CHECK(length(error_json) <= 16384),
                sequence INTEGER NOT NULL UNIQUE CHECK(sequence >= 1),
                peak_rss_bytes INTEGER NOT NULL DEFAULT 0 CHECK(peak_rss_bytes >= 0),
                written_bytes INTEGER NOT NULL DEFAULT 0 CHECK(written_bytes >= 0),
                CHECK(total = 0 OR completed <= total),
                CHECK((detached = 1 AND lease_expires_unix_ms IS NULL)
                   OR (detached = 0 AND lease_expires_unix_ms IS NOT NULL)),
                CHECK((cancellation_requested = 0 AND cancellation_reason IS NULL)
                   OR (cancellation_requested = 1 AND cancellation_reason IS NOT NULL)),
                CHECK((state = 'failed' AND error_json IS NOT NULL)
                   OR (state != 'failed' AND error_json IS NULL)),
                CHECK((state = 'interrupted' AND recovery_class != 'not_applicable')
                   OR (state != 'interrupted' AND recovery_class = 'not_applicable'))
            ) STRICT";

fn migration_checksum_input() -> String {
    [
        APPLICATION_META_SCHEMA_SQL,
        MIGRATIONS_SCHEMA_SQL,
        OPERATIONS_SCHEMA_SQL,
    ]
    .join("\n")
}

fn operation_schema_migration_checksum() -> [u8; 32] {
    Sha256::digest(migration_checksum_input())
}

fn version_two_migration_checksum() -> [u8; 32] {
    Sha256::digest(
        [
            APPLICATION_META_SCHEMA_SQL,
            MIGRATIONS_SCHEMA_SQL,
            VERSION_TWO_OPERATIONS_SCHEMA_SQL,
        ]
        .join("\n"),
    )
}

fn version_three_migration_checksum() -> [u8; 32] {
    Sha256::digest(
        [
            APPLICATION_META_SCHEMA_SQL,
            MIGRATIONS_SCHEMA_SQL,
            VERSION_THREE_OPERATIONS_SCHEMA_SQL,
        ]
        .join("\n"),
    )
}

fn version_four_migration_checksum() -> [u8; 32] {
    Sha256::digest(
        [
            APPLICATION_META_SCHEMA_SQL,
            MIGRATIONS_SCHEMA_SQL,
            VERSION_FOUR_OPERATIONS_SCHEMA_SQL,
        ]
        .join("\n"),
    )
}

fn create_schema(connection: &Connection) -> Result<(), OperationError> {
    for statement in [
        APPLICATION_META_SCHEMA_SQL,
        MIGRATIONS_SCHEMA_SQL,
        OPERATIONS_SCHEMA_SQL,
    ] {
        connection
            .execute_batch(statement)
            .map_err(map_sqlite_error)?;
    }
    Ok(())
}

fn migrate_prototype(transaction: &Transaction<'_>) -> Result<(), OperationError> {
    transaction
        .execute_batch("ALTER TABLE operations RENAME TO operations_v0;")
        .map_err(map_sqlite_error)?;
    create_schema(transaction)?;
    transaction
        .execute(
            "INSERT INTO operations (
                operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                lease_expires_unix_ms, state, stage, cancellation_requested,
                cancellation_reason, recovery_class, revision, completed, total,
                error_json, sequence
             ) SELECT operation, 'control_probe', zeroblob(32), zeroblob(16), 1,
                      NULL, NULL, state, 'accepted',
                      CASE WHEN state = 'cancelling' THEN 1 ELSE 0 END,
                      CASE WHEN state = 'cancelling' THEN 'client_request' ELSE NULL END,
                      CASE WHEN state = 'interrupted' THEN 'interrupted_by_restart'
                           ELSE 'not_applicable' END,
                      revision, completed, total, error_json, sequence
               FROM operations_v0",
            [],
        )
        .map_err(map_sqlite_error)?;
    transaction
        .execute_batch("DROP TABLE operations_v0;")
        .map_err(map_sqlite_error)
}

fn migrate_version_one(transaction: &Transaction<'_>) -> Result<(), OperationError> {
    transaction
        .execute_batch("ALTER TABLE operations RENAME TO operations_v1;")
        .map_err(map_sqlite_error)?;
    create_schema(transaction)?;
    transaction
        .execute_batch(
            "INSERT INTO operations (
                operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                lease_expires_unix_ms, state, stage, cancellation_requested,
                cancellation_reason, recovery_class, revision, completed, total,
                error_json, sequence
             ) SELECT operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                      lease_expires_unix_ms, state, stage, cancellation_requested,
                      cancellation_reason, recovery_class, revision, completed, total,
                      error_json, sequence
               FROM operations_v1;
             DROP TABLE operations_v1;",
        )
        .map_err(map_sqlite_error)
}

fn migrate_version_two(transaction: &Transaction<'_>) -> Result<(), OperationError> {
    transaction
        .execute_batch("ALTER TABLE operations RENAME TO operations_v2;")
        .map_err(map_sqlite_error)?;
    transaction
        .execute_batch(OPERATIONS_SCHEMA_SQL)
        .map_err(map_sqlite_error)?;
    transaction
        .execute_batch(
            "INSERT INTO operations (
                operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                lease_expires_unix_ms, state, stage, cancellation_requested,
                cancellation_reason, recovery_class, revision, completed, total,
                error_json, sequence
             ) SELECT operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                      lease_expires_unix_ms, state, stage, cancellation_requested,
                      cancellation_reason, recovery_class, revision, completed, total,
                      error_json, sequence
               FROM operations_v2;
             DROP TABLE operations_v2;",
        )
        .map_err(map_sqlite_error)
}

fn migrate_version_three(transaction: &Transaction<'_>) -> Result<(), OperationError> {
    transaction
        .execute_batch("ALTER TABLE operations RENAME TO operations_v3;")
        .map_err(map_sqlite_error)?;
    transaction
        .execute_batch(OPERATIONS_SCHEMA_SQL)
        .map_err(map_sqlite_error)?;
    transaction
        .execute_batch(
            "INSERT INTO operations (
                operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                lease_expires_unix_ms, state, stage, cancellation_requested,
                cancellation_reason, recovery_class, revision, completed, total,
                error_json, sequence, peak_rss_bytes, written_bytes
             ) SELECT operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                      lease_expires_unix_ms, state, stage, cancellation_requested,
                      cancellation_reason, recovery_class, revision, completed, total,
                      error_json, sequence, 0, 0
               FROM operations_v3;
             DROP TABLE operations_v3;",
        )
        .map_err(map_sqlite_error)
}

fn migrate_version_four(transaction: &Transaction<'_>) -> Result<(), OperationError> {
    transaction
        .execute_batch("ALTER TABLE operations RENAME TO operations_v4;")
        .map_err(map_sqlite_error)?;
    transaction
        .execute_batch(OPERATIONS_SCHEMA_SQL)
        .map_err(map_sqlite_error)?;
    transaction
        .execute_batch(
            "INSERT INTO operations (
                operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                lease_expires_unix_ms, state, stage, cancellation_requested,
                cancellation_reason, recovery_class, revision, completed, total,
                error_json, sequence, peak_rss_bytes, written_bytes
             ) SELECT operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                      lease_expires_unix_ms, state, stage, cancellation_requested,
                      cancellation_reason, recovery_class, revision, completed, total,
                      error_json, sequence, peak_rss_bytes, written_bytes
               FROM operations_v4;
             DROP TABLE operations_v4;",
        )
        .map_err(map_sqlite_error)
}

fn record_catalog_metadata(connection: &Connection) -> Result<(), OperationError> {
    validate_frozen_migration_checksums()?;
    if migration_ledger(connection)?.into_iter().any(|entry| {
        !matches!(
            entry,
            (VERSION_TWO_MIGRATION_ID, checksum)
                if checksum == VERSION_TWO_MIGRATION_CHECKSUM
        ) && !matches!(
            entry,
            (VERSION_THREE_MIGRATION_ID, checksum)
                if checksum == VERSION_THREE_MIGRATION_CHECKSUM
        ) && !matches!(
            entry,
            (VERSION_FOUR_MIGRATION_ID, checksum)
                if checksum == VERSION_FOUR_MIGRATION_CHECKSUM
        ) && !matches!(
            entry,
            (OPERATION_SCHEMA_MIGRATION_ID, checksum)
                if checksum == OPERATION_SCHEMA_MIGRATION_CHECKSUM
        )
    }) {
        return Err(OperationError::MigrationChecksumMismatch);
    }
    connection
        .execute(
            "INSERT INTO application_meta(key, value) VALUES ('catalog_kind', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [b"rootlight".as_slice()],
        )
        .map_err(map_sqlite_error)?;
    connection
        .execute(
            "INSERT INTO application_meta(key, value) VALUES ('sqlite_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [rusqlite::version().as_bytes()],
        )
        .map_err(map_sqlite_error)?;
    let compile_options = sqlite_compile_options(connection)?.join("\n");
    connection
        .execute(
            "INSERT INTO application_meta(key, value) VALUES ('sqlite_compile_options', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [compile_options.as_bytes()],
        )
        .map_err(map_sqlite_error)?;
    connection
        .execute(
            "INSERT INTO migrations(migration_id, checksum) VALUES (?1, ?2)
             ON CONFLICT(migration_id) DO NOTHING",
            params![
                VERSION_TWO_MIGRATION_ID,
                VERSION_TWO_MIGRATION_CHECKSUM.as_slice(),
            ],
        )
        .map_err(map_sqlite_error)?;
    connection
        .execute(
            "INSERT INTO migrations(migration_id, checksum) VALUES (?1, ?2)
             ON CONFLICT(migration_id) DO NOTHING",
            params![
                VERSION_THREE_MIGRATION_ID,
                VERSION_THREE_MIGRATION_CHECKSUM.as_slice(),
            ],
        )
        .map_err(map_sqlite_error)?;
    connection
        .execute(
            "INSERT INTO migrations(migration_id, checksum) VALUES (?1, ?2)
             ON CONFLICT(migration_id) DO NOTHING",
            params![
                VERSION_FOUR_MIGRATION_ID,
                VERSION_FOUR_MIGRATION_CHECKSUM.as_slice(),
            ],
        )
        .map_err(map_sqlite_error)?;
    connection
        .execute(
            "INSERT INTO migrations(migration_id, checksum) VALUES (?1, ?2)
             ON CONFLICT(migration_id) DO NOTHING",
            params![
                OPERATION_SCHEMA_MIGRATION_ID,
                OPERATION_SCHEMA_MIGRATION_CHECKSUM.as_slice(),
            ],
        )
        .map_err(map_sqlite_error)?;
    Ok(())
}

fn validate_catalog_identity(connection: &Connection) -> Result<(), OperationError> {
    validate_frozen_migration_checksums()?;
    if pragma_u32(connection, "application_id")? != CATALOG_APPLICATION_ID
        || pragma_u32(connection, "user_version")? != OPERATION_SCHEMA_VERSION
    {
        return Err(OperationError::ForeignCatalog);
    }
    let kind: Option<Vec<u8>> = connection
        .query_row(
            "SELECT value FROM application_meta WHERE key = 'catalog_kind'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_sqlite_error)?;
    if kind.as_deref() != Some(b"rootlight".as_slice()) {
        return Err(OperationError::ForeignCatalog);
    }
    if migration_ledger(connection)?
        != [
            (VERSION_TWO_MIGRATION_ID, VERSION_TWO_MIGRATION_CHECKSUM),
            (VERSION_THREE_MIGRATION_ID, VERSION_THREE_MIGRATION_CHECKSUM),
            (VERSION_FOUR_MIGRATION_ID, VERSION_FOUR_MIGRATION_CHECKSUM),
            (
                OPERATION_SCHEMA_MIGRATION_ID,
                OPERATION_SCHEMA_MIGRATION_CHECKSUM,
            ),
        ]
    {
        return Err(OperationError::MigrationChecksumMismatch);
    }
    Ok(())
}

fn validate_frozen_migration_checksums() -> Result<(), OperationError> {
    if version_two_migration_checksum() != VERSION_TWO_MIGRATION_CHECKSUM
        || version_three_migration_checksum() != VERSION_THREE_MIGRATION_CHECKSUM
        || version_four_migration_checksum() != VERSION_FOUR_MIGRATION_CHECKSUM
        || operation_schema_migration_checksum() != OPERATION_SCHEMA_MIGRATION_CHECKSUM
    {
        return Err(OperationError::MigrationChecksumMismatch);
    }
    Ok(())
}

fn migration_ledger(connection: &Connection) -> Result<Vec<(u32, [u8; 32])>, OperationError> {
    connection
        .prepare("SELECT migration_id, checksum FROM migrations ORDER BY migration_id")
        .map_err(map_sqlite_error)?
        .query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .map_err(map_sqlite_error)?
        .map(|row| {
            let (migration_id, checksum) = row.map_err(map_sqlite_error)?;
            Ok((
                u32::try_from(migration_id).map_err(|_| OperationError::CorruptSchema)?,
                <[u8; 32]>::try_from(checksum)
                    .map_err(|_| OperationError::MigrationChecksumMismatch)?,
            ))
        })
        .collect()
}

fn validate_schema(connection: &Connection, storage: CatalogStorage) -> Result<(), OperationError> {
    let columns = table_columns(connection)?;
    let expected = [
        "operation",
        "kind",
        "plan_hash",
        "owner",
        "detached",
        "deadline_unix_ms",
        "lease_expires_unix_ms",
        "state",
        "stage",
        "cancellation_requested",
        "cancellation_reason",
        "recovery_class",
        "revision",
        "completed",
        "total",
        "error_json",
        "sequence",
        "peak_rss_bytes",
        "written_bytes",
    ];
    if columns != expected
        || table_columns_named(connection, "application_meta")? != ["key", "value"]
        || table_columns_named(connection, "migrations")? != ["migration_id", "checksum"]
        || !table_is_strict(connection, "application_meta")?
        || !table_is_strict(connection, "migrations")?
        || !table_is_strict(connection, "operations")?
        || normalize_sql(&table_definition(connection, "application_meta")?)
            != normalize_sql(APPLICATION_META_SCHEMA_SQL)
        || normalize_sql(&table_definition(connection, "migrations")?)
            != normalize_sql(MIGRATIONS_SCHEMA_SQL)
        || normalize_sql(&table_definition(connection, "operations")?)
            != normalize_sql(OPERATIONS_SCHEMA_SQL)
    {
        return Err(OperationError::CorruptSchema);
    }
    validate_catalog_connection(connection, storage)?;
    connection
        .query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0))
        .map_err(map_sqlite_error)
        .and_then(|result| {
            if result == "ok" {
                Ok(())
            } else {
                Err(OperationError::CorruptSchema)
            }
        })
}

fn pragma_u32(connection: &Connection, pragma: &str) -> Result<u32, OperationError> {
    let sql = match pragma {
        "application_id" => "PRAGMA application_id",
        "user_version" => "PRAGMA user_version",
        _ => return Err(OperationError::CorruptState),
    };
    let observed: i64 = connection
        .query_row(sql, [], |row| row.get(0))
        .map_err(map_sqlite_error)?;
    u32::try_from(observed).map_err(|_| OperationError::CorruptState)
}

fn normalize_sql(sql: &str) -> String {
    sql.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn table_definition(connection: &Connection, table: &str) -> Result<String, OperationError> {
    if !matches!(table, "operations" | "application_meta" | "migrations") {
        return Err(OperationError::CorruptState);
    }
    connection
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = ?1",
            [table],
            |row| row.get::<_, String>(0),
        )
        .map(|definition| definition.trim().trim_end_matches(';').to_owned())
        .map_err(map_sqlite_error)
}

fn table_is_strict(connection: &Connection, table: &str) -> Result<bool, OperationError> {
    if !matches!(table, "operations" | "application_meta" | "migrations") {
        return Err(OperationError::CorruptState);
    }
    connection
        .query_row(
            "SELECT strict FROM pragma_table_list WHERE schema = 'main' AND name = ?1",
            [table],
            |row| row.get::<_, i64>(0),
        )
        .map(|strict| strict == 1)
        .map_err(map_sqlite_error)
}

fn database_has_user_tables(connection: &Connection) -> Result<bool, OperationError> {
    connection
        .query_row(
            "SELECT 1 FROM sqlite_schema
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%' LIMIT 1",
            [],
            |_| Ok(()),
        )
        .optional()
        .map(|value| value.is_some())
        .map_err(map_sqlite_error)
}

fn table_exists(connection: &Connection, table: &str) -> Result<bool, OperationError> {
    connection
        .query_row(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1",
            [table],
            |_| Ok(()),
        )
        .optional()
        .map(|value| value.is_some())
        .map_err(map_sqlite_error)
}

fn is_prototype_schema(connection: &Connection) -> Result<bool, OperationError> {
    Ok(table_columns(connection)?
        == [
            "operation",
            "state",
            "revision",
            "completed",
            "total",
            "error_json",
            "sequence",
        ])
}

fn is_version_one_operations_schema(connection: &Connection) -> Result<bool, OperationError> {
    Ok(table_columns(connection)?
        == [
            "operation",
            "kind",
            "plan_hash",
            "owner",
            "detached",
            "deadline_unix_ms",
            "lease_expires_unix_ms",
            "state",
            "stage",
            "cancellation_requested",
            "cancellation_reason",
            "recovery_class",
            "revision",
            "completed",
            "total",
            "error_json",
            "sequence",
        ]
        && !table_is_strict(connection, "operations")?
        && normalize_sql(&table_definition(connection, "operations")?)
            == normalize_sql(VERSION_ONE_OPERATIONS_SCHEMA_SQL))
}

fn is_version_two_operations_schema(connection: &Connection) -> Result<bool, OperationError> {
    if !has_exact_auxiliary_schema(connection)? {
        return Ok(false);
    }
    let catalog_kind: Option<Vec<u8>> = connection
        .query_row(
            "SELECT value FROM application_meta WHERE key = 'catalog_kind'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_sqlite_error)?;
    Ok(table_columns(connection)?
        == [
            "operation",
            "kind",
            "plan_hash",
            "owner",
            "detached",
            "deadline_unix_ms",
            "lease_expires_unix_ms",
            "state",
            "stage",
            "cancellation_requested",
            "cancellation_reason",
            "recovery_class",
            "revision",
            "completed",
            "total",
            "error_json",
            "sequence",
        ]
        && table_is_strict(connection, "operations")?
        && normalize_sql(&table_definition(connection, "operations")?)
            == normalize_sql(VERSION_TWO_OPERATIONS_SCHEMA_SQL)
        && pragma_u32(connection, "application_id")? == CATALOG_APPLICATION_ID
        && pragma_u32(connection, "user_version")? == VERSION_TWO_MIGRATION_ID
        && catalog_kind.as_deref() == Some(b"rootlight".as_slice())
        && migration_ledger(connection)?
            == [(VERSION_TWO_MIGRATION_ID, VERSION_TWO_MIGRATION_CHECKSUM)]
        && version_two_migration_checksum() == VERSION_TWO_MIGRATION_CHECKSUM)
}

fn is_version_three_operations_schema(connection: &Connection) -> Result<bool, OperationError> {
    if !has_exact_auxiliary_schema(connection)? {
        return Ok(false);
    }
    let catalog_kind: Option<Vec<u8>> = connection
        .query_row(
            "SELECT value FROM application_meta WHERE key = 'catalog_kind'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_sqlite_error)?;
    Ok(table_columns(connection)?
        == [
            "operation",
            "kind",
            "plan_hash",
            "owner",
            "detached",
            "deadline_unix_ms",
            "lease_expires_unix_ms",
            "state",
            "stage",
            "cancellation_requested",
            "cancellation_reason",
            "recovery_class",
            "revision",
            "completed",
            "total",
            "error_json",
            "sequence",
        ]
        && table_is_strict(connection, "operations")?
        && normalize_sql(&table_definition(connection, "operations")?)
            == normalize_sql(VERSION_THREE_OPERATIONS_SCHEMA_SQL)
        && pragma_u32(connection, "application_id")? == CATALOG_APPLICATION_ID
        && pragma_u32(connection, "user_version")? == VERSION_THREE_MIGRATION_ID
        && catalog_kind.as_deref() == Some(b"rootlight".as_slice())
        && migration_ledger(connection)?
            == [
                (VERSION_TWO_MIGRATION_ID, VERSION_TWO_MIGRATION_CHECKSUM),
                (VERSION_THREE_MIGRATION_ID, VERSION_THREE_MIGRATION_CHECKSUM),
            ]
        && version_two_migration_checksum() == VERSION_TWO_MIGRATION_CHECKSUM
        && version_three_migration_checksum() == VERSION_THREE_MIGRATION_CHECKSUM)
}

fn is_version_four_operations_schema(connection: &Connection) -> Result<bool, OperationError> {
    if !has_exact_auxiliary_schema(connection)? {
        return Ok(false);
    }
    let catalog_kind: Option<Vec<u8>> = connection
        .query_row(
            "SELECT value FROM application_meta WHERE key = 'catalog_kind'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_sqlite_error)?;
    Ok(table_columns(connection)?
        == [
            "operation",
            "kind",
            "plan_hash",
            "owner",
            "detached",
            "deadline_unix_ms",
            "lease_expires_unix_ms",
            "state",
            "stage",
            "cancellation_requested",
            "cancellation_reason",
            "recovery_class",
            "revision",
            "completed",
            "total",
            "error_json",
            "sequence",
            "peak_rss_bytes",
            "written_bytes",
        ]
        && table_is_strict(connection, "operations")?
        && normalize_sql(&table_definition(connection, "operations")?)
            == normalize_sql(VERSION_FOUR_OPERATIONS_SCHEMA_SQL)
        && pragma_u32(connection, "application_id")? == CATALOG_APPLICATION_ID
        && pragma_u32(connection, "user_version")? == VERSION_FOUR_MIGRATION_ID
        && catalog_kind.as_deref() == Some(b"rootlight".as_slice())
        && migration_ledger(connection)?
            == [
                (VERSION_TWO_MIGRATION_ID, VERSION_TWO_MIGRATION_CHECKSUM),
                (VERSION_THREE_MIGRATION_ID, VERSION_THREE_MIGRATION_CHECKSUM),
                (VERSION_FOUR_MIGRATION_ID, VERSION_FOUR_MIGRATION_CHECKSUM),
            ]
        && version_two_migration_checksum() == VERSION_TWO_MIGRATION_CHECKSUM
        && version_three_migration_checksum() == VERSION_THREE_MIGRATION_CHECKSUM
        && version_four_migration_checksum() == VERSION_FOUR_MIGRATION_CHECKSUM)
}

fn has_exact_auxiliary_schema(connection: &Connection) -> Result<bool, OperationError> {
    if !table_exists(connection, "application_meta")? || !table_exists(connection, "migrations")? {
        return Ok(false);
    }
    Ok(
        table_columns_named(connection, "application_meta")? == ["key", "value"]
            && table_columns_named(connection, "migrations")? == ["migration_id", "checksum"]
            && table_is_strict(connection, "application_meta")?
            && table_is_strict(connection, "migrations")?
            && normalize_sql(&table_definition(connection, "application_meta")?)
                == normalize_sql(APPLICATION_META_SCHEMA_SQL)
            && normalize_sql(&table_definition(connection, "migrations")?)
                == normalize_sql(MIGRATIONS_SCHEMA_SQL),
    )
}

fn table_columns(connection: &Connection) -> Result<Vec<String>, OperationError> {
    table_columns_named(connection, "operations")
}

fn table_columns_named(
    connection: &Connection,
    table: &str,
) -> Result<Vec<String>, OperationError> {
    if !matches!(table, "operations" | "application_meta" | "migrations") {
        return Err(OperationError::CorruptState);
    }
    let query = format!("PRAGMA table_info({table})");
    connection
        .prepare(&query)
        .map_err(map_sqlite_error)?
        .query_map([], |row| row.get(1))
        .map_err(map_sqlite_error)?
        .collect::<Result<_, _>>()
        .map_err(map_sqlite_error)
}

fn valid_repository_fact_work_provider_pass(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_REPOSITORY_FACT_WORK_PROVIDER_PASS_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+'))
}

fn validate_repository_affected_ids<Id: Ord>(
    total: u64,
    samples: &[Id],
    complete: bool,
) -> Result<(), OperationError> {
    if samples.len() > MAX_REPOSITORY_FACT_WORK_ID_SAMPLES
        || !samples.windows(2).all(|pair| pair[0] < pair[1])
    {
        return Err(OperationError::CorruptState);
    }
    let sample_count = u64::try_from(samples.len()).map_err(|_| OperationError::CorruptState)?;
    if sample_count > total || complete != (sample_count == total) {
        return Err(OperationError::CorruptState);
    }
    Ok(())
}

fn validate_repository_fact_work_cause(
    disposition: RepositoryFactWorkDisposition,
    cause: RepositoryFactWorkCause,
    normalized: bool,
) -> Result<(), OperationError> {
    match (disposition, cause, normalized) {
        (
            RepositoryFactWorkDisposition::Reuse,
            RepositoryFactWorkCause::CompleteDependencyMatch,
            _,
        )
        | (
            RepositoryFactWorkDisposition::Rebuild,
            RepositoryFactWorkCause::InitialGeneration
            | RepositoryFactWorkCause::DependencyClosure
            | RepositoryFactWorkCause::ConservativeFallback
            | RepositoryFactWorkCause::UserRequestedCleanRebuild,
            false,
        )
        | (
            RepositoryFactWorkDisposition::Rebuild,
            RepositoryFactWorkCause::GenerationBoundLowering | RepositoryFactWorkCause::Resolution,
            true,
        ) => Ok(()),
        _ => Err(OperationError::CorruptState),
    }
}

fn validate_repository_fact_work_collection(
    retained_groups: usize,
    total_groups: u64,
    complete: bool,
) -> Result<(), OperationError> {
    if retained_groups > MAX_REPOSITORY_FACT_WORK_GROUPS {
        return Err(OperationError::CorruptState);
    }
    let retained_groups =
        u64::try_from(retained_groups).map_err(|_| OperationError::CorruptState)?;
    if retained_groups > total_groups || complete != (retained_groups == total_groups) {
        return Err(OperationError::CorruptState);
    }
    Ok(())
}

fn validate_repository_operation_fact_work(
    evidence: &RepositoryOperationEvidence,
    fact_work: &RepositoryIncrementalFactWorkEvidence,
) -> Result<(), OperationError> {
    validate_repository_fact_work_collection(
        fact_work.planned.groups.len(),
        fact_work.planned.total_groups,
        fact_work.planned.complete,
    )?;
    validate_repository_fact_work_collection(
        fact_work.normalized.groups.len(),
        fact_work.normalized.total_groups,
        fact_work.normalized.complete,
    )?;

    let mut provider_passes = BTreeSet::new();
    for group in &fact_work.planned.groups {
        if !valid_repository_fact_work_provider_pass(&group.provider_pass)
            || group.fact_count.is_some()
        {
            return Err(OperationError::CorruptState);
        }
        validate_repository_fact_work_cause(group.disposition, group.cause, false)?;
        validate_repository_affected_ids(
            group.affected_files.total,
            &group.affected_files.samples,
            group.affected_files.complete,
        )?;
        validate_repository_affected_ids(
            group.affected_analysis_units.total,
            &group.affected_analysis_units.samples,
            group.affected_analysis_units.complete,
        )?;
        provider_passes.insert(group.provider_pass.as_str());
    }
    if !fact_work.planned.groups.windows(2).all(|pair| {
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
        return Err(OperationError::CorruptState);
    }

    let mut reused_facts = 0_u64;
    let mut rebuilt_facts = 0_u64;
    for group in &fact_work.normalized.groups {
        if !valid_repository_fact_work_provider_pass(&group.provider_pass)
            || !matches!(group.fact_count, Some(facts) if facts > 0)
        {
            return Err(OperationError::CorruptState);
        }
        validate_repository_fact_work_cause(group.disposition, group.cause, true)?;
        validate_repository_affected_ids(
            group.affected_files.total,
            &group.affected_files.samples,
            group.affected_files.complete,
        )?;
        validate_repository_affected_ids(
            group.affected_analysis_units.total,
            &group.affected_analysis_units.samples,
            group.affected_analysis_units.complete,
        )?;
        provider_passes.insert(group.provider_pass.as_str());
        let target = match group.disposition {
            RepositoryFactWorkDisposition::Rebuild => &mut rebuilt_facts,
            RepositoryFactWorkDisposition::Reuse => &mut reused_facts,
        };
        *target = target
            .checked_add(group.fact_count.ok_or(OperationError::CorruptState)?)
            .ok_or(OperationError::CorruptState)?;
    }
    if !fact_work.normalized.groups.windows(2).all(|pair| {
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
    }) || provider_passes.len() > MAX_REPOSITORY_FACT_WORK_PROVIDER_PASSES
    {
        return Err(OperationError::CorruptState);
    }

    if fact_work.normalized.complete {
        if reused_facts != evidence.reused_facts || rebuilt_facts != evidence.rebuilt_facts {
            return Err(OperationError::CorruptState);
        }
    } else if reused_facts > evidence.reused_facts || rebuilt_facts > evidence.rebuilt_facts {
        return Err(OperationError::CorruptState);
    }

    let planned_groups = &fact_work.planned.groups;
    let normalized_groups = &fact_work.normalized.groups;
    match evidence.build_strategy {
        RepositoryBuildStrategy::Initial => {
            if evidence.fallback_reason.is_some()
                || evidence.reused_facts != 0
                || planned_groups.iter().any(|group| {
                    group.disposition != RepositoryFactWorkDisposition::Rebuild
                        || group.cause != RepositoryFactWorkCause::InitialGeneration
                })
                || normalized_groups
                    .iter()
                    .any(|group| group.disposition != RepositoryFactWorkDisposition::Rebuild)
            {
                return Err(OperationError::CorruptState);
            }
        }
        RepositoryBuildStrategy::DependencyDirected => {
            if evidence.fallback_reason.is_some()
                || planned_groups.iter().any(|group| {
                    group.disposition == RepositoryFactWorkDisposition::Rebuild
                        && group.cause != RepositoryFactWorkCause::DependencyClosure
                })
            {
                return Err(OperationError::CorruptState);
            }
        }
        RepositoryBuildStrategy::ConservativeRepositoryRebuild => {
            if evidence.fallback_reason.is_none()
                || evidence.reused_facts != 0
                || planned_groups.iter().any(|group| {
                    group.disposition != RepositoryFactWorkDisposition::Rebuild
                        || group.cause != RepositoryFactWorkCause::ConservativeFallback
                })
                || normalized_groups
                    .iter()
                    .any(|group| group.disposition != RepositoryFactWorkDisposition::Rebuild)
            {
                return Err(OperationError::CorruptState);
            }
        }
        RepositoryBuildStrategy::RetainedGeneration => {
            return Err(OperationError::CorruptState);
        }
        RepositoryBuildStrategy::CleanRebuild => {
            if evidence.fallback_reason.is_some()
                || evidence.reused_files != 0
                || evidence.reused_facts != 0
                || planned_groups.iter().any(|group| {
                    group.disposition != RepositoryFactWorkDisposition::Rebuild
                        || group.cause != RepositoryFactWorkCause::UserRequestedCleanRebuild
                })
                || normalized_groups
                    .iter()
                    .any(|group| group.disposition != RepositoryFactWorkDisposition::Rebuild)
            {
                return Err(OperationError::CorruptState);
            }
        }
    }
    Ok(())
}

fn validate_repository_operation_evidence(
    evidence: &RepositoryOperationEvidence,
) -> Result<(), OperationError> {
    if evidence.build_strategy == RepositoryBuildStrategy::CleanRebuild
        && (evidence.fallback_reason.is_some()
            || evidence.reused_files != 0
            || evidence.reused_facts != 0
            || evidence.fact_work.is_none())
    {
        return Err(OperationError::CorruptState);
    }
    if let Some(fact_work) = &evidence.fact_work {
        validate_repository_operation_fact_work(evidence, fact_work)?;
    }
    Ok(())
}

fn validate_repository_operation_planning(
    planning: &RepositoryOperationPlanning,
) -> Result<(), OperationError> {
    let keys = &planning.dependency_keys;
    let retained_keys =
        u64::try_from(keys.samples.len()).map_err(|_| OperationError::CorruptState)?;
    if keys.samples.len() > MAX_REPOSITORY_PLANNING_DEPENDENCY_KEYS
        || keys.total < retained_keys
        || keys.complete != (keys.total == retained_keys)
        || !keys.samples.windows(2).all(|pair| pair[0] < pair[1])
        || (planning.build_strategy == RepositoryBuildStrategy::ConservativeRepositoryRebuild)
            != planning.fallback_reason.is_some()
    {
        return Err(OperationError::CorruptState);
    }
    Ok(())
}

fn validate_repository_planning_outcome(
    planning: &RepositoryOperationPlanning,
    evidence: &RepositoryOperationEvidence,
) -> Result<(), OperationError> {
    if planning.build_strategy != evidence.build_strategy
        || planning.fallback_reason != evidence.fallback_reason
        || evidence.invalidated_units > planning.estimated_analysis_units
        || evidence.rebuilt_files > planning.estimated_files
        || evidence.rebuilt_facts > planning.estimated_facts
        || evidence.newly_written_bytes > planning.estimated_durable_bytes
    {
        return Err(OperationError::CorruptState);
    }
    Ok(())
}

fn append_repository_fact_work_collection_header(
    encoded: &mut Vec<u8>,
    retained_groups: usize,
    total_groups: u64,
    complete: bool,
) -> Result<(), OperationError> {
    encoded.extend_from_slice(&total_groups.to_be_bytes());
    encoded.push(u8::try_from(retained_groups).map_err(|_| OperationError::CorruptState)?);
    encoded.push(u8::from(complete));
    Ok(())
}

fn append_repository_fact_work_ids<Id>(
    encoded: &mut Vec<u8>,
    total: u64,
    samples: &[Id],
    complete: bool,
    bytes: impl Fn(&Id) -> &[u8; 20],
) -> Result<(), OperationError> {
    encoded.extend_from_slice(&total.to_be_bytes());
    encoded.push(u8::try_from(samples.len()).map_err(|_| OperationError::CorruptState)?);
    encoded.push(u8::from(complete));
    for sample in samples {
        encoded.extend_from_slice(bytes(sample));
    }
    Ok(())
}

fn repository_fact_work_flags(
    fact_count: Option<u64>,
    affected_files_complete: bool,
    affected_analysis_units_complete: bool,
) -> u8 {
    u8::from(fact_count.is_some())
        | (u8::from(affected_files_complete) << 1)
        | (u8::from(affected_analysis_units_complete) << 2)
}

fn repository_operation_evidence_requires_v7(evidence: &RepositoryOperationEvidence) -> bool {
    evidence.build_strategy == RepositoryBuildStrategy::CleanRebuild
        || evidence.fact_work.as_ref().is_some_and(|fact_work| {
            fact_work
                .planned
                .groups
                .iter()
                .any(|group| group.cause == RepositoryFactWorkCause::UserRequestedCleanRebuild)
                || fact_work
                    .normalized
                    .groups
                    .iter()
                    .any(|group| group.cause == RepositoryFactWorkCause::UserRequestedCleanRebuild)
        })
}

fn encode_repository_operation_fact_work(
    fact_work: &RepositoryIncrementalFactWorkEvidence,
) -> Result<Vec<u8>, OperationError> {
    let provider_passes = fact_work
        .planned
        .groups
        .iter()
        .map(|group| group.provider_pass.as_str())
        .chain(
            fact_work
                .normalized
                .groups
                .iter()
                .map(|group| group.provider_pass.as_str()),
        )
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();

    let mut suffix = Vec::new();
    suffix.push(REPOSITORY_OPERATION_FACT_WORK_VERSION);
    suffix.extend_from_slice(&[0; size_of::<u16>()]);
    suffix.push(u8::try_from(provider_passes.len()).map_err(|_| OperationError::CorruptState)?);
    for provider_pass in &provider_passes {
        suffix.push(u8::try_from(provider_pass.len()).map_err(|_| OperationError::CorruptState)?);
        suffix.extend_from_slice(provider_pass.as_bytes());
    }

    append_repository_fact_work_collection_header(
        &mut suffix,
        fact_work.planned.groups.len(),
        fact_work.planned.total_groups,
        fact_work.planned.complete,
    )?;
    for group in &fact_work.planned.groups {
        suffix.push(group.disposition.tag());
        suffix.push(group.domain.tag());
        suffix.push(
            u8::try_from(
                provider_passes
                    .binary_search(&group.provider_pass.as_str())
                    .map_err(|_| OperationError::CorruptState)?,
            )
            .map_err(|_| OperationError::CorruptState)?,
        );
        suffix.push(group.cause.tag());
        suffix.push(repository_fact_work_flags(
            group.fact_count,
            group.affected_files.complete,
            group.affected_analysis_units.complete,
        ));
        suffix.extend_from_slice(&group.fact_count.unwrap_or(0).to_be_bytes());
        append_repository_fact_work_ids(
            &mut suffix,
            group.affected_files.total,
            &group.affected_files.samples,
            group.affected_files.complete,
            |id| id.as_bytes(),
        )?;
        append_repository_fact_work_ids(
            &mut suffix,
            group.affected_analysis_units.total,
            &group.affected_analysis_units.samples,
            group.affected_analysis_units.complete,
            |id| id.as_bytes(),
        )?;
    }

    append_repository_fact_work_collection_header(
        &mut suffix,
        fact_work.normalized.groups.len(),
        fact_work.normalized.total_groups,
        fact_work.normalized.complete,
    )?;
    for group in &fact_work.normalized.groups {
        suffix.push(group.disposition.tag());
        suffix.push(group.domain.tag());
        suffix.push(
            u8::try_from(
                provider_passes
                    .binary_search(&group.provider_pass.as_str())
                    .map_err(|_| OperationError::CorruptState)?,
            )
            .map_err(|_| OperationError::CorruptState)?,
        );
        suffix.push(group.cause.tag());
        suffix.push(repository_fact_work_flags(
            group.fact_count,
            group.affected_files.complete,
            group.affected_analysis_units.complete,
        ));
        suffix.extend_from_slice(&group.fact_count.unwrap_or(0).to_be_bytes());
        append_repository_fact_work_ids(
            &mut suffix,
            group.affected_files.total,
            &group.affected_files.samples,
            group.affected_files.complete,
            |id| id.as_bytes(),
        )?;
        append_repository_fact_work_ids(
            &mut suffix,
            group.affected_analysis_units.total,
            &group.affected_analysis_units.samples,
            group.affected_analysis_units.complete,
            |id| id.as_bytes(),
        )?;
    }

    if suffix.len() > MAX_REPOSITORY_OPERATION_FACT_WORK_BYTES {
        return Err(OperationError::CorruptState);
    }
    let payload_bytes = u16::try_from(suffix.len() - 3)
        .map_err(|_| OperationError::CorruptState)?
        .to_be_bytes();
    suffix[1..3].copy_from_slice(&payload_bytes);
    Ok(suffix)
}

struct RepositoryFactWorkDecoder<'a> {
    encoded: &'a [u8],
    position: usize,
}

impl<'a> RepositoryFactWorkDecoder<'a> {
    const fn new(encoded: &'a [u8]) -> Self {
        Self {
            encoded,
            position: 0,
        }
    }

    fn read_bytes(&mut self, count: usize) -> Result<&'a [u8], OperationError> {
        let end = self
            .position
            .checked_add(count)
            .ok_or(OperationError::CorruptState)?;
        let bytes = self
            .encoded
            .get(self.position..end)
            .ok_or(OperationError::CorruptState)?;
        self.position = end;
        Ok(bytes)
    }

    fn read_u8(&mut self) -> Result<u8, OperationError> {
        self.read_bytes(1)
            .and_then(|bytes| bytes.first().copied().ok_or(OperationError::CorruptState))
    }

    fn read_u16(&mut self) -> Result<u16, OperationError> {
        Ok(u16::from_be_bytes(
            self.read_bytes(size_of::<u16>())?
                .try_into()
                .map_err(|_| OperationError::CorruptState)?,
        ))
    }

    fn read_u64(&mut self) -> Result<u64, OperationError> {
        Ok(u64::from_be_bytes(
            self.read_bytes(size_of::<u64>())?
                .try_into()
                .map_err(|_| OperationError::CorruptState)?,
        ))
    }

    fn is_finished(&self) -> bool {
        self.position == self.encoded.len()
    }
}

fn repository_planning_dependency_subject(
    key: &RepositoryPlanningDependencyKey,
) -> Option<&[u8; 20]> {
    match key {
        RepositoryPlanningDependencyKey::FileContent(id)
        | RepositoryPlanningDependencyKey::FilePath(id)
        | RepositoryPlanningDependencyKey::FileParserRoute(id) => Some(id.as_bytes()),
        RepositoryPlanningDependencyKey::PublicSurface(id)
        | RepositoryPlanningDependencyKey::BodySummary(id)
        | RepositoryPlanningDependencyKey::ImportSet(id)
        | RepositoryPlanningDependencyKey::BuildTarget(id)
        | RepositoryPlanningDependencyKey::CompilerOptions(id)
        | RepositoryPlanningDependencyKey::DependencyVersion(id)
        | RepositoryPlanningDependencyKey::GrammarVersion(id)
        | RepositoryPlanningDependencyKey::AdapterVersion(id)
        | RepositoryPlanningDependencyKey::DerivedPlan(id) => Some(id.as_bytes()),
        RepositoryPlanningDependencyKey::ResolverVersion
        | RepositoryPlanningDependencyKey::ConfigurationRevision
        | RepositoryPlanningDependencyKey::SearchRevision => None,
    }
}

fn encode_repository_operation_planning(
    planning: &RepositoryOperationPlanning,
) -> Result<Vec<u8>, OperationError> {
    validate_repository_operation_planning(planning)?;
    let mut encoded = Vec::new();
    encoded.push(REPOSITORY_OPERATION_PLANNING_VERSION);
    encoded.push(planning.build_strategy.tag());
    encoded.push(
        planning
            .fallback_reason
            .map_or(0, RepositoryFallbackReason::tag),
    );
    for value in [
        planning.estimated_analysis_units,
        planning.estimated_files,
        planning.estimated_facts,
        planning.estimated_cost_units,
        planning.estimated_durable_bytes,
        planning.dependency_keys.total,
    ] {
        encoded.extend_from_slice(&value.to_be_bytes());
    }
    encoded.push(
        u8::try_from(planning.dependency_keys.samples.len())
            .map_err(|_| OperationError::CorruptState)?,
    );
    encoded.push(u8::from(planning.dependency_keys.complete));
    for key in &planning.dependency_keys.samples {
        encoded.push(key.tag());
        if let Some(subject) = repository_planning_dependency_subject(key) {
            encoded.extend_from_slice(subject);
        }
    }
    if encoded.len() > MAX_REPOSITORY_OPERATION_PLANNING_BYTES {
        return Err(OperationError::CorruptState);
    }
    Ok(encoded)
}

fn decode_repository_planning_dependency_key(
    decoder: &mut RepositoryFactWorkDecoder<'_>,
) -> Result<RepositoryPlanningDependencyKey, OperationError> {
    let tag = decoder.read_u8()?;
    let mut subject = || {
        decoder
            .read_bytes(20)?
            .try_into()
            .map_err(|_| OperationError::CorruptState)
    };
    match tag {
        1 => Ok(RepositoryPlanningDependencyKey::FileContent(
            FileId::from_bytes(subject()?),
        )),
        2 => Ok(RepositoryPlanningDependencyKey::FilePath(
            FileId::from_bytes(subject()?),
        )),
        3 => Ok(RepositoryPlanningDependencyKey::PublicSurface(
            FactId::from_bytes(subject()?),
        )),
        4 => Ok(RepositoryPlanningDependencyKey::BodySummary(
            FactId::from_bytes(subject()?),
        )),
        5 => Ok(RepositoryPlanningDependencyKey::ImportSet(
            FactId::from_bytes(subject()?),
        )),
        6 => Ok(RepositoryPlanningDependencyKey::BuildTarget(
            FactId::from_bytes(subject()?),
        )),
        7 => Ok(RepositoryPlanningDependencyKey::CompilerOptions(
            FactId::from_bytes(subject()?),
        )),
        8 => Ok(RepositoryPlanningDependencyKey::DependencyVersion(
            FactId::from_bytes(subject()?),
        )),
        9 => Ok(RepositoryPlanningDependencyKey::GrammarVersion(
            FactId::from_bytes(subject()?),
        )),
        10 => Ok(RepositoryPlanningDependencyKey::AdapterVersion(
            FactId::from_bytes(subject()?),
        )),
        11 => Ok(RepositoryPlanningDependencyKey::ResolverVersion),
        12 => Ok(RepositoryPlanningDependencyKey::ConfigurationRevision),
        13 => Ok(RepositoryPlanningDependencyKey::SearchRevision),
        14 => Ok(RepositoryPlanningDependencyKey::DerivedPlan(
            FactId::from_bytes(subject()?),
        )),
        15 => Ok(RepositoryPlanningDependencyKey::FileParserRoute(
            FileId::from_bytes(subject()?),
        )),
        _ => Err(OperationError::CorruptState),
    }
}

fn decode_repository_operation_planning(
    encoded: &[u8],
) -> Result<RepositoryOperationPlanning, OperationError> {
    if encoded.is_empty() || encoded.len() > MAX_REPOSITORY_OPERATION_PLANNING_BYTES {
        return Err(OperationError::CorruptState);
    }
    let mut decoder = RepositoryFactWorkDecoder::new(encoded);
    if decoder.read_u8()? != REPOSITORY_OPERATION_PLANNING_VERSION {
        return Err(OperationError::CorruptState);
    }
    let build_strategy = RepositoryBuildStrategy::from_tag(decoder.read_u8()?)?;
    let fallback_reason = match decoder.read_u8()? {
        0 => None,
        tag => Some(RepositoryFallbackReason::from_tag(tag)?),
    };
    let estimated_analysis_units = decoder.read_u64()?;
    let estimated_files = decoder.read_u64()?;
    let estimated_facts = decoder.read_u64()?;
    let estimated_cost_units = decoder.read_u64()?;
    let estimated_durable_bytes = decoder.read_u64()?;
    let total = decoder.read_u64()?;
    let retained = usize::from(decoder.read_u8()?);
    let complete = match decoder.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(OperationError::CorruptState),
    };
    if retained > MAX_REPOSITORY_PLANNING_DEPENDENCY_KEYS {
        return Err(OperationError::CorruptState);
    }
    let mut samples = Vec::new();
    samples
        .try_reserve_exact(retained)
        .map_err(|_| OperationError::CorruptState)?;
    for _ in 0..retained {
        samples.push(decode_repository_planning_dependency_key(&mut decoder)?);
    }
    if !decoder.is_finished() {
        return Err(OperationError::CorruptState);
    }
    let planning = RepositoryOperationPlanning {
        build_strategy,
        fallback_reason,
        estimated_analysis_units,
        estimated_files,
        estimated_facts,
        estimated_cost_units,
        estimated_durable_bytes,
        dependency_keys: RepositoryPlanningDependencyKeys {
            total,
            samples,
            complete,
        },
    };
    validate_repository_operation_planning(&planning)?;
    Ok(planning)
}

fn decode_repository_fact_work_files(
    decoder: &mut RepositoryFactWorkDecoder<'_>,
    expected_complete: bool,
) -> Result<RepositoryAffectedFileIds, OperationError> {
    let total = decoder.read_u64()?;
    let sample_count = usize::from(decoder.read_u8()?);
    let complete = match decoder.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(OperationError::CorruptState),
    };
    if complete != expected_complete || sample_count > MAX_REPOSITORY_FACT_WORK_ID_SAMPLES {
        return Err(OperationError::CorruptState);
    }
    let mut samples = Vec::new();
    samples
        .try_reserve_exact(sample_count)
        .map_err(|_| OperationError::CorruptState)?;
    for _ in 0..sample_count {
        samples.push(FileId::from_bytes(
            decoder
                .read_bytes(20)?
                .try_into()
                .map_err(|_| OperationError::CorruptState)?,
        ));
    }
    Ok(RepositoryAffectedFileIds {
        total,
        samples,
        complete,
    })
}

fn decode_repository_fact_work_analysis_units(
    decoder: &mut RepositoryFactWorkDecoder<'_>,
    expected_complete: bool,
) -> Result<RepositoryAffectedAnalysisUnitIds, OperationError> {
    let total = decoder.read_u64()?;
    let sample_count = usize::from(decoder.read_u8()?);
    let complete = match decoder.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(OperationError::CorruptState),
    };
    if complete != expected_complete || sample_count > MAX_REPOSITORY_FACT_WORK_ID_SAMPLES {
        return Err(OperationError::CorruptState);
    }
    let mut samples = Vec::new();
    samples
        .try_reserve_exact(sample_count)
        .map_err(|_| OperationError::CorruptState)?;
    for _ in 0..sample_count {
        samples.push(FactId::from_bytes(
            decoder
                .read_bytes(20)?
                .try_into()
                .map_err(|_| OperationError::CorruptState)?,
        ));
    }
    Ok(RepositoryAffectedAnalysisUnitIds {
        total,
        samples,
        complete,
    })
}

fn decode_repository_operation_fact_work(
    encoded: &[u8],
    version_seven: bool,
) -> Result<RepositoryIncrementalFactWorkEvidence, OperationError> {
    if encoded.len() > MAX_REPOSITORY_OPERATION_FACT_WORK_BYTES {
        return Err(OperationError::CorruptState);
    }
    let mut decoder = RepositoryFactWorkDecoder::new(encoded);
    if decoder.read_u8()? != REPOSITORY_OPERATION_FACT_WORK_VERSION {
        return Err(OperationError::CorruptState);
    }
    let payload_bytes = usize::from(decoder.read_u16()?);
    if payload_bytes
        != encoded
            .len()
            .checked_sub(3)
            .ok_or(OperationError::CorruptState)?
    {
        return Err(OperationError::CorruptState);
    }

    let provider_pass_count = usize::from(decoder.read_u8()?);
    if provider_pass_count > MAX_REPOSITORY_FACT_WORK_PROVIDER_PASSES {
        return Err(OperationError::CorruptState);
    }
    let mut provider_passes = Vec::new();
    provider_passes
        .try_reserve_exact(provider_pass_count)
        .map_err(|_| OperationError::CorruptState)?;
    for _ in 0..provider_pass_count {
        let byte_count = usize::from(decoder.read_u8()?);
        let provider_pass = std::str::from_utf8(decoder.read_bytes(byte_count)?)
            .map_err(|_| OperationError::CorruptState)?;
        if !valid_repository_fact_work_provider_pass(provider_pass)
            || provider_passes
                .last()
                .is_some_and(|previous: &String| previous.as_str() >= provider_pass)
        {
            return Err(OperationError::CorruptState);
        }
        provider_passes.push(provider_pass.to_owned());
    }

    let planned_total_groups = decoder.read_u64()?;
    let planned_group_count = usize::from(decoder.read_u8()?);
    let planned_complete = match decoder.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(OperationError::CorruptState),
    };
    if planned_group_count > MAX_REPOSITORY_FACT_WORK_GROUPS {
        return Err(OperationError::CorruptState);
    }
    let mut planned_groups = Vec::new();
    planned_groups
        .try_reserve_exact(planned_group_count)
        .map_err(|_| OperationError::CorruptState)?;
    for _ in 0..planned_group_count {
        let disposition = RepositoryFactWorkDisposition::from_tag(decoder.read_u8()?)?;
        let domain = RepositoryPlannedFactDomain::from_tag(decoder.read_u8()?)?;
        let provider_pass = provider_passes
            .get(usize::from(decoder.read_u8()?))
            .cloned()
            .ok_or(OperationError::CorruptState)?;
        let cause_tag = decoder.read_u8()?;
        let cause = if version_seven {
            RepositoryFactWorkCause::from_tag(cause_tag)
        } else {
            RepositoryFactWorkCause::from_v6_tag(cause_tag)
        }?;
        let flags = decoder.read_u8()?;
        if flags & !0b111 != 0 {
            return Err(OperationError::CorruptState);
        }
        let encoded_fact_count = decoder.read_u64()?;
        let fact_count = if flags & 1 == 0 {
            if encoded_fact_count != 0 {
                return Err(OperationError::CorruptState);
            }
            None
        } else {
            Some(encoded_fact_count)
        };
        let affected_files = decode_repository_fact_work_files(&mut decoder, flags & 0b010 != 0)?;
        let affected_analysis_units =
            decode_repository_fact_work_analysis_units(&mut decoder, flags & 0b100 != 0)?;
        planned_groups.push(RepositoryPlannedFactWorkGroup {
            disposition,
            domain,
            provider_pass,
            cause,
            fact_count,
            affected_files,
            affected_analysis_units,
        });
    }

    let normalized_total_groups = decoder.read_u64()?;
    let normalized_group_count = usize::from(decoder.read_u8()?);
    let normalized_complete = match decoder.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(OperationError::CorruptState),
    };
    if normalized_group_count > MAX_REPOSITORY_FACT_WORK_GROUPS {
        return Err(OperationError::CorruptState);
    }
    let mut normalized_groups = Vec::new();
    normalized_groups
        .try_reserve_exact(normalized_group_count)
        .map_err(|_| OperationError::CorruptState)?;
    for _ in 0..normalized_group_count {
        let disposition = RepositoryFactWorkDisposition::from_tag(decoder.read_u8()?)?;
        let domain = RepositoryNormalizedFactDomain::from_tag(decoder.read_u8()?)?;
        let provider_pass = provider_passes
            .get(usize::from(decoder.read_u8()?))
            .cloned()
            .ok_or(OperationError::CorruptState)?;
        let cause_tag = decoder.read_u8()?;
        let cause = if version_seven {
            RepositoryFactWorkCause::from_tag(cause_tag)
        } else {
            RepositoryFactWorkCause::from_v6_tag(cause_tag)
        }?;
        let flags = decoder.read_u8()?;
        if flags & !0b111 != 0 {
            return Err(OperationError::CorruptState);
        }
        let encoded_fact_count = decoder.read_u64()?;
        let fact_count = if flags & 1 == 0 {
            if encoded_fact_count != 0 {
                return Err(OperationError::CorruptState);
            }
            None
        } else {
            Some(encoded_fact_count)
        };
        let affected_files = decode_repository_fact_work_files(&mut decoder, flags & 0b010 != 0)?;
        let affected_analysis_units =
            decode_repository_fact_work_analysis_units(&mut decoder, flags & 0b100 != 0)?;
        normalized_groups.push(RepositoryNormalizedFactWorkGroup {
            disposition,
            domain,
            provider_pass,
            cause,
            fact_count,
            affected_files,
            affected_analysis_units,
        });
    }
    if !decoder.is_finished() {
        return Err(OperationError::CorruptState);
    }
    let fact_work = RepositoryIncrementalFactWorkEvidence {
        planned: RepositoryPlannedFactWorkCollection {
            groups: planned_groups,
            total_groups: planned_total_groups,
            complete: planned_complete,
        },
        normalized: RepositoryNormalizedFactWorkCollection {
            groups: normalized_groups,
            total_groups: normalized_total_groups,
            complete: normalized_complete,
        },
    };
    let retained_provider_passes = fact_work
        .planned
        .groups
        .iter()
        .map(|group| group.provider_pass.as_str())
        .chain(
            fact_work
                .normalized
                .groups
                .iter()
                .map(|group| group.provider_pass.as_str()),
        )
        .collect::<BTreeSet<_>>();
    if retained_provider_passes.len() != provider_passes.len()
        || !retained_provider_passes
            .iter()
            .zip(&provider_passes)
            .all(|(retained, encoded)| *retained == encoded)
    {
        return Err(OperationError::CorruptState);
    }
    Ok(fact_work)
}

fn encode_repository_operation_context(
    context: &RepositoryOperationContext,
) -> Result<Vec<u8>, OperationError> {
    if let Some(evidence) = &context.evidence {
        validate_repository_operation_evidence(evidence)?;
    }
    let requires_version_seven = context
        .evidence
        .as_ref()
        .is_some_and(repository_operation_evidence_requires_v7);
    let encoded_bytes = if context.evidence.is_some() {
        REPOSITORY_OPERATION_CONTEXT_BYTES
    } else if context.published_generation.is_some() {
        VERSION_THREE_REPOSITORY_OPERATION_CONTEXT_BYTES
    } else if context.root_identity.is_some() {
        VERSION_TWO_REPOSITORY_OPERATION_CONTEXT_BYTES
    } else {
        LEGACY_REPOSITORY_OPERATION_CONTEXT_BYTES
    };
    let mut encoded = vec![0_u8; encoded_bytes];
    encoded[0] = if requires_version_seven {
        REPOSITORY_OPERATION_CONTEXT_VERSION
    } else if context.evidence.is_some() {
        VERSION_FIVE_REPOSITORY_OPERATION_CONTEXT_VERSION
    } else if context.published_generation.is_some() {
        3
    } else if context.root_identity.is_some() {
        2
    } else {
        1
    };
    encoded[1..17].copy_from_slice(context.repository.as_bytes());
    if let Some(parent) = context.parent_generation {
        encoded[17] = 1;
        encoded[18..38].copy_from_slice(parent.as_bytes());
    }
    encoded[38..46].copy_from_slice(&context.started_unix_ms.to_be_bytes());
    encoded[46..54].copy_from_slice(&context.estimated_disk_bytes.to_be_bytes());
    encoded[54] = context.mode.tag();
    encoded[55..63].copy_from_slice(&context.files_examined.to_be_bytes());
    encoded[63..71].copy_from_slice(&context.bytes_examined.to_be_bytes());
    if encoded_bytes >= VERSION_THREE_REPOSITORY_OPERATION_CONTEXT_BYTES {
        if let Some(root_identity) = context.root_identity {
            encoded[71] = 1;
            encoded[72..104].copy_from_slice(&root_identity);
        }
        if let Some(published_generation) = context.published_generation {
            encoded[104] = 1;
            encoded[105..125].copy_from_slice(published_generation.as_bytes());
        }
    } else if let Some(root_identity) = context.root_identity {
        encoded[71..103].copy_from_slice(&root_identity);
    }
    if let Some(evidence) = &context.evidence {
        encoded[125] = evidence.build_strategy.tag();
        encoded[126] = evidence
            .fallback_reason
            .map_or(0, RepositoryFallbackReason::tag);
        for (index, value) in [
            evidence.invalidated_units,
            evidence.changed_inputs,
            evidence.changed_files,
            evidence.reused_files,
            evidence.rebuilt_files,
            evidence.reused_facts,
            evidence.rebuilt_facts,
            evidence.referenced_bytes,
            evidence.newly_written_bytes,
            evidence.reserved_memory_bytes,
            evidence.owned_memory_bytes,
            evidence.retained_durable_bytes,
        ]
        .into_iter()
        .enumerate()
        {
            let start = 127 + (index * size_of::<u64>());
            encoded[start..start + size_of::<u64>()].copy_from_slice(&value.to_be_bytes());
        }
        if let Some(fact_work) = &evidence.fact_work {
            // A new discriminator keeps older readers from interpreting additive
            // evidence tags under the closed v6 tag allowlists.
            encoded[0] = if requires_version_seven {
                REPOSITORY_OPERATION_CONTEXT_VERSION
            } else {
                VERSION_SIX_REPOSITORY_OPERATION_CONTEXT_VERSION
            };
            encoded.extend_from_slice(&encode_repository_operation_fact_work(fact_work)?);
        }
    }
    Ok(encoded)
}

fn decode_repository_operation_context(
    operation: OperationId,
    encoded: &[u8],
) -> Result<RepositoryOperationContext, OperationError> {
    let fixed_version = matches!(
        (encoded.first(), encoded.len()),
        (Some(&1), LEGACY_REPOSITORY_OPERATION_CONTEXT_BYTES)
            | (Some(&2), VERSION_TWO_REPOSITORY_OPERATION_CONTEXT_BYTES)
            | (Some(&3), VERSION_THREE_REPOSITORY_OPERATION_CONTEXT_BYTES)
            | (Some(&4), VERSION_FOUR_REPOSITORY_OPERATION_CONTEXT_BYTES)
            | (
                Some(&VERSION_FIVE_REPOSITORY_OPERATION_CONTEXT_VERSION),
                REPOSITORY_OPERATION_CONTEXT_BYTES
            )
    );
    let version_six = encoded.first() == Some(&VERSION_SIX_REPOSITORY_OPERATION_CONTEXT_VERSION)
        && encoded.len() > REPOSITORY_OPERATION_CONTEXT_BYTES
        && encoded.len()
            <= REPOSITORY_OPERATION_CONTEXT_BYTES + MAX_REPOSITORY_OPERATION_FACT_WORK_BYTES;
    let version_seven = encoded.first() == Some(&REPOSITORY_OPERATION_CONTEXT_VERSION)
        && encoded.len() > REPOSITORY_OPERATION_CONTEXT_BYTES
        && encoded.len()
            <= REPOSITORY_OPERATION_CONTEXT_BYTES + MAX_REPOSITORY_OPERATION_FACT_WORK_BYTES;
    if !fixed_version && !version_six && !version_seven {
        return Err(OperationError::CorruptState);
    }
    let repository = RepositoryId::from_bytes(
        encoded[1..17]
            .try_into()
            .map_err(|_| OperationError::CorruptState)?,
    );
    let parent_generation = match encoded[17] {
        0 if encoded[18..38].iter().all(|byte| *byte == 0) => None,
        1 => Some(GenerationId::from_bytes(
            encoded[18..38]
                .try_into()
                .map_err(|_| OperationError::CorruptState)?,
        )),
        _ => return Err(OperationError::CorruptState),
    };
    let started_unix_ms = u64::from_be_bytes(
        encoded[38..46]
            .try_into()
            .map_err(|_| OperationError::CorruptState)?,
    );
    if started_unix_ms == 0 {
        return Err(OperationError::CorruptState);
    }
    let estimated_disk_bytes = u64::from_be_bytes(
        encoded[46..54]
            .try_into()
            .map_err(|_| OperationError::CorruptState)?,
    );
    let mode = RepositoryOperationMode::from_tag(encoded[54])?;
    let files_examined = u64::from_be_bytes(
        encoded[55..63]
            .try_into()
            .map_err(|_| OperationError::CorruptState)?,
    );
    let bytes_examined = u64::from_be_bytes(
        encoded[63..71]
            .try_into()
            .map_err(|_| OperationError::CorruptState)?,
    );
    let root_identity = if encoded.len() >= VERSION_THREE_REPOSITORY_OPERATION_CONTEXT_BYTES {
        match encoded[71] {
            0 if encoded[72..104].iter().all(|byte| *byte == 0) => None,
            1 => Some(
                encoded[72..104]
                    .try_into()
                    .map_err(|_| OperationError::CorruptState)?,
            ),
            _ => return Err(OperationError::CorruptState),
        }
    } else if encoded.len() == VERSION_TWO_REPOSITORY_OPERATION_CONTEXT_BYTES {
        Some(
            encoded[71..103]
                .try_into()
                .expect("validated repository context has a complete root identity"),
        )
    } else {
        None
    };
    let published_generation = if encoded.len() >= VERSION_THREE_REPOSITORY_OPERATION_CONTEXT_BYTES
    {
        match encoded[104] {
            0 if encoded.len() >= VERSION_FOUR_REPOSITORY_OPERATION_CONTEXT_BYTES
                && encoded[105..125].iter().all(|byte| *byte == 0) =>
            {
                None
            }
            1 => Some(GenerationId::from_bytes(
                encoded[105..125]
                    .try_into()
                    .map_err(|_| OperationError::CorruptState)?,
            )),
            _ => return Err(OperationError::CorruptState),
        }
    } else {
        None
    };
    let evidence = if encoded.len() >= VERSION_FOUR_REPOSITORY_OPERATION_CONTEXT_BYTES {
        let fallback_reason = match encoded[126] {
            0 => None,
            tag => Some(RepositoryFallbackReason::from_tag(tag)?),
        };
        let value_count = if encoded.first() != Some(&4) { 12 } else { 11 };
        let mut values = [0_u64; 12];
        for (index, value) in values.iter_mut().take(value_count).enumerate() {
            let start = 127 + (index * size_of::<u64>());
            *value = u64::from_be_bytes(
                encoded[start..start + size_of::<u64>()]
                    .try_into()
                    .map_err(|_| OperationError::CorruptState)?,
            );
        }
        let build_strategy = if version_seven {
            RepositoryBuildStrategy::from_tag(encoded[125])
        } else {
            RepositoryBuildStrategy::from_v6_tag(encoded[125])
        }?;
        let mut evidence = RepositoryOperationEvidence {
            build_strategy,
            fallback_reason,
            invalidated_units: values[0],
            changed_inputs: values[1],
            changed_files: values[2],
            reused_files: values[3],
            rebuilt_files: values[4],
            reused_facts: values[5],
            rebuilt_facts: values[6],
            referenced_bytes: values[7],
            newly_written_bytes: values[8],
            reserved_memory_bytes: values[9],
            owned_memory_bytes: values[10],
            retained_durable_bytes: values[11],
            fact_work: None,
        };
        if version_six || version_seven && encoded.len() > REPOSITORY_OPERATION_CONTEXT_BYTES {
            evidence.fact_work = Some(decode_repository_operation_fact_work(
                &encoded[REPOSITORY_OPERATION_CONTEXT_BYTES..],
                version_seven,
            )?);
        }
        validate_repository_operation_evidence(&evidence)?;
        if version_seven != repository_operation_evidence_requires_v7(&evidence) {
            return Err(OperationError::CorruptState);
        }
        Some(evidence)
    } else {
        None
    };
    Ok(RepositoryOperationContext {
        operation,
        repository,
        parent_generation,
        started_unix_ms,
        estimated_disk_bytes,
        mode,
        root_identity,
        files_examined,
        bytes_examined,
        published_generation,
        evidence,
        planning: None,
    })
}

fn store_repository_operation_context(
    connection: &Connection,
    context: &RepositoryOperationContext,
) -> Result<(), OperationError> {
    let encoded = encode_repository_operation_context(context)?;
    connection
        .execute(
            "INSERT INTO application_meta(key, value)
             VALUES (?1 || lower(hex(?2)), ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![
                REPOSITORY_OPERATION_META_PREFIX,
                context.operation.as_bytes().as_slice(),
                encoded.as_slice(),
            ],
        )
        .map_err(map_sqlite_error)?;
    Ok(())
}

fn store_repository_operation_planning(
    connection: &Connection,
    operation: OperationId,
    planning: &RepositoryOperationPlanning,
) -> Result<(), OperationError> {
    let encoded = encode_repository_operation_planning(planning)?;
    connection
        .execute(
            "INSERT INTO application_meta(key, value)
             VALUES (?1 || lower(hex(?2)), ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![
                REPOSITORY_OPERATION_PLANNING_META_PREFIX,
                operation.as_bytes().as_slice(),
                encoded.as_slice(),
            ],
        )
        .map_err(map_sqlite_error)?;
    Ok(())
}

fn load_repository_operation_planning(
    connection: &Connection,
    operation: OperationId,
) -> Result<Option<RepositoryOperationPlanning>, OperationError> {
    let encoded = connection
        .query_row(
            "SELECT value FROM application_meta
             WHERE key = ?1 || lower(hex(?2))",
            params![
                REPOSITORY_OPERATION_PLANNING_META_PREFIX,
                operation.as_bytes().as_slice()
            ],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .map_err(map_sqlite_error)?;
    encoded
        .map(|encoded| decode_repository_operation_planning(&encoded))
        .transpose()
}

fn load_repository_operation_context(
    connection: &Connection,
    operation: OperationId,
) -> Result<Option<RepositoryOperationContext>, OperationError> {
    let encoded = connection
        .query_row(
            "SELECT value FROM application_meta
             WHERE key = ?1 || lower(hex(?2))",
            params![
                REPOSITORY_OPERATION_META_PREFIX,
                operation.as_bytes().as_slice()
            ],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .map_err(map_sqlite_error)?;
    encoded
        .map(|encoded| {
            let mut context = decode_repository_operation_context(operation, &encoded)?;
            context.planning = load_repository_operation_planning(connection, operation)?;
            Ok(context)
        })
        .transpose()
}

fn load_repository_operation_contexts(
    connection: &Connection,
) -> Result<Vec<RepositoryOperationContext>, OperationError> {
    load_repository_operation_contexts_for_kind(connection, None)
}

fn load_repository_operation_contexts_for_kind(
    connection: &Connection,
    kind: Option<OperationKind>,
) -> Result<Vec<RepositoryOperationContext>, OperationError> {
    let kind = kind.map(OperationKind::as_str);
    let count: i64 = connection
        .query_row(
            "SELECT count(*)
             FROM operations
             JOIN application_meta
               ON application_meta.key =
                  ?1 || lower(hex(operations.operation))
             WHERE operations.kind IN ('repository_index', 'recovery')
               AND (?2 IS NULL OR operations.kind = ?2)",
            params![REPOSITORY_OPERATION_META_PREFIX, kind],
            |row| row.get(0),
        )
        .map_err(map_sqlite_error)?;
    let count = usize::try_from(count).map_err(|_| OperationError::CorruptState)?;
    if count > MAX_OPERATION_ROWS {
        return Err(OperationError::CatalogRowLimitExceeded);
    }
    let mut contexts = Vec::new();
    contexts
        .try_reserve_exact(count)
        .map_err(|_| OperationError::CatalogRowLimitExceeded)?;
    let mut statement = connection
        .prepare(
            "SELECT operations.operation, context.value, planning.value
             FROM operations
             JOIN application_meta AS context
               ON context.key =
                  ?1 || lower(hex(operations.operation))
             LEFT JOIN application_meta AS planning
               ON planning.key =
                  ?3 || lower(hex(operations.operation))
             WHERE operations.kind IN ('repository_index', 'recovery')
               AND (?2 IS NULL OR operations.kind = ?2)
             ORDER BY operations.sequence DESC",
        )
        .map_err(map_sqlite_error)?;
    let rows = statement
        .query_map(
            params![
                REPOSITORY_OPERATION_META_PREFIX,
                kind,
                REPOSITORY_OPERATION_PLANNING_META_PREFIX,
            ],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                ))
            },
        )
        .map_err(map_sqlite_error)?;
    for row in rows {
        let (operation, encoded, planning) = row.map_err(map_sqlite_error)?;
        let operation = OperationId::from_bytes(
            operation
                .try_into()
                .map_err(|_| OperationError::CorruptState)?,
        );
        let mut context = decode_repository_operation_context(operation, &encoded)?;
        context.planning = planning
            .map(|encoded| decode_repository_operation_planning(&encoded))
            .transpose()?;
        contexts.push(context);
    }
    Ok(contexts)
}

fn prune_terminal_recovery_history(
    transaction: &Transaction<'_>,
    repositories: &BTreeMap<RepositoryId, ()>,
    retain_per_repository: usize,
) -> Result<(), OperationError> {
    let contexts =
        load_repository_operation_contexts_for_kind(transaction, Some(OperationKind::Recovery))?;
    let mut retained = BTreeMap::<RepositoryId, usize>::new();
    for context in contexts {
        if !repositories.contains_key(&context.repository) {
            continue;
        }
        let record =
            load_record(transaction, context.operation)?.ok_or(OperationError::CorruptState)?;
        if !record.state.is_terminal() {
            continue;
        }
        let retained_for_repository = retained.entry(context.repository).or_default();
        if *retained_for_repository < retain_per_repository {
            *retained_for_repository = retained_for_repository
                .checked_add(1)
                .ok_or(OperationError::CorruptState)?;
            continue;
        }
        transaction
            .execute(
                "DELETE FROM application_meta
                 WHERE key IN (
                     ?1 || lower(hex(?4)),
                     ?2 || lower(hex(?4)),
                     ?3 || lower(hex(?4))
                 )",
                params![
                    RELATIVE_TIMEOUT_META_PREFIX,
                    REPOSITORY_OPERATION_META_PREFIX,
                    REPOSITORY_OPERATION_PLANNING_META_PREFIX,
                    context.operation.as_bytes().as_slice()
                ],
            )
            .map_err(map_sqlite_error)?;
        if transaction
            .execute(
                "DELETE FROM operations WHERE operation = ?1",
                [context.operation.as_bytes().as_slice()],
            )
            .map_err(map_sqlite_error)?
            != 1
        {
            return Err(OperationError::CorruptState);
        }
    }
    Ok(())
}

fn validate_repository_operation_contexts(connection: &Connection) -> Result<(), OperationError> {
    let pattern = format!("{REPOSITORY_OPERATION_META_PREFIX}*");
    let mut statement = connection
        .prepare(
            "SELECT operations.operation, operations.kind, application_meta.value
             FROM application_meta
             LEFT JOIN operations
               ON operations.operation = unhex(substr(application_meta.key, length(?1) + 1))
              AND application_meta.key =
                  ?1 || lower(hex(operations.operation))
             WHERE application_meta.key GLOB ?2",
        )
        .map_err(map_sqlite_error)?;
    let rows = statement
        .query_map(params![REPOSITORY_OPERATION_META_PREFIX, pattern], |row| {
            Ok((
                row.get::<_, Option<Vec<u8>>>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
        .map_err(map_sqlite_error)?;
    let mut count = 0_usize;
    for row in rows {
        let (operation, kind, encoded) = row.map_err(map_sqlite_error)?;
        count = count
            .checked_add(1)
            .ok_or(OperationError::CatalogRowLimitExceeded)?;
        if count > MAX_OPERATION_ROWS
            || !matches!(kind.as_deref(), Some("repository_index" | "recovery"))
        {
            return Err(OperationError::CorruptState);
        }
        let operation = OperationId::from_bytes(
            operation
                .ok_or(OperationError::CorruptState)?
                .try_into()
                .map_err(|_| OperationError::CorruptState)?,
        );
        decode_repository_operation_context(operation, &encoded)?;
    }
    validate_repository_operation_planning_records(connection)
}

fn validate_repository_operation_planning_records(
    connection: &Connection,
) -> Result<(), OperationError> {
    let pattern = format!("{REPOSITORY_OPERATION_PLANNING_META_PREFIX}*");
    let mut statement = connection
        .prepare(
            "SELECT operations.operation, operations.kind, application_meta.value
             FROM application_meta
             LEFT JOIN operations
               ON operations.operation = unhex(substr(application_meta.key, length(?1) + 1))
              AND application_meta.key =
                  ?1 || lower(hex(operations.operation))
             WHERE application_meta.key GLOB ?2",
        )
        .map_err(map_sqlite_error)?;
    let rows = statement
        .query_map(
            params![REPOSITORY_OPERATION_PLANNING_META_PREFIX, pattern],
            |row| {
                Ok((
                    row.get::<_, Option<Vec<u8>>>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .map_err(map_sqlite_error)?;
    let mut count = 0_usize;
    for row in rows {
        let (operation, kind, encoded) = row.map_err(map_sqlite_error)?;
        count = count
            .checked_add(1)
            .ok_or(OperationError::CatalogRowLimitExceeded)?;
        if count > MAX_OPERATION_ROWS || kind.as_deref() != Some("repository_index") {
            return Err(OperationError::CorruptState);
        }
        let operation = OperationId::from_bytes(
            operation
                .ok_or(OperationError::CorruptState)?
                .try_into()
                .map_err(|_| OperationError::CorruptState)?,
        );
        let planning = decode_repository_operation_planning(&encoded)?;
        let context = load_repository_operation_context(connection, operation)?
            .ok_or(OperationError::CorruptState)?;
        if context.planning.as_ref() != Some(&planning) {
            return Err(OperationError::CorruptState);
        }
        if let Some(evidence) = &context.evidence {
            validate_repository_planning_outcome(&planning, evidence)?;
        }
    }
    Ok(())
}

fn reconcile_repository_operation_contexts(connection: &Connection) -> Result<(), OperationError> {
    // A rollback binary can prune operations without knowing about this
    // sidecar. Remove only those orphans before validating the retained set.
    let pattern = format!("{REPOSITORY_OPERATION_META_PREFIX}*");
    connection
        .execute(
            "DELETE FROM application_meta
             WHERE key GLOB ?1
               AND NOT EXISTS (
                   SELECT 1 FROM operations
                   WHERE operations.operation = unhex(substr(application_meta.key, length(?2) + 1))
                     AND application_meta.key = ?2 || lower(hex(operations.operation))
               )",
            params![pattern, REPOSITORY_OPERATION_META_PREFIX],
        )
        .map_err(map_sqlite_error)?;
    let planning_pattern = format!("{REPOSITORY_OPERATION_PLANNING_META_PREFIX}*");
    connection
        .execute(
            "DELETE FROM application_meta
             WHERE key GLOB ?1
               AND NOT EXISTS (
                   SELECT 1 FROM operations
                   WHERE operations.operation = unhex(substr(application_meta.key, length(?2) + 1))
                     AND application_meta.key = ?2 || lower(hex(operations.operation))
               )",
            params![planning_pattern, REPOSITORY_OPERATION_PLANNING_META_PREFIX],
        )
        .map_err(map_sqlite_error)?;
    validate_repository_operation_contexts(connection)
}

fn store_relative_timeout_intent(
    connection: &Connection,
    operation: OperationId,
    timeout_ms: Option<u64>,
) -> Result<(), OperationError> {
    match timeout_ms {
        Some(0) => Err(OperationError::InvalidSubmission),
        Some(timeout_ms) => {
            let encoded = timeout_ms.to_be_bytes();
            connection
                .execute(
                    "INSERT INTO application_meta(key, value)
                     VALUES (?1 || lower(hex(?2)), ?3)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![
                        RELATIVE_TIMEOUT_META_PREFIX,
                        operation.as_bytes().as_slice(),
                        encoded.as_slice(),
                    ],
                )
                .map_err(map_sqlite_error)?;
            Ok(())
        }
        None => {
            connection
                .execute(
                    "DELETE FROM application_meta
                     WHERE key = ?1 || lower(hex(?2))",
                    params![
                        RELATIVE_TIMEOUT_META_PREFIX,
                        operation.as_bytes().as_slice(),
                    ],
                )
                .map_err(map_sqlite_error)?;
            Ok(())
        }
    }
}

fn load_relative_timeout_intent(
    connection: &Connection,
    operation: OperationId,
) -> Result<Option<u64>, OperationError> {
    let encoded: Option<Vec<u8>> = connection
        .query_row(
            "SELECT value FROM application_meta
             WHERE key = ?1 || lower(hex(?2))",
            params![
                RELATIVE_TIMEOUT_META_PREFIX,
                operation.as_bytes().as_slice(),
            ],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_sqlite_error)?;
    encoded
        .map(|encoded| {
            let bytes: [u8; 8] = encoded
                .try_into()
                .map_err(|_| OperationError::CorruptState)?;
            let timeout_ms = u64::from_be_bytes(bytes);
            if timeout_ms == 0 {
                return Err(OperationError::CorruptState);
            }
            Ok(timeout_ms)
        })
        .transpose()
}

fn reconcile_relative_timeout_intents(connection: &Connection) -> Result<(), OperationError> {
    // A rollback binary can prune operations without knowing about the sidecar.
    // Remove those orphans before validating the bounded live set.
    let pattern = format!("{RELATIVE_TIMEOUT_META_PREFIX}*");
    connection
        .execute(
            "DELETE FROM application_meta
             WHERE key GLOB ?1
               AND NOT EXISTS (
                   SELECT 1 FROM operations
                   WHERE operations.operation = unhex(substr(application_meta.key, length(?2) + 1))
                     AND application_meta.key = ?2 || lower(hex(operations.operation))
               )",
            params![pattern, RELATIVE_TIMEOUT_META_PREFIX],
        )
        .map_err(map_sqlite_error)?;
    validate_relative_timeout_intents(connection)
}

fn validate_relative_timeout_intents(connection: &Connection) -> Result<(), OperationError> {
    let pattern = format!("{RELATIVE_TIMEOUT_META_PREFIX}*");
    let mut statement = connection
        .prepare(
            "SELECT application_meta.key
             FROM application_meta
             LEFT JOIN operations
               ON operations.operation = unhex(substr(application_meta.key, length(?1) + 1))
              AND application_meta.key =
                  ?1 || lower(hex(operations.operation))
             WHERE application_meta.key GLOB ?2
               AND (
                    operations.operation IS NULL
                 OR operations.detached != 1
                 OR operations.deadline_unix_ms IS NULL
                 OR length(application_meta.value) != 8
                 OR application_meta.value = zeroblob(8)
               )
             LIMIT 1",
        )
        .map_err(map_sqlite_error)?;
    let invalid = statement
        .query_row(params![RELATIVE_TIMEOUT_META_PREFIX, pattern], |_| Ok(()))
        .optional()
        .map_err(map_sqlite_error)?;
    if invalid.is_some() {
        return Err(OperationError::CorruptState);
    }
    Ok(())
}

fn load_record(
    connection: &Connection,
    operation: OperationId,
) -> Result<Option<OperationRecord>, OperationError> {
    Ok(load_record_with_retry_intent(connection, operation)?
        .map(|(record, _relative_timeout_ms)| record))
}

fn load_record_with_retry_intent(
    connection: &Connection,
    operation: OperationId,
) -> Result<Option<(OperationRecord, Option<u64>)>, OperationError> {
    let raw = connection
        .query_row(
            "SELECT kind, plan_hash, owner, detached, deadline_unix_ms,
                    lease_expires_unix_ms, state, stage, cancellation_requested,
                    cancellation_reason, recovery_class, revision, completed, total,
                    error_json, peak_rss_bytes, written_bytes
             FROM operations WHERE operation = ?1",
            [operation.as_bytes().as_slice()],
            |row| {
                Ok(RawRecord {
                    kind: row.get(0)?,
                    plan_hash: row.get(1)?,
                    owner: row.get(2)?,
                    detached: row.get(3)?,
                    deadline_unix_ms: row.get(4)?,
                    lease_expires_unix_ms: row.get(5)?,
                    state: row.get(6)?,
                    stage: row.get(7)?,
                    cancellation_requested: row.get(8)?,
                    cancellation_reason: row.get(9)?,
                    recovery_class: row.get(10)?,
                    revision: row.get(11)?,
                    completed: row.get(12)?,
                    total: row.get(13)?,
                    error_json: row.get(14)?,
                    peak_rss_bytes: row.get(15)?,
                    written_bytes: row.get(16)?,
                })
            },
        )
        .optional()
        .map_err(map_sqlite_error)?;
    raw.map(|raw| {
        let relative_timeout_ms = load_relative_timeout_intent(connection, operation)?;
        if relative_timeout_ms == Some(0)
            || relative_timeout_ms.is_some()
                && (raw.detached != 1 || raw.deadline_unix_ms.is_none())
        {
            return Err(OperationError::CorruptState);
        }
        decode_record(operation, raw).map(|record| (record, relative_timeout_ms))
    })
    .transpose()
}

struct RawRecord {
    kind: String,
    plan_hash: Vec<u8>,
    owner: Vec<u8>,
    detached: i64,
    deadline_unix_ms: Option<i64>,
    lease_expires_unix_ms: Option<i64>,
    state: String,
    stage: String,
    cancellation_requested: i64,
    cancellation_reason: Option<String>,
    recovery_class: String,
    revision: i64,
    completed: i64,
    total: i64,
    error_json: Option<String>,
    peak_rss_bytes: i64,
    written_bytes: i64,
}

fn decode_record(
    operation: OperationId,
    raw: RawRecord,
) -> Result<OperationRecord, OperationError> {
    let plan_hash = PlanHash::from_bytes(
        raw.plan_hash
            .try_into()
            .map_err(|_| OperationError::CorruptState)?,
    );
    let owner = ClientInstanceId::from_bytes(
        raw.owner
            .try_into()
            .map_err(|_| OperationError::CorruptState)?,
    );
    let detached = i64_to_bool(raw.detached)?;
    let cancellation_requested = i64_to_bool(raw.cancellation_requested)?;
    let cancellation_reason = raw
        .cancellation_reason
        .as_deref()
        .map(parse_cancellation_reason)
        .transpose()?;
    if cancellation_requested != cancellation_reason.is_some() {
        return Err(OperationError::CorruptState);
    }
    let state = OperationState::parse(&raw.state)?;
    let recovery_class = RecoveryClass::parse(&raw.recovery_class)?;
    if (state == OperationState::Interrupted) == (recovery_class == RecoveryClass::NotApplicable) {
        return Err(OperationError::CorruptState);
    }
    let deadline_unix_ms = optional_nonnegative_i64_to_u64(raw.deadline_unix_ms)?;
    let lease_expires_unix_ms = optional_nonnegative_i64_to_u64(raw.lease_expires_unix_ms)?;
    if detached == lease_expires_unix_ms.is_some() {
        return Err(OperationError::CorruptState);
    }
    let has_persisted_error = raw.error_json.is_some();
    let error = match raw.error_json.as_deref() {
        Some(LEGACY_PERSISTED_ERROR_SENTINEL) => None,
        Some(encoded) => Some(deserialize_public_error(encoded)?),
        None => None,
    };
    if (state == OperationState::Failed) != has_persisted_error {
        return Err(OperationError::CorruptState);
    }
    Ok(OperationRecord {
        operation,
        kind: OperationKind::parse(&raw.kind)?,
        plan_hash,
        owner,
        detached,
        deadline_unix_ms,
        lease_expires_unix_ms,
        state,
        stage: OperationStage::parse(&raw.stage)?,
        cancellation_requested,
        cancellation_reason,
        recovery_class,
        revision: nonnegative_i64_to_u64(raw.revision)?,
        progress: Progress::new(
            nonnegative_i64_to_u32(raw.completed)?,
            nonnegative_i64_to_u32(raw.total)?,
        )?,
        peak_rss_bytes: nonnegative_i64_to_u64(raw.peak_rss_bytes)?,
        written_bytes: nonnegative_i64_to_u64(raw.written_bytes)?,
        error,
        has_persisted_error,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingInterruption {
    operation: OperationId,
    reason: CancellationReason,
    lease_expires_unix_ms: Option<u64>,
}

fn select_operation_ids(
    connection: &Connection,
    predicate: &str,
    max_records: usize,
    values: &[i64],
) -> Result<Vec<OperationId>, OperationError> {
    let max_records = max_records.min(CATALOG_MUTATION_BATCH);
    let limit = i64::try_from(max_records).map_err(|_| OperationError::CorruptState)?;
    let sql = format!(
        "SELECT operation FROM operations WHERE {predicate} ORDER BY sequence ASC LIMIT ?{}",
        values.len() + 1
    );
    let mut parameters: Vec<&dyn rusqlite::ToSql> = values
        .iter()
        .map(|value| value as &dyn rusqlite::ToSql)
        .collect();
    parameters.push(&limit);
    connection
        .prepare(&sql)
        .map_err(map_sqlite_error)?
        .query_map(parameters.as_slice(), |row| row.get::<_, Vec<u8>>(0))
        .map_err(map_sqlite_error)?
        .map(|value| {
            value
                .map_err(map_sqlite_error)
                .and_then(|bytes| {
                    <[u8; 16]>::try_from(bytes).map_err(|_| OperationError::CorruptState)
                })
                .map(OperationId::from_bytes)
        })
        .collect()
}

fn select_recent_terminal_operation_ids(
    connection: &Connection,
    max_records: usize,
) -> Result<Vec<OperationId>, OperationError> {
    let maximum = i64::try_from(max_records.min(MAX_RECENT_TERMINAL_OPERATIONS))
        .map_err(|_| OperationError::CorruptState)?;
    connection
        .prepare(
            "SELECT operation FROM operations
             WHERE state IN ('succeeded', 'failed', 'cancelled', 'interrupted')
             ORDER BY sequence DESC LIMIT ?1",
        )
        .map_err(map_sqlite_error)?
        .query_map([maximum], |row| row.get::<_, Vec<u8>>(0))
        .map_err(map_sqlite_error)?
        .map(|value| {
            value
                .map_err(map_sqlite_error)
                .and_then(|bytes| {
                    <[u8; 16]>::try_from(bytes).map_err(|_| OperationError::CorruptState)
                })
                .map(OperationId::from_bytes)
        })
        .collect()
}

fn select_prunable_operation_ids(
    connection: &Connection,
    retained: usize,
    maximum: usize,
) -> Result<Vec<OperationId>, OperationError> {
    let retained = i64::try_from(retained).map_err(|_| OperationError::CorruptState)?;
    let maximum = i64::try_from(maximum.min(CATALOG_MUTATION_BATCH))
        .map_err(|_| OperationError::CorruptState)?;
    connection
        .prepare(
            "SELECT operation FROM operations
             WHERE state IN ('succeeded', 'failed', 'cancelled', 'interrupted')
             ORDER BY sequence DESC LIMIT ?2 OFFSET ?1",
        )
        .map_err(map_sqlite_error)?
        .query_map(params![retained, maximum], |row| row.get::<_, Vec<u8>>(0))
        .map_err(map_sqlite_error)?
        .map(|value| {
            value
                .map_err(map_sqlite_error)
                .and_then(|bytes| {
                    <[u8; 16]>::try_from(bytes).map_err(|_| OperationError::CorruptState)
                })
                .map(OperationId::from_bytes)
        })
        .collect()
}

fn update_interrupted(
    transaction: &Transaction<'_>,
    operation: OperationId,
    recovery: RecoveryClass,
) -> Result<u32, OperationError> {
    let updated = transaction
        .execute(
            "UPDATE operations
             SET state = 'interrupted', recovery_class = ?1, revision = revision + 1
             WHERE operation = ?2 AND state IN ('queued', 'running', 'cancelling')",
            params![recovery.as_str(), operation.as_bytes().as_slice()],
        )
        .map_err(map_sqlite_error)?;
    u32::try_from(updated).map_err(|_| OperationError::CorruptState)
}

fn recovery_for(record: &OperationRecord, now_unix_ms: u64) -> RecoveryClass {
    if record
        .deadline_unix_ms
        .is_some_and(|deadline| deadline <= now_unix_ms)
    {
        RecoveryClass::DeadlineElapsed
    } else if !record.detached
        && record
            .lease_expires_unix_ms
            .is_some_and(|lease| lease <= now_unix_ms)
    {
        RecoveryClass::LeaseExpired
    } else {
        RecoveryClass::InterruptedByRestart
    }
}

fn submission_matches(
    record: &OperationRecord,
    stored_timeout_ms: Option<u64>,
    stored_repository_context: Option<RepositoryOperationSubmission>,
    submission: OperationSubmission,
    deadline_retry: DeadlineRetry,
) -> bool {
    let owner_matches = record.owner == submission.owner || record.detached && submission.detached;
    record.operation == submission.operation
        && record.kind == submission.kind
        && record.plan_hash == submission.plan_hash
        && owner_matches
        && record.detached == submission.detached
        && deadline_matches(record, stored_timeout_ms, submission, deadline_retry)
        && record.lease_expires_unix_ms == submission.lease_expires_unix_ms
        && stored_repository_context == submission.repository_context
}

fn deadline_matches(
    record: &OperationRecord,
    stored_timeout_ms: Option<u64>,
    submission: OperationSubmission,
    deadline_retry: DeadlineRetry,
) -> bool {
    match (stored_timeout_ms, deadline_retry) {
        (None, DeadlineRetry::Exact) => record.deadline_unix_ms == submission.deadline_unix_ms,
        (Some(stored_timeout_ms), DeadlineRetry::ReanchoredRelative { timeout_ms })
            if record.detached && submission.detached =>
        {
            stored_timeout_ms == timeout_ms
                && record.deadline_unix_ms.is_some()
                && submission.deadline_unix_ms.is_some()
        }
        _ => false,
    }
}

fn validate_submission_with_retry(
    submission: OperationSubmission,
    deadline_retry: DeadlineRetry,
) -> Result<(), OperationError> {
    validate_submission(submission)?;
    match deadline_retry {
        DeadlineRetry::Exact => Ok(()),
        DeadlineRetry::ReanchoredRelative { timeout_ms }
            if timeout_ms > 0 && submission.detached && submission.deadline_unix_ms.is_some() =>
        {
            Ok(())
        }
        DeadlineRetry::ReanchoredRelative { .. } => Err(OperationError::InvalidSubmission),
    }
}

fn validate_submission(submission: OperationSubmission) -> Result<(), OperationError> {
    if submission.deadline_unix_ms == Some(0)
        || submission.lease_expires_unix_ms == Some(0)
        || submission.detached == submission.lease_expires_unix_ms.is_some()
        || submission.repository_context.is_some_and(|context| {
            !matches!(
                submission.kind,
                OperationKind::RepositoryIndex | OperationKind::Recovery
            ) || context.started_unix_ms == 0
        })
    {
        return Err(OperationError::InvalidSubmission);
    }
    Ok(())
}

fn serialize_public_error(error: &PublicError) -> Result<String, OperationError> {
    let encoded = serde_json::to_string(error).map_err(OperationError::SerializePublicError)?;
    if encoded.len() > MAX_PUBLIC_ERROR_BYTES {
        return Err(OperationError::PublicErrorTooLarge);
    }
    Ok(encoded)
}

fn deserialize_public_error(encoded: &str) -> Result<PublicError, OperationError> {
    if encoded.len() > MAX_PUBLIC_ERROR_BYTES {
        return Err(OperationError::PublicErrorTooLarge);
    }
    serde_json::from_str(encoded).map_err(OperationError::DeserializePublicError)
}

fn cancellation_reason_as_str(reason: CancellationReason) -> Result<&'static str, OperationError> {
    match reason {
        CancellationReason::ClientRequest => Ok("client_request"),
        CancellationReason::ParentCancelled => Ok("parent_cancelled"),
        CancellationReason::DeadlineExceeded => Ok("deadline_exceeded"),
        CancellationReason::Shutdown => Ok("shutdown"),
        CancellationReason::ResourceLimit => Ok("resource_limit"),
        _ => Err(OperationError::UnsupportedCancellationReason),
    }
}

fn parse_cancellation_reason(value: &str) -> Result<CancellationReason, OperationError> {
    match value {
        "client_request" => Ok(CancellationReason::ClientRequest),
        "parent_cancelled" => Ok(CancellationReason::ParentCancelled),
        "deadline_exceeded" => Ok(CancellationReason::DeadlineExceeded),
        "shutdown" => Ok(CancellationReason::Shutdown),
        "resource_limit" => Ok(CancellationReason::ResourceLimit),
        _ => Err(OperationError::CorruptState),
    }
}

fn legal_transition(from: OperationState, to: OperationState) -> bool {
    matches!(
        (from, to),
        (OperationState::Queued, OperationState::Running)
            | (OperationState::Queued, OperationState::Failed)
            | (OperationState::Queued, OperationState::Interrupted)
            | (OperationState::Running, OperationState::Cancelling)
            | (OperationState::Running, OperationState::Succeeded)
            | (OperationState::Running, OperationState::Failed)
            | (OperationState::Running, OperationState::Interrupted)
            | (OperationState::Cancelling, OperationState::Cancelled)
            | (OperationState::Cancelling, OperationState::Failed)
            | (OperationState::Cancelling, OperationState::Interrupted)
    )
}

fn verify_sqlite(connection: &Connection) -> Result<(), OperationError> {
    if rusqlite::version_number() < MIN_SQLITE_VERSION_NUMBER {
        return Err(OperationError::UnsupportedSqlite {
            observed: rusqlite::version_number(),
        });
    }
    let compile_options = sqlite_compile_options(connection)?;
    if compile_options
        .iter()
        .any(|option| option == "OMIT_FOREIGN_KEY")
    {
        return Err(OperationError::UnsupportedSqliteCompileOptions);
    }
    Ok(())
}

fn sqlite_compile_options(connection: &Connection) -> Result<Vec<String>, OperationError> {
    connection
        .prepare("PRAGMA compile_options")
        .map_err(map_sqlite_error)?
        .query_map([], |row| row.get(0))
        .map_err(map_sqlite_error)?
        .collect::<Result<_, _>>()
        .map_err(map_sqlite_error)
}

fn map_sqlite_error(error: rusqlite::Error) -> OperationError {
    match &error {
        rusqlite::Error::SqliteFailure(source, _)
            if matches!(
                source.code,
                rusqlite::ffi::ErrorCode::DatabaseBusy | rusqlite::ffi::ErrorCode::DatabaseLocked
            ) =>
        {
            OperationError::Busy
        }
        _ => OperationError::Sqlite(error),
    }
}

fn next_sequence(connection: &Connection) -> Result<i64, OperationError> {
    connection
        .query_row(
            "SELECT COALESCE(MAX(sequence), 0) + 1 FROM operations",
            [],
            |row| row.get(0),
        )
        .map_err(map_sqlite_error)
}

fn next_revision(revision: u64) -> Result<u64, OperationError> {
    revision
        .checked_add(1)
        .ok_or(OperationError::RevisionOverflow)
}

fn unix_time_ms() -> Result<u64, OperationError> {
    let duration = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| OperationError::SystemClockBeforeEpoch)?;
    u64::try_from(duration.as_millis()).map_err(|_| OperationError::TimestampOverflow)
}

fn bool_to_i64(value: bool) -> i64 {
    i64::from(value)
}

fn i64_to_bool(value: i64) -> Result<bool, OperationError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(OperationError::CorruptState),
    }
}

fn u64_to_i64(value: u64) -> Result<i64, OperationError> {
    i64::try_from(value).map_err(|_| OperationError::TimestampOverflow)
}

fn resource_bytes_to_i64(value: u64) -> Result<i64, OperationError> {
    i64::try_from(value).map_err(|_| OperationError::ResourceUsageOverflow)
}

fn optional_u64_to_i64(value: Option<u64>) -> Result<Option<i64>, OperationError> {
    value.map(u64_to_i64).transpose()
}

fn nonnegative_i64_to_u64(value: i64) -> Result<u64, OperationError> {
    u64::try_from(value).map_err(|_| OperationError::CorruptState)
}

fn optional_nonnegative_i64_to_u64(value: Option<i64>) -> Result<Option<u64>, OperationError> {
    value.map(nonnegative_i64_to_u64).transpose()
}

fn nonnegative_i64_to_u32(value: i64) -> Result<u32, OperationError> {
    u32::try_from(value).map_err(|_| OperationError::CorruptState)
}

fn private_lock_file(path: &Path) -> Result<File, OperationError> {
    #[cfg(unix)]
    let file = {
        use nix::{
            fcntl::{OFlag, open},
            sys::stat::Mode,
        };

        let descriptor = open(
            path,
            OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|source| OperationError::LockIo(io::Error::from_raw_os_error(source as i32)))?;
        File::from(descriptor)
    };
    #[cfg(windows)]
    let file = {
        use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt as _};
        use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
        let file = options.open(path).map_err(OperationError::LockIo)?;
        validate_private_windows_lock_file(&file)?;
        apply_private_windows_lock_dacl(path)?;
        verify_private_windows_lock_dacl(path)?;
        file
    };
    #[cfg(unix)]
    validate_private_lock_file(&file)?;
    Ok(file)
}

#[cfg(unix)]
fn validate_private_lock_file(file: &File) -> Result<(), OperationError> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = file.metadata().map_err(OperationError::LockIo)?;
    if !metadata.file_type().is_file()
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(OperationError::InsecureLockFile);
    }
    Ok(())
}

#[cfg(windows)]
fn validate_private_windows_lock_file(file: &File) -> Result<(), OperationError> {
    use std::os::windows::fs::MetadataExt as _;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    let metadata = file.metadata().map_err(OperationError::LockIo)?;
    if !metadata.file_type().is_file()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
    {
        return Err(OperationError::InsecureLockFile);
    }
    Ok(())
}

#[cfg(windows)]
fn apply_private_windows_lock_dacl(path: &Path) -> Result<(), OperationError> {
    use windows_permissions::{
        LocalBox, SecurityDescriptor,
        constants::{SeObjectType, SecurityInformation},
        wrappers::SetNamedSecurityInfo,
    };

    let sid = windows_account_sid()?;
    let descriptor: LocalBox<SecurityDescriptor> = format!("D:P(A;;FA;;;{sid})")
        .parse()
        .map_err(|_| OperationError::WindowsSecurityPolicy)?;
    let dacl = descriptor
        .dacl()
        .ok_or(OperationError::WindowsSecurityPolicy)?;
    SetNamedSecurityInfo(
        path.as_os_str(),
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
        None,
        None,
        Some(dacl),
        None,
    )
    .map_err(OperationError::LockIo)
}

#[cfg(windows)]
fn verify_private_windows_lock_dacl(path: &Path) -> Result<(), OperationError> {
    use windows_permissions::{
        constants::{AccessRights, AceType, SeObjectType, SecurityInformation},
        wrappers::{ConvertSecurityDescriptorToStringSecurityDescriptor, GetNamedSecurityInfo},
    };

    let expected_sid = windows_account_sid()?;
    let descriptor = GetNamedSecurityInfo(
        path.as_os_str(),
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
    )
    .map_err(OperationError::LockIo)?;
    let dacl = descriptor
        .dacl()
        .ok_or(OperationError::WindowsSecurityPolicy)?;
    let sddl =
        ConvertSecurityDescriptorToStringSecurityDescriptor(&descriptor, SecurityInformation::Dacl)
            .map_err(OperationError::LockIo)?;
    if !sddl.to_string_lossy().starts_with("D:P") || dacl.len() != 1 {
        return Err(OperationError::WindowsSecurityPolicy);
    }
    let ace = dacl
        .get_ace(0)
        .ok_or(OperationError::WindowsSecurityPolicy)?;
    let observed_sid = ace
        .sid()
        .ok_or(OperationError::WindowsSecurityPolicy)?
        .to_string();
    if ace.ace_type() != AceType::ACCESS_ALLOWED_ACE_TYPE
        || ace.mask() != AccessRights::FileAllAccess
        || !ace.flags().is_empty()
        || observed_sid != expected_sid
    {
        return Err(OperationError::WindowsSecurityPolicy);
    }
    Ok(())
}

#[cfg(windows)]
fn windows_account_sid() -> Result<String, OperationError> {
    use nt_token::OwnedToken;
    use windows::Win32::Security::TOKEN_QUERY;

    OwnedToken::from_current_process(TOKEN_QUERY)
        .map_err(|_| OperationError::WindowsSecurityPolicy)?
        .user()
        .and_then(|sid| sid.to_string())
        .map_err(|_| OperationError::WindowsSecurityPolicy)
}

/// Typed operation and catalog failures.
#[derive(Debug, thiserror::Error)]
pub enum OperationError {
    /// The operation does not exist.
    #[error("operation was not found")]
    NotFound,
    /// The legacy operation ID already exists.
    #[error("operation already exists")]
    AlreadyExists,
    /// Immutable metadata differed for an existing operation ID.
    #[error("operation submission conflicts with existing metadata")]
    SubmissionConflict,
    /// The client-declared identity used the reserved internal value.
    #[error("operation client identity is invalid")]
    InvalidClientInstanceId,
    /// Submission ownership, detached policy, or timestamps were inconsistent.
    #[error("operation submission metadata is invalid")]
    InvalidSubmission,
    /// Lease renewal was detached, terminal, or requested by another owner.
    #[error("operation lease owner does not match")]
    LeaseOwnerMismatch,
    /// Lease expiry did not advance or could not be represented.
    #[error("operation lease is invalid")]
    InvalidLease,
    /// The transition violates the lifecycle state machine.
    #[error("illegal operation transition from {from:?} to {to:?}")]
    IllegalTransition {
        /// Current state.
        from: OperationState,
        /// Requested next state.
        to: OperationState,
    },
    /// Durable cancellation prevented successful completion.
    #[error("operation cancellation won the completion race")]
    CancellationWon,
    /// An authenticated client attempted to cancel another client's operation.
    #[error("operation cancellation is not authorized")]
    CancellationDenied,
    /// Cancellation arrived after terminal completion or publication cleanup.
    #[error("operation cancellation is too late")]
    CancellationTooLate,
    /// Failed-state error metadata was missing or attached to another state.
    #[error("operation terminal error does not match requested state")]
    InvalidTerminalError,
    /// Progress was inconsistent or moved backward.
    #[error("operation progress is invalid")]
    InvalidProgress,
    /// Operation stage was inconsistent or moved backward.
    #[error("operation stage is invalid")]
    InvalidStage,
    /// A resource measurement cannot be represented by durable storage.
    #[error("operation resource usage is out of range")]
    ResourceUsageOverflow,
    /// A monotonic revision cannot be represented.
    #[error("operation revision overflowed")]
    RevisionOverflow,
    /// A concurrent writer changed the operation revision.
    #[error("operation changed concurrently")]
    ConcurrentUpdate,
    /// SQLite remained busy or locked past the bounded wait.
    #[error("operation journal is busy")]
    Busy,
    /// A bounded diagnostic exceeded its monotonic deadline.
    #[error("operation journal diagnostic timed out")]
    DiagnosticTimedOut,
    /// A queued lifecycle mutation was abandoned before actor execution.
    #[error("operation journal lifecycle mutation timed out")]
    MutationTimedOut,
    /// Repository history cannot be removed while matching work is active.
    #[error("repository has an active operation")]
    RepositoryBusy,
    /// Durable worker ownership could not be established before its monotonic deadline.
    #[error("operation start deadline elapsed")]
    StartDeadlineElapsed,
    /// A committed start could not be returned to a terminal fail-closed state.
    #[error("committed operation start compensation failed")]
    CommittedStartCompensationFailed,
    /// A persistent catalog or SQLite sidecar exceeded its physical storage bound.
    #[error("operation journal exceeds its storage limit")]
    CatalogTooLarge,
    /// A validated operation table exceeded its logical row bound.
    #[error("operation journal exceeds its row limit")]
    CatalogRowLimitExceeded,
    /// Persistent catalog metadata could not be inspected before SQLite open.
    #[error("operation journal file inspection failed")]
    CatalogInspection(#[source] io::Error),
    /// Persisted operation state failed validation.
    #[error("operation journal contains invalid state")]
    CorruptState,
    /// Persisted operation schema failed validation.
    #[error("operation journal schema is corrupt")]
    CorruptSchema,
    /// The SQLite file is not a Rootlight catalog.
    #[error("operation journal belongs to another application")]
    ForeignCatalog,
    /// The recorded migration digest does not match the checked migration.
    #[error("operation journal migration checksum is invalid")]
    MigrationChecksumMismatch,
    /// A prototype schema was not recognized for safe migration.
    #[error("operation journal legacy schema is unsupported")]
    UnsupportedLegacySchema,
    /// The journal was created by a newer incompatible implementation.
    #[error("operation journal schema version {observed} is unsupported")]
    UnsupportedSchemaVersion {
        /// Observed SQLite `user_version`.
        observed: u32,
    },
    /// A cancellation reason added by a future dependency is unsupported.
    #[error("operation cancellation reason is unsupported")]
    UnsupportedCancellationReason,
    /// A required mutex was poisoned by an earlier panic.
    #[error("operation journal lock was poisoned")]
    MutexPoisoned,
    /// The bundled SQLite version is below the supported security baseline.
    #[error("bundled SQLite version {observed} is unsupported")]
    UnsupportedSqlite {
        /// Observed integer SQLite version.
        observed: i32,
    },
    /// SQLite was compiled without a required feature.
    #[error("bundled SQLite compile options are unsupported")]
    UnsupportedSqliteCompileOptions,
    /// SQLite refused a required defensive connection setting.
    #[error("bundled SQLite connection configuration is unsupported")]
    UnsupportedSqliteConfiguration,
    /// Another process currently owns the catalog writer lock.
    #[error("catalog writer is already active")]
    WriterBusy,
    /// The existing lock artifact was linked, foreign-owned, or publicly accessible.
    #[error("catalog writer lock is insecure")]
    InsecureLockFile,
    /// Windows token, reparse-point, or ACL verification failed.
    #[error("catalog writer Windows security policy failed")]
    WindowsSecurityPolicy,
    /// A public error could not be serialized for durable recovery.
    #[error("operation public error serialization failed")]
    SerializePublicError(#[source] serde_json::Error),
    /// A persisted public error failed checked decoding.
    #[error("operation public error is corrupt")]
    DeserializePublicError(#[source] serde_json::Error),
    /// A serialized public error exceeded its durable bound.
    #[error("operation public error exceeds its storage limit")]
    PublicErrorTooLarge,
    /// The system clock is before the Unix epoch.
    #[error("system clock is before the supported epoch")]
    SystemClockBeforeEpoch,
    /// A wall-clock timestamp cannot be represented by SQLite.
    #[error("operation timestamp is out of range")]
    TimestampOverflow,
    /// SQLite operation failed.
    #[error("operation journal storage failed")]
    Sqlite(#[source] rusqlite::Error),
    /// Writer-lock IO failed.
    #[error("catalog writer lock IO failed")]
    LockIo(#[source] io::Error),
}

/// Shared operation journal handle used by daemon and standalone services.
pub type SharedOperationJournal = Arc<OperationJournal>;

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        sync::{Arc, Barrier},
        thread,
    };

    use super::*;
    use rootlight_error::ErrorCode;
    use tempfile::tempdir;

    fn operation(seed: u8) -> OperationId {
        OperationId::from_bytes([seed; 16])
    }

    fn attached_submission(
        operation: OperationId,
        owner: ClientInstanceId,
        deadline: Option<u64>,
        lease: u64,
    ) -> OperationSubmission {
        OperationSubmission::new(
            operation,
            OperationKind::ControlProbe,
            PlanHash::from_bytes([3; 32]),
            owner,
            false,
            deadline,
            Some(lease),
        )
        .expect("submission is valid")
    }

    fn repository_submission(
        operation: OperationId,
        repository: RepositoryId,
        started_unix_ms: u64,
    ) -> OperationSubmission {
        OperationSubmission::new(
            operation,
            OperationKind::RepositoryIndex,
            PlanHash::from_bytes([9; 32]),
            ClientInstanceId::SYSTEM,
            true,
            Some(started_unix_ms + 60_000),
            None,
        )
        .expect("repository submission is valid")
        .with_repository_context(
            RepositoryOperationSubmission::new(
                repository,
                Some(GenerationId::from_bytes([7; 20])),
                started_unix_ms,
                32_768,
                RepositoryOperationMode::Deep,
            )
            .expect("repository context is valid"),
        )
        .expect("repository context attaches")
    }

    fn recovery_submission(
        operation: OperationId,
        repository: RepositoryId,
        started_unix_ms: u64,
    ) -> OperationSubmission {
        OperationSubmission::new(
            operation,
            OperationKind::Recovery,
            PlanHash::from_bytes([10; 32]),
            ClientInstanceId::SYSTEM,
            true,
            None,
            None,
        )
        .expect("recovery submission is valid")
        .with_repository_context(
            RepositoryOperationSubmission::new(
                repository,
                Some(GenerationId::from_bytes([8; 20])),
                started_unix_ms,
                0,
                RepositoryOperationMode::Structural,
            )
            .expect("recovery context is valid"),
        )
        .expect("recovery context attaches")
    }

    fn affected_file_ids(seed: u8) -> RepositoryAffectedFileIds {
        RepositoryAffectedFileIds {
            total: 1,
            samples: vec![FileId::from_bytes([seed; 20])],
            complete: true,
        }
    }

    fn affected_analysis_unit_ids(seed: u8) -> RepositoryAffectedAnalysisUnitIds {
        RepositoryAffectedAnalysisUnitIds {
            total: 1,
            samples: vec![FactId::from_bytes([seed; 20])],
            complete: true,
        }
    }

    fn sample_fact_work() -> RepositoryIncrementalFactWorkEvidence {
        RepositoryIncrementalFactWorkEvidence {
            planned: RepositoryPlannedFactWorkCollection {
                groups: vec![
                    RepositoryPlannedFactWorkGroup {
                        disposition: RepositoryFactWorkDisposition::Rebuild,
                        domain: RepositoryPlannedFactDomain::Body,
                        provider_pass: "lower".to_owned(),
                        cause: RepositoryFactWorkCause::DependencyClosure,
                        fact_count: None,
                        affected_files: affected_file_ids(1),
                        affected_analysis_units: affected_analysis_unit_ids(11),
                    },
                    RepositoryPlannedFactWorkGroup {
                        disposition: RepositoryFactWorkDisposition::Reuse,
                        domain: RepositoryPlannedFactDomain::Syntax,
                        provider_pass: "parse".to_owned(),
                        cause: RepositoryFactWorkCause::CompleteDependencyMatch,
                        fact_count: None,
                        affected_files: affected_file_ids(2),
                        affected_analysis_units: affected_analysis_unit_ids(12),
                    },
                ],
                total_groups: 2,
                complete: true,
            },
            normalized: RepositoryNormalizedFactWorkCollection {
                groups: vec![
                    RepositoryNormalizedFactWorkGroup {
                        disposition: RepositoryFactWorkDisposition::Rebuild,
                        domain: RepositoryNormalizedFactDomain::Entities,
                        provider_pass: "lower".to_owned(),
                        cause: RepositoryFactWorkCause::GenerationBoundLowering,
                        fact_count: Some(11),
                        affected_files: affected_file_ids(1),
                        affected_analysis_units: affected_analysis_unit_ids(11),
                    },
                    RepositoryNormalizedFactWorkGroup {
                        disposition: RepositoryFactWorkDisposition::Reuse,
                        domain: RepositoryNormalizedFactDomain::Files,
                        provider_pass: "parse".to_owned(),
                        cause: RepositoryFactWorkCause::CompleteDependencyMatch,
                        fact_count: Some(7),
                        affected_files: affected_file_ids(2),
                        affected_analysis_units: affected_analysis_unit_ids(12),
                    },
                ],
                total_groups: 2,
                complete: true,
            },
        }
    }

    fn sample_repository_evidence(
        fact_work: Option<RepositoryIncrementalFactWorkEvidence>,
    ) -> RepositoryOperationEvidence {
        RepositoryOperationEvidence {
            build_strategy: RepositoryBuildStrategy::DependencyDirected,
            fallback_reason: None,
            invalidated_units: 1,
            changed_inputs: 1,
            changed_files: 1,
            reused_files: 1,
            rebuilt_files: 1,
            reused_facts: 7,
            rebuilt_facts: 11,
            referenced_bytes: 1_024,
            newly_written_bytes: 2_048,
            reserved_memory_bytes: 4_096,
            owned_memory_bytes: 3_072,
            retained_durable_bytes: 1_536,
            fact_work,
        }
    }

    fn sample_repository_planning() -> RepositoryOperationPlanning {
        RepositoryOperationPlanning {
            build_strategy: RepositoryBuildStrategy::DependencyDirected,
            fallback_reason: None,
            estimated_analysis_units: 2,
            estimated_files: 2,
            estimated_facts: 12,
            estimated_cost_units: 64,
            estimated_durable_bytes: 4_096,
            dependency_keys: RepositoryPlanningDependencyKeys {
                total: 2,
                samples: vec![
                    RepositoryPlanningDependencyKey::FileContent(FileId::from_bytes([1; 20])),
                    RepositoryPlanningDependencyKey::BodySummary(FactId::from_bytes([2; 20])),
                ],
                complete: true,
            },
        }
    }

    fn sample_repository_context(
        evidence: Option<RepositoryOperationEvidence>,
    ) -> RepositoryOperationContext {
        RepositoryOperationContext {
            operation: operation(90),
            repository: RepositoryId::from_bytes([1; 16]),
            parent_generation: Some(GenerationId::from_bytes([2; 20])),
            started_unix_ms: 0x0102_0304_0506_0708,
            estimated_disk_bytes: 0x1112_1314_1516_1718,
            mode: RepositoryOperationMode::Auto,
            root_identity: Some([4; 32]),
            files_examined: 0x2122_2324_2526_2728,
            bytes_examined: 0x3132_3334_3536_3738,
            published_generation: Some(GenerationId::from_bytes([5; 20])),
            evidence,
            planning: None,
        }
    }

    fn insert_generated_operations(connection: &Connection, rows: usize, state: OperationState) {
        let rows = i64::try_from(rows).expect("test row count fits SQLite");
        connection
            .execute(
                "WITH digits(digit) AS (
                    VALUES (0), (1), (2), (3), (4), (5), (6), (7), (8), (9)
                 ),
                 numbered(value) AS (
                    SELECT 1 + ones.digit
                             + 10 * tens.digit
                             + 100 * hundreds.digit
                             + 1000 * thousands.digit
                             + 10000 * ten_thousands.digit
                    FROM digits AS ones
                    CROSS JOIN digits AS tens
                    CROSS JOIN digits AS hundreds
                    CROSS JOIN digits AS thousands
                    CROSS JOIN digits AS ten_thousands
                    ORDER BY 1
                    LIMIT ?1
                 )
                 INSERT INTO operations (
                    operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                    lease_expires_unix_ms, state, stage, cancellation_requested,
                    cancellation_reason, recovery_class, revision, completed, total,
                    error_json, sequence
                 )
                 SELECT CAST(printf('%016x', value) AS BLOB), 'control_probe',
                        zeroblob(32), zeroblob(16), 1, NULL, NULL, ?2, 'accepted',
                        0, NULL,
                        CASE WHEN ?2 = 'interrupted' THEN 'interrupted_by_restart'
                             ELSE 'not_applicable' END,
                        1, 0, 0, NULL, value
                 FROM numbered",
                params![rows, state.as_str()],
            )
            .expect("generated operation rows insert");
    }

    fn generated_operation(value: usize) -> OperationId {
        let encoded = format!("{value:016x}");
        let bytes: [u8; 16] = encoded
            .as_bytes()
            .try_into()
            .expect("fixed-width hex operation ID");
        OperationId::from_bytes(bytes)
    }

    #[test]
    fn recovery_batch_is_atomic_running_and_repository_scoped() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let first_operation = operation(90);
        let second_operation = operation(91);
        let first_repository = RepositoryId::from_bytes([90; 16]);
        let second_repository = RepositoryId::from_bytes([91; 16]);
        let activated = journal
            .start_recovery_batch_before(
                &[
                    recovery_submission(first_operation, first_repository, 90),
                    recovery_submission(second_operation, second_repository, 91),
                ],
                Instant::now() + Duration::from_secs(1),
            )
            .expect("recovery batch activates");

        assert_eq!(activated.len(), 2);
        for (record, cancellation) in &activated {
            assert_eq!(record.kind, OperationKind::Recovery);
            assert_eq!(record.state, OperationState::Running);
            assert_eq!(record.stage, OperationStage::Executing);
            assert_eq!(
                record.progress,
                Progress::new(0, 2).expect("progress is valid")
            );
            assert_eq!(record.revision, 2);
            assert_eq!(cancellation.reason(), None);
        }
        assert_eq!(
            journal
                .repository_operation_context(first_operation)
                .expect("first context loads")
                .repository,
            first_repository
        );
        assert_eq!(
            journal
                .repository_operation_context(second_operation)
                .expect("second context loads")
                .repository,
            second_repository
        );
        assert_eq!(
            journal
                .repository_operation_contexts()
                .expect("complete repository history loads")
                .len(),
            2
        );
        assert!(
            journal
                .repository_index_operation_contexts()
                .expect("startup index contexts load")
                .is_empty()
        );

        let rejected_recovery = operation(92);
        let rejected_control = operation(93);
        let error = journal
            .start_recovery_batch_before(
                &[
                    recovery_submission(rejected_recovery, RepositoryId::from_bytes([92; 16]), 92),
                    OperationSubmission::control_probe(rejected_control),
                ],
                Instant::now() + Duration::from_secs(1),
            )
            .expect_err("mixed-kind recovery batch is rejected");
        assert!(matches!(error, OperationError::InvalidSubmission));
        assert!(matches!(
            journal.status(rejected_recovery),
            Err(OperationError::NotFound)
        ));
        assert!(matches!(
            journal.status(rejected_control),
            Err(OperationError::NotFound)
        ));
    }

    #[test]
    fn recovery_history_is_bounded_per_repository() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let repository = RepositoryId::from_bytes([94; 16]);
        let mut operations = Vec::new();
        for seed in 100..106 {
            let operation = operation(seed);
            operations.push(operation);
            journal
                .start_recovery_batch_before(
                    &[recovery_submission(operation, repository, u64::from(seed))],
                    Instant::now() + Duration::from_secs(1),
                )
                .expect("recovery starts");
            journal
                .update_progress(
                    operation,
                    Progress::new(1, 2).expect("active progress is valid"),
                )
                .expect("active recovery progress completes");
            journal
                .transition(operation, OperationState::Succeeded, None)
                .expect("recovery succeeds");
        }

        let retained = journal
            .repository_operation_contexts()
            .expect("recovery history loads")
            .into_iter()
            .filter(|context| context.repository == repository)
            .collect::<Vec<_>>();
        assert_eq!(retained.len(), MAX_RECOVERY_HISTORY_PER_REPOSITORY);
        assert!(matches!(
            journal.status(operations[0]),
            Err(OperationError::NotFound)
        ));
        assert!(
            journal
                .status(*operations.last().expect("operation exists"))
                .is_ok()
        );
    }

    #[test]
    fn operation_transitions_stage_and_progress_are_monotonic() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        journal.enqueue(operation(1)).expect("operation enqueues");
        let executing = journal
            .start_execution(operation(1))
            .expect("execution starts atomically");
        let progressed = journal
            .update_progress(
                operation(1),
                Progress::new(3, 10).expect("progress is valid"),
            )
            .expect("progress advances");
        assert!(matches!(
            journal.update_progress(
                operation(1),
                Progress::new(3, 0).expect("unknown total shape is valid"),
            ),
            Err(OperationError::InvalidProgress)
        ));
        let succeeded = journal
            .transition(operation(1), OperationState::Succeeded, None)
            .expect("operation succeeds");

        assert_eq!(executing.state, OperationState::Running);
        assert_eq!(executing.stage, OperationStage::Executing);
        assert!(executing.revision < progressed.revision);
        assert!(progressed.revision < succeeded.revision);
        assert!(
            journal
                .update_stage(operation(1), OperationStage::Cleanup)
                .is_err()
        );
        assert!(
            journal
                .update_progress(
                    operation(1),
                    Progress::new(2, 10).expect("progress shape is valid")
                )
                .is_err()
        );
    }

    #[test]
    fn resource_high_water_marks_are_monotonic_and_restart_safe() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let operation = operation(33);
        {
            let journal = OperationJournal::open(&path).expect("journal opens");
            journal.enqueue(operation).expect("operation enqueues");
            journal
                .start_execution(operation)
                .expect("operation starts");

            let first = journal
                .update_resources(operation, 4_096, 2_048)
                .expect("initial resources persist");
            assert_eq!(first.peak_rss_bytes, 4_096);
            assert_eq!(first.written_bytes, 2_048);

            let stale = journal
                .update_resources(operation, 1_024, 1_024)
                .expect("stale resources are idempotent");
            assert_eq!(stale, first);

            let advanced = journal
                .update_resources(operation, 2_048, 8_192)
                .expect("one resource advances");
            assert_eq!(advanced.peak_rss_bytes, 4_096);
            assert_eq!(advanced.written_bytes, 8_192);
            assert!(advanced.revision > first.revision);

            journal
                .transition(operation, OperationState::Succeeded, None)
                .expect("operation succeeds");
            let terminal = journal
                .update_resources(operation, 16_384, 4_096)
                .expect("terminal resources persist");
            assert_eq!(terminal.peak_rss_bytes, 16_384);
            assert_eq!(terminal.written_bytes, 8_192);
            assert!(matches!(
                journal.update_resources(operation, u64::MAX, 8_192),
                Err(OperationError::ResourceUsageOverflow)
            ));
        }

        let reopened = OperationJournal::open(&path).expect("journal reopens");
        let persisted = reopened.status(operation).expect("resources reload");
        assert_eq!(persisted.peak_rss_bytes, 16_384);
        assert_eq!(persisted.written_bytes, 8_192);
        assert_eq!(persisted.state, OperationState::Succeeded);
    }

    #[test]
    fn repository_context_and_observations_are_atomic_retry_safe_and_durable() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let operation = operation(34);
        let repository = RepositoryId::from_bytes([5; 16]);
        let mut submission = repository_submission(operation, repository, 1_000);
        let repository_context = submission
            .repository_context
            .as_mut()
            .expect("repository context is attached");
        repository_context.mode = RepositoryOperationMode::Auto;
        repository_context.root_identity = Some([8; 32]);
        {
            let journal = OperationJournal::open(&path).expect("journal opens");
            let inserted = journal
                .submit(submission)
                .expect("repository operation submits");
            assert!(inserted.inserted);
            assert_eq!(
                journal
                    .repository_operation_context(operation)
                    .expect("repository context loads")
                    .files_examined,
                0
            );
            journal
                .start_execution(operation)
                .expect("repository operation starts");
            let observed = journal
                .update_repository_observation(operation, 12, 4_096)
                .expect("repository observations persist");
            assert_eq!(observed.files_examined, 12);
            assert_eq!(observed.bytes_examined, 4_096);
            assert_eq!(
                journal
                    .update_repository_observation(operation, 3, 1_024)
                    .expect("stale observations are idempotent"),
                observed
            );
        }

        let reopened = OperationJournal::open(&path).expect("journal reopens");
        assert_eq!(
            reopened
                .status(operation)
                .expect("operation survives restart")
                .state,
            OperationState::Interrupted
        );
        let restored = reopened
            .repository_operation_context(operation)
            .expect("repository context survives restart");
        assert_eq!(restored.repository, repository);
        assert_eq!(
            restored.parent_generation,
            Some(GenerationId::from_bytes([7; 20]))
        );
        assert_eq!(restored.started_unix_ms, 1_000);
        assert_eq!(restored.estimated_disk_bytes, 32_768);
        assert_eq!(restored.mode, RepositoryOperationMode::Auto);
        assert_eq!(restored.root_identity, Some([8; 32]));
        assert_eq!(restored.files_examined, 12);
        assert_eq!(restored.bytes_examined, 4_096);
        assert_eq!(
            reopened
                .repository_operation_contexts()
                .expect("retained repository contexts list"),
            vec![restored]
        );
        assert_eq!(
            reopened
                .retry_status(submission)
                .expect("identical retry resolves")
                .state,
            OperationState::Interrupted
        );

        let conflicting =
            repository_submission(operation, RepositoryId::from_bytes([6; 16]), 1_000);
        assert!(matches!(
            reopened.retry_status(conflicting),
            Err(OperationError::SubmissionConflict)
        ));
        reopened
            .quick_check()
            .expect("repository metadata validates");
    }

    #[test]
    fn recovery_observations_are_monotonic_and_survive_restart() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let operation = operation(35);
        let repository = RepositoryId::from_bytes([35; 16]);
        {
            let journal = OperationJournal::open(&path).expect("journal opens");
            journal
                .submit(recovery_submission(operation, repository, 1_000))
                .expect("recovery operation submits");
            journal
                .start_execution(operation)
                .expect("recovery operation starts");
            let observed = journal
                .update_repository_observation(operation, 7, 8_192)
                .expect("recovery observations persist");
            assert_eq!(observed.files_examined, 7);
            assert_eq!(observed.bytes_examined, 8_192);
            assert_eq!(
                journal
                    .update_repository_observation(operation, 3, 4_096)
                    .expect("stale recovery observations are idempotent"),
                observed
            );
        }

        let reopened = OperationJournal::open(&path).expect("journal reopens");
        let restored = reopened
            .repository_operation_context(operation)
            .expect("recovery context survives restart");
        assert_eq!(restored.repository, repository);
        assert_eq!(restored.files_examined, 7);
        assert_eq!(restored.bytes_examined, 8_192);
        reopened
            .quick_check()
            .expect("recovery observations validate");
    }

    #[test]
    fn repository_context_versions_one_through_six_keep_golden_bytes() {
        let mut version_one = sample_repository_context(None);
        version_one.root_identity = None;
        version_one.published_generation = None;
        let mut version_two = version_one.clone();
        version_two.root_identity = Some([4; 32]);
        let mut version_three = version_two.clone();
        version_three.published_generation = Some(GenerationId::from_bytes([5; 20]));
        let version_five = sample_repository_context(Some(RepositoryOperationEvidence {
            build_strategy: RepositoryBuildStrategy::DependencyDirected,
            fallback_reason: None,
            invalidated_units: 1,
            changed_inputs: 2,
            changed_files: 3,
            reused_files: 4,
            rebuilt_files: 5,
            reused_facts: 6,
            rebuilt_facts: 7,
            referenced_bytes: 8,
            newly_written_bytes: 9,
            reserved_memory_bytes: 10,
            owned_memory_bytes: 11,
            retained_durable_bytes: 12,
            fact_work: None,
        }));
        let version_six =
            sample_repository_context(Some(sample_repository_evidence(Some(sample_fact_work()))));

        let version_one = encode_repository_operation_context(&version_one).expect("v1 encodes");
        let version_two = encode_repository_operation_context(&version_two).expect("v2 encodes");
        let version_three =
            encode_repository_operation_context(&version_three).expect("v3 encodes");
        let version_five = encode_repository_operation_context(&version_five).expect("v5 encodes");
        let version_six = encode_repository_operation_context(&version_six).expect("v6 encodes");
        let mut version_four =
            version_five[..VERSION_FOUR_REPOSITORY_OPERATION_CONTEXT_BYTES].to_vec();
        version_four[0] = 4;

        for (encoded, expected_bytes, expected_digest) in [
            (
                &version_one,
                LEGACY_REPOSITORY_OPERATION_CONTEXT_BYTES,
                "36438364555f3339d9c7151aaeb55bcd3c3eea7a2026e4789ee26147909b8b4b",
            ),
            (
                &version_two,
                VERSION_TWO_REPOSITORY_OPERATION_CONTEXT_BYTES,
                "5965f6dbbbd7139275b919497e029158e988ef3cbd353c0bcd99163440dab1ee",
            ),
            (
                &version_three,
                VERSION_THREE_REPOSITORY_OPERATION_CONTEXT_BYTES,
                "f82bb4fdbdb18e1396abd170ac5e9739ca0e12278500e0e3927210f3d9f9f9c9",
            ),
            (
                &version_four,
                VERSION_FOUR_REPOSITORY_OPERATION_CONTEXT_BYTES,
                "cc00e573c2ffbc3bc6f8fc0d9cbe7d478df5807e3a2923db2fdd62b86fe87c1f",
            ),
            (
                &version_five,
                REPOSITORY_OPERATION_CONTEXT_BYTES,
                "fa60b8b7472e006f6ad459c53cce69b40d85ec7e030391295a833b14db995d98",
            ),
            (
                &version_six,
                551,
                "4b8e3a641f2d3f3ed5f8049c7df4c6e9a3b25e4031224eefb255b895d94fba56",
            ),
        ] {
            assert_eq!(encoded.len(), expected_bytes);
            let digest = Sha256::digest(encoded);
            let observed_digest = digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            assert_eq!(observed_digest, expected_digest);
            let decoded = decode_repository_operation_context(operation(90), encoded)
                .expect("golden repository context decodes");
            assert_eq!(
                decoded
                    .evidence
                    .as_ref()
                    .is_some_and(|evidence| evidence.fact_work.is_some()),
                encoded.first() == Some(&VERSION_SIX_REPOSITORY_OPERATION_CONTEXT_VERSION)
            );
        }

        let decoded_version_five =
            decode_repository_operation_context(operation(90), &version_five)
                .expect("v5 context decodes");
        assert_eq!(
            encode_repository_operation_context(&decoded_version_five)
                .expect("decoded v5 context re-encodes"),
            version_five
        );
        assert_eq!(
            version_six.first(),
            Some(&VERSION_SIX_REPOSITORY_OPERATION_CONTEXT_VERSION)
        );
        let decoded_version_six = decode_repository_operation_context(operation(90), &version_six)
            .expect("v6 context decodes");
        assert_eq!(
            encode_repository_operation_context(&decoded_version_six)
                .expect("decoded v6 context re-encodes"),
            version_six
        );
    }

    #[test]
    fn repository_planning_sidecar_is_bounded_canonical_and_roundtrips() {
        let planning = sample_repository_planning();
        let mut context = sample_repository_context(Some(sample_repository_evidence(None)));
        let version_five =
            encode_repository_operation_context(&context).expect("v5 context encodes");
        context.planning = Some(planning.clone());
        assert_eq!(
            encode_repository_operation_context(&context)
                .expect("planning does not alter frozen context bytes"),
            version_five
        );

        let encoded =
            encode_repository_operation_planning(&planning).expect("planning sidecar encodes");
        assert!(encoded.len() <= MAX_REPOSITORY_OPERATION_PLANNING_BYTES);
        assert_eq!(encoded[0], REPOSITORY_OPERATION_PLANNING_VERSION);
        assert_eq!(
            decode_repository_operation_planning(&encoded).expect("planning sidecar decodes"),
            planning
        );

        let mut noncanonical = sample_repository_planning();
        noncanonical.dependency_keys.samples.reverse();
        assert!(matches!(
            encode_repository_operation_planning(&noncanonical),
            Err(OperationError::CorruptState)
        ));

        let mut incomplete = sample_repository_planning();
        incomplete.dependency_keys.total = 3;
        incomplete.dependency_keys.complete = false;
        let encoded =
            encode_repository_operation_planning(&incomplete).expect("bounded sample encodes");
        assert_eq!(
            decode_repository_operation_planning(&encoded)
                .expect("bounded planning sample decodes"),
            incomplete
        );

        let mut oversized = sample_repository_planning();
        oversized.dependency_keys.samples = (0_u8..=32)
            .map(|seed| {
                RepositoryPlanningDependencyKey::FileContent(FileId::from_bytes([seed; 20]))
            })
            .collect();
        oversized.dependency_keys.total = 33;
        assert!(matches!(
            encode_repository_operation_planning(&oversized),
            Err(OperationError::CorruptState)
        ));
    }

    #[test]
    fn repository_planning_dependency_key_tags_are_frozen() {
        let file = FileId::from_bytes([7; 20]);
        let fact = FactId::from_bytes([8; 20]);
        let keys = vec![
            RepositoryPlanningDependencyKey::FileContent(file),
            RepositoryPlanningDependencyKey::FilePath(file),
            RepositoryPlanningDependencyKey::FileParserRoute(file),
            RepositoryPlanningDependencyKey::PublicSurface(fact),
            RepositoryPlanningDependencyKey::BodySummary(fact),
            RepositoryPlanningDependencyKey::ImportSet(fact),
            RepositoryPlanningDependencyKey::BuildTarget(fact),
            RepositoryPlanningDependencyKey::CompilerOptions(fact),
            RepositoryPlanningDependencyKey::DependencyVersion(fact),
            RepositoryPlanningDependencyKey::GrammarVersion(fact),
            RepositoryPlanningDependencyKey::AdapterVersion(fact),
            RepositoryPlanningDependencyKey::ResolverVersion,
            RepositoryPlanningDependencyKey::ConfigurationRevision,
            RepositoryPlanningDependencyKey::SearchRevision,
            RepositoryPlanningDependencyKey::DerivedPlan(fact),
        ];
        assert_eq!(
            keys.iter()
                .copied()
                .map(|key| key.tag())
                .collect::<Vec<_>>(),
            [1, 2, 15].into_iter().chain(3_u8..=14).collect::<Vec<_>>()
        );

        let mut planning = sample_repository_planning();
        planning.dependency_keys.total = 15;
        planning.dependency_keys.samples = keys;
        let encoded =
            encode_repository_operation_planning(&planning).expect("all key variants encode");
        assert_eq!(
            decode_repository_operation_planning(&encoded).expect("all key variants decode"),
            planning
        );
    }

    #[test]
    fn repository_planning_is_running_visible_revisioned_and_restart_durable() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let operation = operation(93);
        let repository = RepositoryId::from_bytes([8; 16]);
        let planning = sample_repository_planning();
        let visible_revision;
        {
            let journal = OperationJournal::open(&path).expect("journal opens");
            journal
                .submit(repository_submission(operation, repository, 4_000))
                .expect("repository operation submits");
            let running = journal
                .start_execution(operation)
                .expect("repository operation starts");
            let planned = journal
                .record_repository_planning(operation, planning.clone())
                .expect("running planning persists");
            visible_revision = journal
                .status(operation)
                .expect("running status remains visible")
                .revision;
            assert!(visible_revision > running.revision);
            assert_eq!(planned.planning, Some(planning.clone()));
            assert_eq!(
                journal
                    .repository_operation_context(operation)
                    .expect("running context reloads")
                    .planning,
                Some(planning.clone())
            );

            let retried = journal
                .record_repository_planning(operation, planning.clone())
                .expect("matching planning retry is idempotent");
            assert_eq!(retried.planning, Some(planning.clone()));
            assert_eq!(
                journal
                    .status(operation)
                    .expect("idempotent retry leaves status readable")
                    .revision,
                visible_revision
            );

            let mut conflicting = planning.clone();
            conflicting.estimated_cost_units += 1;
            assert!(matches!(
                journal.record_repository_planning(operation, conflicting),
                Err(OperationError::SubmissionConflict)
            ));
        }

        let reopened = OperationJournal::open(&path).expect("journal reopens");
        assert_eq!(
            reopened.status(operation).expect("operation reloads").state,
            OperationState::Interrupted
        );
        assert_eq!(
            reopened
                .repository_operation_context(operation)
                .expect("planning survives restart")
                .planning,
            Some(planning)
        );
        assert!(
            reopened
                .status(operation)
                .expect("recovered status reloads")
                .revision
                > visible_revision
        );
        reopened
            .quick_check()
            .expect("planning sidecar remains valid after restart");
    }

    #[test]
    fn repository_planning_bounds_terminal_evidence() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let operation = operation(94);
        journal
            .submit(repository_submission(
                operation,
                RepositoryId::from_bytes([9; 16]),
                4_000,
            ))
            .expect("repository operation submits");
        journal
            .start_execution(operation)
            .expect("repository operation starts");
        let mut planning = sample_repository_planning();
        planning.estimated_facts = 10;
        journal
            .record_repository_planning(operation, planning)
            .expect("planning persists");
        journal
            .transition(operation, OperationState::Succeeded, None)
            .expect("repository operation succeeds");

        assert!(matches!(
            journal.record_repository_evidence(
                operation,
                sample_repository_evidence(Some(sample_fact_work()))
            ),
            Err(OperationError::CorruptState)
        ));
    }

    #[test]
    fn repository_fact_work_tags_are_frozen() {
        assert_eq!(
            [
                RepositoryFactWorkDisposition::Rebuild.tag(),
                RepositoryFactWorkDisposition::Reuse.tag(),
            ],
            [1, 2]
        );
        assert_eq!(
            [
                RepositoryFactWorkCause::InitialGeneration.tag(),
                RepositoryFactWorkCause::DependencyClosure.tag(),
                RepositoryFactWorkCause::CompleteDependencyMatch.tag(),
                RepositoryFactWorkCause::ConservativeFallback.tag(),
                RepositoryFactWorkCause::GenerationBoundLowering.tag(),
                RepositoryFactWorkCause::Resolution.tag(),
                RepositoryFactWorkCause::UserRequestedCleanRebuild.tag(),
            ],
            [1, 2, 3, 4, 5, 6, 7]
        );
        assert_eq!(RepositoryBuildStrategy::CleanRebuild.tag(), 5);
        for tag in 1..=4 {
            RepositoryBuildStrategy::from_v6_tag(tag)
                .expect("pre-clean strategy remains valid in v6");
        }
        assert!(matches!(
            RepositoryBuildStrategy::from_v6_tag(5),
            Err(OperationError::CorruptState)
        ));
        for tag in 1..=6 {
            RepositoryFactWorkCause::from_v6_tag(tag).expect("pre-clean cause remains valid in v6");
        }
        assert!(matches!(
            RepositoryFactWorkCause::from_v6_tag(7),
            Err(OperationError::CorruptState)
        ));
        assert_eq!(
            [
                RepositoryPlannedFactDomain::Syntax.tag(),
                RepositoryPlannedFactDomain::PublicSurface.tag(),
                RepositoryPlannedFactDomain::Body.tag(),
                RepositoryPlannedFactDomain::Resolution.tag(),
                RepositoryPlannedFactDomain::Search.tag(),
                RepositoryPlannedFactDomain::DerivedGraph.tag(),
                RepositoryPlannedFactDomain::Tests.tag(),
                RepositoryPlannedFactDomain::Services.tag(),
                RepositoryPlannedFactDomain::History.tag(),
            ],
            [1, 2, 3, 4, 5, 6, 7, 8, 9]
        );
        assert_eq!(
            [
                RepositoryNormalizedFactDomain::Files.tag(),
                RepositoryNormalizedFactDomain::Entities.tag(),
                RepositoryNormalizedFactDomain::Occurrences.tag(),
                RepositoryNormalizedFactDomain::Relations.tag(),
                RepositoryNormalizedFactDomain::Provenance.tag(),
                RepositoryNormalizedFactDomain::SourceMappings.tag(),
                RepositoryNormalizedFactDomain::Diagnostics.tag(),
                RepositoryNormalizedFactDomain::Extensions.tag(),
            ],
            [1, 2, 3, 4, 5, 6, 7, 8]
        );
    }

    #[test]
    fn grouped_repository_evidence_roundtrips_and_survives_restart() {
        let fact_work = sample_fact_work();
        let evidence = sample_repository_evidence(Some(fact_work));
        let context = sample_repository_context(Some(evidence.clone()));
        let encoded = encode_repository_operation_context(&context).expect("v6 context encodes");
        let v5_context = sample_repository_context(Some(sample_repository_evidence(None)));
        let v5_encoded =
            encode_repository_operation_context(&v5_context).expect("v5 context encodes");
        assert_eq!(encoded[0], VERSION_SIX_REPOSITORY_OPERATION_CONTEXT_VERSION);
        assert_eq!(
            &encoded[1..REPOSITORY_OPERATION_CONTEXT_BYTES],
            &v5_encoded[1..REPOSITORY_OPERATION_CONTEXT_BYTES]
        );
        assert_eq!(
            decode_repository_operation_context(context.operation, &encoded)
                .expect("v6 context decodes"),
            context
        );

        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let operation = operation(91);
        let repository = RepositoryId::from_bytes([6; 16]);
        {
            let journal = OperationJournal::open(&path).expect("journal opens");
            journal
                .submit(repository_submission(operation, repository, 4_000))
                .expect("repository operation submits");
            journal
                .start_execution(operation)
                .expect("repository operation starts");
            journal
                .transition(operation, OperationState::Succeeded, None)
                .expect("repository operation succeeds");
            let recorded = journal
                .record_repository_evidence(operation, evidence.clone())
                .expect("grouped evidence persists");
            assert_eq!(recorded.evidence, Some(evidence.clone()));
        }

        let reopened = OperationJournal::open(&path).expect("journal reopens");
        let restored = reopened
            .repository_operation_context(operation)
            .expect("grouped evidence survives restart");
        assert_eq!(restored.evidence, Some(evidence));
        reopened
            .quick_check()
            .expect("v6 repository metadata validates");
    }

    #[test]
    fn clean_rebuild_evidence_uses_v7_and_survives_restart() {
        let mut fact_work = sample_fact_work();
        fact_work.planned.groups.truncate(1);
        fact_work.planned.groups[0].cause = RepositoryFactWorkCause::UserRequestedCleanRebuild;
        fact_work.planned.total_groups = 1;
        fact_work.normalized.groups.truncate(1);
        fact_work.normalized.total_groups = 1;
        let mut evidence = sample_repository_evidence(Some(fact_work));
        evidence.build_strategy = RepositoryBuildStrategy::CleanRebuild;
        evidence.reused_files = 0;
        evidence.reused_facts = 0;
        let context = sample_repository_context(Some(evidence.clone()));

        let encoded =
            encode_repository_operation_context(&context).expect("clean rebuild context encodes");
        assert_eq!(encoded[0], REPOSITORY_OPERATION_CONTEXT_VERSION);
        assert_eq!(encoded[125], 5);
        assert_eq!(encoded.len(), 399);
        let observed_digest = Sha256::digest(&encoded)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(
            observed_digest,
            "352bbf79b5a1309bbb3882b952e3fd08dcda509e31a41a594d65edbbaac7fa06"
        );
        assert_eq!(
            decode_repository_operation_context(context.operation, &encoded)
                .expect("clean rebuild context decodes"),
            context
        );

        let mut without_fact_work = evidence.clone();
        without_fact_work.fact_work = None;
        let without_fact_work = sample_repository_context(Some(without_fact_work));
        assert!(matches!(
            encode_repository_operation_context(&without_fact_work),
            Err(OperationError::CorruptState)
        ));

        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let operation = operation(92);
        let repository = RepositoryId::from_bytes([7; 16]);
        {
            let journal = OperationJournal::open(&path).expect("journal opens");
            journal
                .submit(repository_submission(operation, repository, 4_000))
                .expect("clean rebuild operation submits");
            journal
                .start_execution(operation)
                .expect("clean rebuild operation starts");
            journal
                .transition(operation, OperationState::Succeeded, None)
                .expect("clean rebuild operation succeeds");
            journal
                .record_repository_evidence(operation, evidence.clone())
                .expect("v7 evidence persists");
        }
        let reopened = OperationJournal::open(&path).expect("journal reopens");
        assert_eq!(
            reopened
                .repository_operation_context(operation)
                .expect("v7 evidence survives restart")
                .evidence,
            Some(evidence)
        );
        reopened
            .quick_check()
            .expect("v7 repository metadata validates");
    }

    #[test]
    fn v7_clean_rebuild_context_rejects_v6_and_corrupt_tags() {
        let mut fact_work = sample_fact_work();
        fact_work.planned.groups.truncate(1);
        fact_work.planned.groups[0].cause = RepositoryFactWorkCause::UserRequestedCleanRebuild;
        fact_work.planned.total_groups = 1;
        fact_work.normalized.groups.truncate(1);
        fact_work.normalized.total_groups = 1;
        let mut evidence = sample_repository_evidence(Some(fact_work));
        evidence.build_strategy = RepositoryBuildStrategy::CleanRebuild;
        evidence.reused_files = 0;
        evidence.reused_facts = 0;
        let context = sample_repository_context(Some(evidence));
        let encoded =
            encode_repository_operation_context(&context).expect("v7 clean context encodes");

        let mut corruptions = Vec::new();
        let mut corrupted = encoded.clone();
        corrupted.truncate(REPOSITORY_OPERATION_CONTEXT_BYTES);
        corruptions.push(corrupted);

        let mut corrupted = encoded.clone();
        corrupted[0] = VERSION_SIX_REPOSITORY_OPERATION_CONTEXT_VERSION;
        corruptions.push(corrupted);

        let mut corrupted = encoded.clone();
        corrupted[126] = RepositoryFallbackReason::MissingDependencyDeclaration.tag();
        corruptions.push(corrupted);

        let mut corrupted = encoded.clone();
        corrupted[151..159].copy_from_slice(&1_u64.to_be_bytes());
        corruptions.push(corrupted);

        let mut corrupted = encoded.clone();
        corrupted[167..175].copy_from_slice(&1_u64.to_be_bytes());
        corruptions.push(corrupted);

        let mut corrupted = encoded.clone();
        corrupted[125] = RepositoryBuildStrategy::DependencyDirected.tag();
        corruptions.push(corrupted);

        let mut corrupted = encoded.clone();
        corrupted[125] = 6;
        corruptions.push(corrupted);

        let mut corrupted = encoded.clone();
        corrupted[REPOSITORY_OPERATION_CONTEXT_BYTES + 23] =
            RepositoryFactWorkCause::Resolution.tag();
        corruptions.push(corrupted);

        let mut corrupted = encoded;
        corrupted[REPOSITORY_OPERATION_CONTEXT_BYTES + 23] = 8;
        corruptions.push(corrupted);

        for corrupted in corruptions {
            assert!(matches!(
                decode_repository_operation_context(context.operation, &corrupted),
                Err(OperationError::CorruptState)
            ));
        }
    }

    #[test]
    fn grouped_repository_evidence_rejects_noncanonical_wire_values() {
        let context =
            sample_repository_context(Some(sample_repository_evidence(Some(sample_fact_work()))));
        let encoded = encode_repository_operation_context(&context).expect("v6 context encodes");
        let suffix = &encoded[REPOSITORY_OPERATION_CONTEXT_BYTES..];
        assert_eq!(suffix[3], 2);
        assert_eq!(&suffix[5..10], b"lower");
        assert_eq!(&suffix[11..16], b"parse");
        assert_eq!(suffix[24], 2);
        assert_eq!(suffix[26], RepositoryFactWorkDisposition::Rebuild.tag());

        let mut corruptions = Vec::new();

        let mut corrupted = encoded.clone();
        corrupted[REPOSITORY_OPERATION_CONTEXT_BYTES] = 2;
        corruptions.push(corrupted);

        let mut corrupted = encoded.clone();
        corrupted[REPOSITORY_OPERATION_CONTEXT_BYTES + 1..REPOSITORY_OPERATION_CONTEXT_BYTES + 3]
            .copy_from_slice(&0_u16.to_be_bytes());
        corruptions.push(corrupted);

        let mut corrupted = encoded.clone();
        corrupted.truncate(corrupted.len() - 1);
        corruptions.push(corrupted);

        let mut corrupted = encoded.clone();
        corrupted.push(0);
        corruptions.push(corrupted);

        let mut corrupted = encoded.clone();
        corrupted.resize(
            REPOSITORY_OPERATION_CONTEXT_BYTES + MAX_REPOSITORY_OPERATION_FACT_WORK_BYTES + 1,
            0,
        );
        corruptions.push(corrupted);

        let mut corrupted = encoded.clone();
        corrupted[REPOSITORY_OPERATION_CONTEXT_BYTES + 11..REPOSITORY_OPERATION_CONTEXT_BYTES + 16]
            .copy_from_slice(b"lower");
        corruptions.push(corrupted);

        let mut corrupted = encoded.clone();
        corrupted[REPOSITORY_OPERATION_CONTEXT_BYTES + 28] = 1;
        corrupted[REPOSITORY_OPERATION_CONTEXT_BYTES + 184] = 1;
        corruptions.push(corrupted);

        for strategy in [1, 3, 4, 5] {
            let mut corrupted = encoded.clone();
            corrupted[125] = strategy;
            corruptions.push(corrupted);
        }
        let mut corrupted = encoded.clone();
        corrupted[126] = RepositoryFallbackReason::MissingDependencyDeclaration.tag();
        corruptions.push(corrupted);

        for (offset, value) in [(26, 9), (27, 10), (28, 16), (29, 9), (30, 0x80)] {
            let mut corrupted = encoded.clone();
            corrupted[REPOSITORY_OPERATION_CONTEXT_BYTES + offset] = value;
            corruptions.push(corrupted);
        }
        let mut corrupted = encoded.clone();
        corrupted[REPOSITORY_OPERATION_CONTEXT_BYTES + 29] =
            RepositoryFactWorkCause::UserRequestedCleanRebuild.tag();
        corruptions.push(corrupted);

        let mut corrupted = encoded.clone();
        corrupted[REPOSITORY_OPERATION_CONTEXT_BYTES + 31..REPOSITORY_OPERATION_CONTEXT_BYTES + 39]
            .copy_from_slice(&1_u64.to_be_bytes());
        corruptions.push(corrupted);

        let mut corrupted = encoded.clone();
        corrupted[REPOSITORY_OPERATION_CONTEXT_BYTES + 48] = 0;
        corruptions.push(corrupted);

        let mut corrupted = encoded.clone();
        corrupted[REPOSITORY_OPERATION_CONTEXT_BYTES + 16..REPOSITORY_OPERATION_CONTEXT_BYTES + 24]
            .copy_from_slice(&3_u64.to_be_bytes());
        corruptions.push(corrupted);

        let mut corrupted = encoded;
        let first_group = corrupted
            [REPOSITORY_OPERATION_CONTEXT_BYTES + 26..REPOSITORY_OPERATION_CONTEXT_BYTES + 99]
            .to_vec();
        let second_group = corrupted
            [REPOSITORY_OPERATION_CONTEXT_BYTES + 99..REPOSITORY_OPERATION_CONTEXT_BYTES + 172]
            .to_vec();
        corrupted[REPOSITORY_OPERATION_CONTEXT_BYTES + 26..REPOSITORY_OPERATION_CONTEXT_BYTES + 99]
            .copy_from_slice(&second_group);
        corrupted
            [REPOSITORY_OPERATION_CONTEXT_BYTES + 99..REPOSITORY_OPERATION_CONTEXT_BYTES + 172]
            .copy_from_slice(&first_group);
        corruptions.push(corrupted);

        for corrupted in corruptions {
            assert!(matches!(
                decode_repository_operation_context(context.operation, &corrupted),
                Err(OperationError::CorruptState)
            ));
        }
    }

    #[test]
    fn grouped_repository_evidence_rejects_invalid_models() {
        let evidence = sample_repository_evidence(Some(sample_fact_work()));
        let fact_work = evidence
            .fact_work
            .as_ref()
            .expect("sample grouped evidence exists");
        validate_repository_operation_fact_work(&evidence, fact_work)
            .expect("sample grouped evidence is valid");

        let mut invalid = fact_work.clone();
        invalid.planned.groups[0].provider_pass = "path/shaped".to_owned();
        assert!(matches!(
            validate_repository_operation_fact_work(&evidence, &invalid),
            Err(OperationError::CorruptState)
        ));

        let mut invalid = fact_work.clone();
        invalid.planned.groups[0].provider_pass =
            "x".repeat(MAX_REPOSITORY_FACT_WORK_PROVIDER_PASS_BYTES + 1);
        assert!(matches!(
            validate_repository_operation_fact_work(&evidence, &invalid),
            Err(OperationError::CorruptState)
        ));

        let mut invalid = fact_work.clone();
        invalid.planned.groups.swap(0, 1);
        assert!(matches!(
            validate_repository_operation_fact_work(&evidence, &invalid),
            Err(OperationError::CorruptState)
        ));

        let mut invalid = fact_work.clone();
        invalid.planned.groups[0].affected_analysis_units.samples =
            (1..=5).map(|seed| FactId::from_bytes([seed; 20])).collect();
        invalid.planned.groups[0].affected_analysis_units.total = 5;
        invalid.planned.groups[0].affected_analysis_units.complete = true;
        assert!(matches!(
            validate_repository_operation_fact_work(&evidence, &invalid),
            Err(OperationError::CorruptState)
        ));

        let mut invalid = fact_work.clone();
        invalid.planned.groups[0].fact_count = Some(1);
        assert!(matches!(
            validate_repository_operation_fact_work(&evidence, &invalid),
            Err(OperationError::CorruptState)
        ));

        let mut invalid = fact_work.clone();
        invalid.normalized.groups[0].fact_count = None;
        assert!(matches!(
            validate_repository_operation_fact_work(&evidence, &invalid),
            Err(OperationError::CorruptState)
        ));

        let mut invalid = fact_work.clone();
        invalid.normalized.groups[0].fact_count = Some(12);
        assert!(matches!(
            validate_repository_operation_fact_work(&evidence, &invalid),
            Err(OperationError::CorruptState)
        ));

        let mut invalid = fact_work.clone();
        invalid.planned.groups[0].cause = RepositoryFactWorkCause::Resolution;
        assert!(matches!(
            validate_repository_operation_fact_work(&evidence, &invalid),
            Err(OperationError::CorruptState)
        ));

        let mut invalid = fact_work.clone();
        invalid.planned.groups[0].affected_files.samples =
            vec![FileId::from_bytes([1; 20]), FileId::from_bytes([1; 20])];
        invalid.planned.groups[0].affected_files.total = 2;
        assert!(matches!(
            validate_repository_operation_fact_work(&evidence, &invalid),
            Err(OperationError::CorruptState)
        ));

        let mut invalid = fact_work.clone();
        invalid.planned.complete = false;
        assert!(matches!(
            validate_repository_operation_fact_work(&evidence, &invalid),
            Err(OperationError::CorruptState)
        ));

        let mut invalid = fact_work.clone();
        invalid.planned.groups = vec![invalid.planned.groups[0].clone(); 33];
        invalid.planned.total_groups = 33;
        assert!(matches!(
            validate_repository_operation_fact_work(&evidence, &invalid),
            Err(OperationError::CorruptState)
        ));

        let mut invalid = fact_work.clone();
        invalid.planned.groups = (0..17)
            .map(|index| {
                let mut group = fact_work.planned.groups[0].clone();
                group.provider_pass = format!("pass{index:02}");
                group
            })
            .collect();
        invalid.planned.total_groups = 17;
        assert!(matches!(
            validate_repository_operation_fact_work(&evidence, &invalid),
            Err(OperationError::CorruptState)
        ));

        let mut incomplete = fact_work.clone();
        incomplete.normalized.total_groups = 3;
        incomplete.normalized.complete = false;
        validate_repository_operation_fact_work(&evidence, &incomplete)
            .expect("bounded normalized sums may be below aggregates");

        let mut overflow = fact_work.clone();
        overflow.normalized.groups[0].fact_count = Some(u64::MAX);
        let mut additional_group = overflow.normalized.groups[0].clone();
        additional_group.provider_pass = "lower2".to_owned();
        additional_group.fact_count = Some(1);
        overflow.normalized.groups.insert(1, additional_group);
        overflow.normalized.total_groups = 3;
        assert!(matches!(
            validate_repository_operation_fact_work(&evidence, &overflow),
            Err(OperationError::CorruptState)
        ));

        let mut initial_evidence = evidence.clone();
        initial_evidence.build_strategy = RepositoryBuildStrategy::Initial;
        initial_evidence.reused_facts = 0;
        let mut initial = fact_work.clone();
        initial.planned.groups.truncate(1);
        initial.planned.groups[0].cause = RepositoryFactWorkCause::InitialGeneration;
        initial.planned.total_groups = 1;
        initial.normalized.groups.truncate(1);
        initial.normalized.total_groups = 1;
        validate_repository_operation_fact_work(&initial_evidence, &initial)
            .expect("initial grouped evidence is valid");

        let mut conservative_evidence = initial_evidence.clone();
        conservative_evidence.build_strategy =
            RepositoryBuildStrategy::ConservativeRepositoryRebuild;
        conservative_evidence.fallback_reason =
            Some(RepositoryFallbackReason::MissingDependencyDeclaration);
        let mut conservative = initial;
        conservative.planned.groups[0].cause = RepositoryFactWorkCause::ConservativeFallback;
        validate_repository_operation_fact_work(&conservative_evidence, &conservative)
            .expect("conservative grouped evidence is valid");

        let mut clean_evidence = initial_evidence;
        clean_evidence.build_strategy = RepositoryBuildStrategy::CleanRebuild;
        clean_evidence.reused_files = 0;
        let mut clean = conservative.clone();
        clean.planned.groups[0].cause = RepositoryFactWorkCause::UserRequestedCleanRebuild;
        validate_repository_operation_fact_work(&clean_evidence, &clean)
            .expect("clean rebuild grouped evidence is valid");

        let mut retained_evidence = conservative_evidence;
        retained_evidence.build_strategy = RepositoryBuildStrategy::RetainedGeneration;
        retained_evidence.fallback_reason = None;
        assert!(matches!(
            validate_repository_operation_fact_work(&retained_evidence, &conservative),
            Err(OperationError::CorruptState)
        ));
    }

    #[test]
    fn published_generation_projection_survives_restart_independently() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let operation = operation(35);
        let generation = GenerationId::from_bytes([9; 20]);
        let evidence = RepositoryOperationEvidence {
            build_strategy: RepositoryBuildStrategy::DependencyDirected,
            fallback_reason: None,
            invalidated_units: 3,
            changed_inputs: 2,
            changed_files: 2,
            reused_files: 11,
            rebuilt_files: 2,
            reused_facts: 0,
            rebuilt_facts: 73,
            referenced_bytes: 4_096,
            newly_written_bytes: 8_192,
            reserved_memory_bytes: 16_384,
            owned_memory_bytes: 12_288,
            retained_durable_bytes: 6_144,
            fact_work: None,
        };
        {
            let journal = OperationJournal::open(&path).expect("journal opens");
            journal
                .submit(repository_submission(
                    operation,
                    RepositoryId::from_bytes([10; 16]),
                    2_000,
                ))
                .expect("repository operation submits");
            journal
                .start_execution(operation)
                .expect("repository operation starts");
            assert!(matches!(
                journal.record_repository_publication(operation, generation),
                Err(OperationError::IllegalTransition { .. })
            ));
            journal
                .transition(operation, OperationState::Succeeded, None)
                .expect("repository operation succeeds");
            let recorded = journal
                .record_repository_publication(operation, generation)
                .expect("published generation persists");
            assert_eq!(recorded.published_generation, Some(generation));
            assert_eq!(
                journal
                    .record_repository_publication(operation, generation)
                    .expect("matching publication is idempotent"),
                recorded
            );
            assert!(matches!(
                journal
                    .record_repository_publication(operation, GenerationId::from_bytes([11; 20])),
                Err(OperationError::SubmissionConflict)
            ));
            let recorded = journal
                .record_repository_evidence(operation, evidence.clone())
                .expect("repository evidence persists");
            assert_eq!(recorded.evidence, Some(evidence.clone()));
            assert_eq!(
                journal
                    .record_repository_evidence(operation, evidence.clone())
                    .expect("matching evidence is idempotent"),
                recorded
            );
            assert!(matches!(
                journal.record_repository_evidence(
                    operation,
                    RepositoryOperationEvidence {
                        rebuilt_facts: 74,
                        ..evidence.clone()
                    }
                ),
                Err(OperationError::SubmissionConflict)
            ));
        }

        let reopened = OperationJournal::open(&path).expect("journal reopens");
        let restored = reopened
            .repository_operation_context(operation)
            .expect("published generation projection reloads");
        assert_eq!(restored.published_generation, Some(generation));
        assert_eq!(restored.evidence, Some(evidence));
        assert_eq!(
            reopened.status(operation).expect("operation reloads").state,
            OperationState::Succeeded
        );
        reopened
            .quick_check()
            .expect("published repository metadata validates");
    }

    #[test]
    fn repository_context_orphans_from_rollback_pruning_are_reconciled() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let retained_operation = operation(0xab);
        let pruned_operation = operation(37);
        {
            let journal = OperationJournal::open(&path).expect("journal opens");
            for current in [retained_operation, pruned_operation] {
                journal
                    .submit(repository_submission(
                        current,
                        RepositoryId::from_bytes([current.as_bytes()[0]; 16]),
                        2_000,
                    ))
                    .expect("repository operation submits");
            }
        }

        let rollback = Connection::open(&path).expect("rollback catalog opens");
        rollback
            .execute(
                "DELETE FROM operations WHERE operation = ?1",
                [pruned_operation.as_bytes().as_slice()],
            )
            .expect("rollback binary prunes the operation without its unknown sidecar");
        let orphan_count = rollback
            .query_row(
                "SELECT count(*) FROM application_meta
                 WHERE key = ?1 || lower(hex(?2))",
                params![
                    REPOSITORY_OPERATION_META_PREFIX,
                    pruned_operation.as_bytes().as_slice(),
                ],
                |row| row.get::<_, i64>(0),
            )
            .expect("orphaned sidecar count reads");
        assert_eq!(orphan_count, 1);
        // A noncanonical key that decodes to a live ID is still an orphan.
        rollback
            .execute(
                "INSERT INTO application_meta(key, value)
             SELECT ?1 || hex(?2), value FROM application_meta
             WHERE key = ?1 || lower(hex(?2))",
                params![
                    REPOSITORY_OPERATION_META_PREFIX,
                    retained_operation.as_bytes().as_slice()
                ],
            )
            .expect("legacy sidecar with uppercase identity inserts");
        drop(rollback);

        let upgraded = OperationJournal::open(&path).expect("upgraded catalog reconciles");
        let aliases: i64 = upgraded
            .lock_connection()
            .expect("catalog lock")
            .query_row(
                "SELECT count(*) FROM application_meta WHERE key = ?1 || hex(?2)",
                params![
                    REPOSITORY_OPERATION_META_PREFIX,
                    retained_operation.as_bytes().as_slice()
                ],
                |row| row.get(0),
            )
            .expect("uppercase alias count reads");
        assert_eq!(aliases, 0);
        let retained = upgraded
            .repository_operation_context(retained_operation)
            .expect("retained context survives");
        assert_eq!(
            retained.repository,
            RepositoryId::from_bytes([retained_operation.as_bytes()[0]; 16])
        );
        assert_eq!(retained.started_unix_ms, 2_000);
        assert!(matches!(
            upgraded.repository_operation_context(pruned_operation),
            Err(OperationError::NotFound)
        ));
        upgraded
            .quick_check()
            .expect("reconciled catalog remains valid");
    }

    #[test]
    fn start_deadline_rolls_back_or_interrupts_every_commit_boundary() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let before_commit = operation(70);
        let after_commit = operation(71);
        journal.enqueue(before_commit).expect("operation enqueues");
        journal.enqueue(after_commit).expect("operation enqueues");

        let checks = Cell::new(0_u32);
        let before_commit_result = journal.start_execution_with(
            before_commit,
            || {
                let check = checks.get();
                checks.set(check + 1);
                check == 0
            },
            || Ok(()),
            |recovery, reason| journal.interrupt_started(before_commit, recovery, reason),
        );
        assert!(matches!(
            before_commit_result,
            Err(OperationError::StartDeadlineElapsed)
        ));
        assert_eq!(
            journal.status(before_commit).expect("status loads").state,
            OperationState::Queued
        );

        let checks = Cell::new(0_u32);
        let after_commit_result = journal.start_execution_with(
            after_commit,
            || {
                let check = checks.get();
                checks.set(check + 1);
                check < 3
            },
            || Ok(()),
            |recovery, reason| journal.interrupt_started(after_commit, recovery, reason),
        );
        assert!(matches!(
            after_commit_result,
            Err(OperationError::StartDeadlineElapsed)
        ));
        let interrupted = journal.status(after_commit).expect("status loads");
        assert_eq!(interrupted.state, OperationState::Interrupted);
        assert_eq!(interrupted.recovery_class, RecoveryClass::DeadlineElapsed);
    }

    #[test]
    fn cancellation_precedes_an_elapsed_start_deadline() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let operation = operation(72);
        journal.enqueue(operation).expect("operation enqueues");
        journal
            .request_cancellation(
                operation,
                CancellationAuthority::Internal(InternalCancellationAuthority::ClientDisconnect),
            )
            .expect("cancellation wins");

        assert!(matches!(
            journal.start_execution_with(
                operation,
                || false,
                || Ok(()),
                |recovery, reason| journal.interrupt_started(operation, recovery, reason),
            ),
            Err(OperationError::CancellationWon)
        ));
        assert_eq!(
            journal.status(operation).expect("status loads").state,
            OperationState::Cancelled
        );
    }

    #[test]
    fn post_commit_record_materialization_fault_is_compensated() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let operation = operation(73);
        journal.enqueue(operation).expect("operation enqueues");

        let result = journal.start_execution_with(
            operation,
            || true,
            || Err(OperationError::CorruptState),
            |recovery, reason| journal.interrupt_started(operation, recovery, reason),
        );

        assert!(matches!(result, Err(OperationError::CorruptState)));
        assert_eq!(
            journal.status(operation).expect("status loads").state,
            OperationState::Interrupted
        );
    }

    #[test]
    fn failed_committed_start_compensation_has_a_fatal_signal() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let operation = operation(74);
        journal.enqueue(operation).expect("operation enqueues");

        let result = journal.start_execution_with(
            operation,
            || true,
            || Err(OperationError::CorruptState),
            |_recovery, _reason| Err(OperationError::Busy),
        );

        assert!(matches!(
            result,
            Err(OperationError::CommittedStartCompensationFailed)
        ));
        assert_eq!(
            journal.status(operation).expect("status loads").state,
            OperationState::Running
        );
        journal
            .interrupt_unacknowledged_start(operation)
            .expect("test cleanup interrupts the committed start");
    }

    #[test]
    fn cancellation_committed_after_start_wins_deadline_compensation() {
        let journal = Arc::new(OperationJournal::open_in_memory().expect("journal opens"));
        let operation = operation(75);
        journal.enqueue(operation).expect("operation enqueues");
        let committed = Arc::new(Barrier::new(2));
        let cancellation_complete = Arc::new(Barrier::new(2));
        let start_journal = Arc::clone(&journal);
        let start_committed = Arc::clone(&committed);
        let start_cancellation_complete = Arc::clone(&cancellation_complete);
        let start = thread::spawn(move || {
            let checks = Cell::new(0_u32);
            let compensation_journal = Arc::clone(&start_journal);
            start_journal.start_execution_with(
                operation,
                || {
                    let check = checks.get();
                    checks.set(check + 1);
                    check < 3
                },
                || {
                    start_committed.wait();
                    start_cancellation_complete.wait();
                    Ok(())
                },
                move |recovery, reason| {
                    compensation_journal.interrupt_started(operation, recovery, reason)
                },
            )
        });

        committed.wait();
        journal
            .request_cancellation(
                operation,
                CancellationAuthority::Internal(InternalCancellationAuthority::ClientDisconnect),
            )
            .expect("cancellation commits in the post-commit gap");
        cancellation_complete.wait();

        assert!(matches!(
            start.join().expect("start thread joins"),
            Err(OperationError::CancellationWon)
        ));
        let cancelled = journal.status(operation).expect("status loads");
        assert_eq!(cancelled.state, OperationState::Cancelled);
        assert!(cancelled.cancellation_requested);
        assert_eq!(
            cancelled.cancellation_reason,
            Some(CancellationReason::ClientRequest)
        );
        assert_eq!(cancelled.recovery_class, RecoveryClass::NotApplicable);
    }

    #[test]
    fn post_commit_compensation_cannot_remove_an_unsignalled_cancellation() {
        let journal = Arc::new(OperationJournal::open_in_memory().expect("journal opens"));
        let operation = operation(76);
        let worker_token = journal.enqueue(operation).expect("operation enqueues");
        journal
            .start_execution(operation)
            .expect("operation starts");
        let cancellation_committed = Arc::new(Barrier::new(2));
        let release_signal = Arc::new(Barrier::new(2));
        let cancellation_journal = Arc::clone(&journal);
        let cancellation_entered = Arc::clone(&cancellation_committed);
        let cancellation_release = Arc::clone(&release_signal);
        let cancellation = thread::spawn(move || {
            cancellation_journal.request_cancellation_with(
                operation,
                CancellationAuthority::Internal(InternalCancellationAuthority::ClientDisconnect),
                || {
                    cancellation_entered.wait();
                    cancellation_release.wait();
                },
            )
        });

        cancellation_committed.wait();
        let compensation_committed = Arc::new(Barrier::new(2));
        let compensation_journal = Arc::clone(&journal);
        let compensation_entered = Arc::clone(&compensation_committed);
        let compensation = thread::spawn(move || {
            compensation_journal.interrupt_started_with(
                operation,
                RecoveryClass::InterruptedByRestart,
                CancellationReason::Shutdown,
                || {
                    compensation_entered.wait();
                },
            )
        });
        compensation_committed.wait();
        release_signal.wait();

        let outcome = cancellation
            .join()
            .expect("cancellation thread joins")
            .expect("durable cancellation returns its outcome");
        let compensated = compensation
            .join()
            .expect("compensation thread joins")
            .expect("committed start compensation completes");
        assert!(outcome.accepted());
        assert_eq!(
            worker_token.reason(),
            Some(CancellationReason::ClientRequest)
        );
        assert_eq!(compensated.state, OperationState::Cancelled);
        assert!(compensated.cancellation_requested);
        assert_eq!(
            compensated.cancellation_reason,
            Some(CancellationReason::ClientRequest)
        );
        assert_eq!(compensated.recovery_class, RecoveryClass::NotApplicable);
    }

    #[test]
    fn revision_guarded_failure_is_atomic_and_cancellation_safe() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let queued_operation = operation(77);
        let queued = journal
            .submit(OperationSubmission::control_probe(queued_operation))
            .expect("queued operation submits")
            .operation;
        let queued_error = PublicError::builder(ErrorCode::Busy, "queued admission failed")
            .operation(queued_operation)
            .build()
            .expect("queued error builds");

        let failed = journal
            .fail_if_revision(queued_operation, queued.revision, &queued_error)
            .expect("unchanged queued operation fails");
        assert_eq!(failed.state, OperationState::Failed);
        assert_eq!(failed.stage, OperationStage::Accepted);
        assert_eq!(failed.revision, queued.revision + 1);
        assert_eq!(failed.error.as_ref(), Some(&queued_error));

        let running_operation = operation(78);
        journal
            .submit(OperationSubmission::control_probe(running_operation))
            .expect("running operation submits");
        let running = journal
            .start_execution(running_operation)
            .expect("running operation starts");
        let running_error = PublicError::builder(ErrorCode::Busy, "running admission failed")
            .operation(running_operation)
            .build()
            .expect("running error builds");

        let failed = journal
            .fail_if_revision(running_operation, running.revision, &running_error)
            .expect("unchanged running operation fails");
        assert_eq!(failed.state, OperationState::Failed);
        assert_eq!(failed.stage, OperationStage::Cleanup);
        assert_eq!(failed.revision, running.revision + 1);
        assert_eq!(failed.error.as_ref(), Some(&running_error));

        let cancelled_operation = operation(79);
        journal
            .submit(OperationSubmission::control_probe(cancelled_operation))
            .expect("cancelled operation submits");
        let stale_running = journal
            .start_execution(cancelled_operation)
            .expect("cancelled operation starts");
        journal
            .request_cancellation(
                cancelled_operation,
                CancellationAuthority::Internal(InternalCancellationAuthority::Shutdown),
            )
            .expect("shutdown cancellation commits first");
        let cancelled_error = PublicError::builder(ErrorCode::Busy, "cancelled admission failed")
            .operation(cancelled_operation)
            .build()
            .expect("cancelled error builds");

        assert!(matches!(
            journal.fail_if_revision(
                cancelled_operation,
                stale_running.revision,
                &cancelled_error,
            ),
            Err(OperationError::CancellationWon)
        ));
        let cancelling = journal
            .status(cancelled_operation)
            .expect("cancelling operation loads");
        assert_eq!(cancelling.state, OperationState::Cancelling);
        assert_eq!(
            cancelling.cancellation_reason,
            Some(CancellationReason::Shutdown)
        );
        assert_eq!(cancelling.error, None);
    }

    #[test]
    fn lifecycle_transition_matrix_matches_the_closed_model() {
        let states = [
            OperationState::Queued,
            OperationState::Running,
            OperationState::Cancelling,
            OperationState::Succeeded,
            OperationState::Failed,
            OperationState::Cancelled,
            OperationState::Interrupted,
        ];
        let expected = [
            (OperationState::Queued, OperationState::Running),
            (OperationState::Queued, OperationState::Failed),
            (OperationState::Queued, OperationState::Interrupted),
            (OperationState::Running, OperationState::Cancelling),
            (OperationState::Running, OperationState::Succeeded),
            (OperationState::Running, OperationState::Failed),
            (OperationState::Running, OperationState::Interrupted),
            (OperationState::Cancelling, OperationState::Cancelled),
            (OperationState::Cancelling, OperationState::Failed),
            (OperationState::Cancelling, OperationState::Interrupted),
        ];

        for from in states {
            for to in states {
                assert_eq!(
                    legal_transition(from, to),
                    expected.contains(&(from, to)),
                    "unexpected lifecycle edge {from:?} -> {to:?}"
                );
            }
        }
    }

    #[test]
    fn terminal_states_are_absorbing_and_revision_stable() {
        let terminal_states = [
            OperationState::Succeeded,
            OperationState::Failed,
            OperationState::Cancelled,
            OperationState::Interrupted,
        ];

        for (index, terminal) in terminal_states.into_iter().enumerate() {
            let seed = u8::try_from(index + 40).expect("fixture seed fits u8");
            let journal = OperationJournal::open_in_memory().expect("journal opens");
            journal
                .enqueue(operation(seed))
                .expect("operation enqueues");
            let before = match terminal {
                OperationState::Succeeded => {
                    journal
                        .start_execution(operation(seed))
                        .expect("operation starts");
                    journal
                        .transition(operation(seed), terminal, None)
                        .expect("operation succeeds")
                }
                OperationState::Failed => {
                    let error = PublicError::builder(ErrorCode::Internal, "operation failed")
                        .operation(operation(seed))
                        .build()
                        .expect("public error builds");
                    journal
                        .transition(operation(seed), terminal, Some(&error))
                        .expect("operation fails")
                }
                OperationState::Cancelled => {
                    journal
                        .request_cancellation(
                            operation(seed),
                            CancellationAuthority::Internal(
                                InternalCancellationAuthority::ClientDisconnect,
                            ),
                        )
                        .expect("queued cancellation wins")
                        .operation
                }
                OperationState::Interrupted => journal
                    .interrupt_deadline(operation(seed))
                    .expect("operation is interrupted"),
                OperationState::Queued | OperationState::Running | OperationState::Cancelling => {
                    unreachable!("terminal fixture set is closed")
                }
            };

            let repeated_cancel = journal.request_cancellation(
                operation(seed),
                CancellationAuthority::Internal(InternalCancellationAuthority::Shutdown),
            );
            if terminal == OperationState::Cancelled {
                let repeated_cancel = repeated_cancel.expect("cancel replay is idempotent");
                assert_eq!(
                    repeated_cancel.disposition,
                    CancellationDisposition::Replayed
                );
                assert_eq!(repeated_cancel.operation, before);
            } else {
                assert!(matches!(
                    repeated_cancel,
                    Err(OperationError::CancellationTooLate)
                ));
            }
            assert_eq!(
                journal
                    .status(operation(seed))
                    .expect("terminal status loads"),
                before
            );
            for next in terminal_states {
                let result = journal.transition(operation(seed), next, None);
                if terminal == OperationState::Interrupted && next == OperationState::Succeeded {
                    assert_eq!(result.expect("late success observes interruption"), before);
                } else if terminal == OperationState::Cancelled && next == OperationState::Succeeded
                {
                    assert!(matches!(result, Err(OperationError::CancellationWon)));
                } else {
                    assert!(
                        matches!(
                            result,
                            Err(OperationError::IllegalTransition { .. })
                                | Err(OperationError::InvalidTerminalError)
                        ),
                        "terminal edge {terminal:?} -> {next:?} unexpectedly changed state"
                    );
                }
                assert_eq!(
                    journal
                        .status(operation(seed))
                        .expect("terminal status loads"),
                    before
                );
            }
        }
    }

    #[test]
    fn concurrent_cancellation_has_one_durable_winner() {
        let journal = Arc::new(OperationJournal::open_in_memory().expect("journal opens"));
        journal.enqueue(operation(44)).expect("operation enqueues");
        journal
            .start_execution(operation(44))
            .expect("operation starts");
        let barrier = Arc::new(Barrier::new(3));
        let mut workers = Vec::new();
        for authority in [
            CancellationAuthority::Internal(InternalCancellationAuthority::ClientDisconnect),
            CancellationAuthority::Internal(InternalCancellationAuthority::Shutdown),
        ] {
            let journal = Arc::clone(&journal);
            let barrier = Arc::clone(&barrier);
            workers.push(thread::spawn(move || {
                barrier.wait();
                journal.request_cancellation(operation(44), authority)
            }));
        }
        barrier.wait();
        let outcomes = workers
            .into_iter()
            .map(|worker| worker.join().expect("cancellation worker joins"))
            .collect::<Vec<_>>();

        let accepted = outcomes
            .iter()
            .filter(|outcome| matches!(outcome, Ok(value) if value.accepted()))
            .count();
        assert_eq!(accepted, 1);
        assert!(outcomes.iter().all(|outcome| matches!(
            outcome,
            Ok(CancellationOutcome { .. }) | Err(OperationError::ConcurrentUpdate)
        )));

        let observed = journal.status(operation(44)).expect("status loads");
        assert_eq!(observed.state, OperationState::Cancelling);
        assert!(observed.cancellation_requested);
        assert_eq!(observed.revision, 3);
        assert!(matches!(
            observed.cancellation_reason,
            Some(CancellationReason::ClientRequest | CancellationReason::Shutdown)
        ));
        assert!(matches!(
            journal.transition(operation(44), OperationState::Succeeded, None),
            Err(OperationError::CancellationWon)
        ));
    }

    #[test]
    fn durable_cancellation_signal_is_visible_to_publication_completion() {
        let journal = Arc::new(OperationJournal::open_in_memory().expect("journal opens"));
        let operation = operation(51);
        journal
            .submit(
                OperationSubmission::new(
                    operation,
                    OperationKind::RepositoryIndex,
                    PlanHash::from_bytes([51; 32]),
                    ClientInstanceId::new([51; 16]).expect("client identity is valid"),
                    true,
                    None,
                    None,
                )
                .expect("submission is valid"),
            )
            .expect("operation submits");
        journal
            .start_execution(operation)
            .expect("operation starts");
        let (committed_tx, committed_rx) = std::sync::mpsc::sync_channel(0);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
        journal
            .install_cancellation_signal_hook(committed_tx, release_rx)
            .expect("cancellation hook installs");
        let cancellation_journal = Arc::clone(&journal);
        let cancellation = thread::spawn(move || {
            cancellation_journal.request_cancellation(
                operation,
                CancellationAuthority::Internal(InternalCancellationAuthority::ClientDisconnect),
            )
        });
        committed_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("durable cancellation commits before signalling");
        assert!(matches!(
            journal.connection.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ));

        let publication_barrier = Arc::new(Barrier::new(2));
        let publication_journal = Arc::clone(&journal);
        let publication_worker_barrier = Arc::clone(&publication_barrier);
        let (publication_tx, publication_rx) = std::sync::mpsc::sync_channel(1);
        let publication = thread::spawn(move || {
            publication_worker_barrier.wait();
            let result = publication_journal.complete_repository_publication(operation);
            publication_tx
                .send(result)
                .expect("publication result is observed");
        });
        publication_barrier.wait();

        release_tx
            .send(())
            .expect("cancellation signalling resumes");
        let cancellation = cancellation
            .join()
            .expect("cancellation worker joins")
            .expect("cancellation commits and signals");
        assert!(matches!(
            cancellation.operation.state,
            OperationState::Cancelling | OperationState::Cancelled
        ));
        assert!(matches!(
            publication_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("publication completion returns"),
            Err(OperationError::CancellationWon)
        ));
        publication.join().expect("publication worker joins");
        let terminal = journal.status(operation).expect("terminal state loads");
        assert_eq!(terminal.state, OperationState::Cancelled);
        assert_eq!(terminal.stage, OperationStage::Cleanup);
    }

    #[test]
    fn repository_index_cleanup_closes_cancellation_admission() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let operation = operation(45);
        let submission = OperationSubmission::new(
            operation,
            OperationKind::RepositoryIndex,
            PlanHash::from_bytes([4; 32]),
            ClientInstanceId::new([5; 16]).expect("client identity is valid"),
            true,
            None,
            None,
        )
        .expect("submission is valid");
        journal.submit(submission).expect("operation submits");
        journal
            .start_execution(operation)
            .expect("operation starts");
        journal
            .update_stage(operation, OperationStage::Cleanup)
            .expect("publication is authorized");

        assert!(matches!(
            journal.request_cancellation(
                operation,
                CancellationAuthority::Internal(InternalCancellationAuthority::ClientDisconnect),
            ),
            Err(OperationError::CancellationTooLate)
        ));
        let outcome = journal
            .status(operation)
            .expect("late state remains readable");
        assert_eq!(outcome.state, OperationState::Running);
        assert_eq!(outcome.stage, OperationStage::Cleanup);
        assert!(!outcome.cancellation_requested);
        assert!(
            journal
                .transition(operation, OperationState::Succeeded, None)
                .is_ok()
        );
    }

    #[test]
    fn authorized_publication_reconciles_only_with_external_commit_proof() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let operation = operation(77);
        {
            let journal = OperationJournal::open(&path).expect("journal opens");
            journal
                .submit(
                    OperationSubmission::new(
                        operation,
                        OperationKind::RepositoryIndex,
                        PlanHash::from_bytes([77; 32]),
                        ClientInstanceId::new([77; 16]).expect("client identity is valid"),
                        true,
                        None,
                        None,
                    )
                    .expect("submission is valid"),
                )
                .expect("operation submits");
            journal
                .start_execution(operation)
                .expect("operation starts");
            journal
                .update_progress(operation, Progress::new(5, 6).expect("progress is valid"))
                .expect("publication progress advances");
            let authorized = journal
                .authorize_repository_publication(operation)
                .expect("publication is authorized");
            assert_eq!(authorized.state, OperationState::Running);
            assert_eq!(authorized.stage, OperationStage::Cleanup);
            assert_eq!(
                authorized.progress,
                Progress::new(5, 6).expect("progress is valid")
            );
            assert_eq!(
                journal
                    .interrupt_deadline(operation)
                    .expect("late deadline cannot preempt authorized publication"),
                authorized
            );
            assert!(matches!(
                journal.request_cancellation(
                    operation,
                    CancellationAuthority::Internal(
                        InternalCancellationAuthority::ClientDisconnect,
                    ),
                ),
                Err(OperationError::CancellationTooLate)
            ));
        }

        let journal = OperationJournal::open(&path).expect("journal reopens");
        let recovered = journal.status(operation).expect("recovered state loads");
        assert_eq!(recovered.state, OperationState::Interrupted);
        assert_eq!(recovered.stage, OperationStage::Cleanup);
        assert_eq!(
            recovered.recovery_class,
            RecoveryClass::InterruptedByRestart
        );

        let reconciled = journal
            .reconcile_committed_repository_publication(operation)
            .expect("validated external marker reconciles publication");
        assert_eq!(reconciled.state, OperationState::Succeeded);
        assert_eq!(reconciled.stage, OperationStage::Cleanup);
        assert_eq!(reconciled.recovery_class, RecoveryClass::NotApplicable);
        assert_eq!(
            reconciled.progress,
            Progress::new(6, 6).expect("completed progress is valid")
        );
        assert_eq!(
            journal
                .reconcile_committed_repository_publication(operation)
                .expect("reconciliation replay is idempotent"),
            reconciled
        );
    }

    #[test]
    fn live_authorized_publication_accepts_external_commit_proof() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let operation = operation(78);
        journal
            .submit(
                OperationSubmission::new(
                    operation,
                    OperationKind::RepositoryIndex,
                    PlanHash::from_bytes([78; 32]),
                    ClientInstanceId::new([78; 16]).expect("client identity is valid"),
                    true,
                    None,
                    None,
                )
                .expect("submission is valid"),
            )
            .expect("operation submits");
        journal
            .start_execution(operation)
            .expect("operation starts");
        journal
            .update_progress(operation, Progress::new(5, 6).expect("progress is valid"))
            .expect("publication progress advances");
        let authorized = journal
            .authorize_repository_publication(operation)
            .expect("publication is authorized");
        assert_eq!(authorized.state, OperationState::Running);
        assert_eq!(authorized.stage, OperationStage::Cleanup);

        let reconciled = journal
            .reconcile_committed_repository_publication(operation)
            .expect("validated external marker resolves a live finalization ambiguity");

        assert_eq!(reconciled.state, OperationState::Succeeded);
        assert_eq!(reconciled.stage, OperationStage::Cleanup);
        assert_eq!(
            reconciled.progress,
            Progress::new(6, 6).expect("completed progress is valid")
        );
    }

    #[test]
    fn authorized_publication_completion_preserves_progress_total() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let operation = operation(76);
        journal
            .submit(
                OperationSubmission::new(
                    operation,
                    OperationKind::RepositoryIndex,
                    PlanHash::from_bytes([76; 32]),
                    ClientInstanceId::new([76; 16]).expect("client identity is valid"),
                    true,
                    None,
                    None,
                )
                .expect("submission is valid"),
            )
            .expect("operation submits");
        journal
            .start_execution(operation)
            .expect("operation starts");
        journal
            .update_progress(operation, Progress::new(5, 6).expect("progress is valid"))
            .expect("publication progress advances");
        journal
            .authorize_repository_publication(operation)
            .expect("publication is authorized");

        let completed = journal
            .finish_authorized_repository_publication(operation)
            .expect("authorized publication completes");

        assert_eq!(completed.state, OperationState::Succeeded);
        assert_eq!(completed.stage, OperationStage::Cleanup);
        assert_eq!(
            completed.progress,
            Progress::new(6, 6).expect("completed progress is valid")
        );
    }

    #[test]
    fn interrupted_unprepared_work_cannot_be_reconciled_as_published() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let operation = operation(78);
        {
            let journal = OperationJournal::open(&path).expect("journal opens");
            journal
                .submit(
                    OperationSubmission::new(
                        operation,
                        OperationKind::RepositoryIndex,
                        PlanHash::from_bytes([78; 32]),
                        ClientInstanceId::new([78; 16]).expect("client identity is valid"),
                        true,
                        None,
                        None,
                    )
                    .expect("submission is valid"),
                )
                .expect("operation submits");
            journal
                .start_execution(operation)
                .expect("operation starts");
        }

        let journal = OperationJournal::open(&path).expect("journal reopens");
        let interrupted = journal.status(operation).expect("recovered state loads");
        assert_eq!(interrupted.state, OperationState::Interrupted);
        assert_eq!(interrupted.stage, OperationStage::Executing);
        assert!(matches!(
            journal.reconcile_committed_repository_publication(operation),
            Err(OperationError::InvalidStage)
        ));
    }

    #[test]
    fn unrelated_cleanup_work_remains_cancellable() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let operation = operation(46);
        journal.enqueue(operation).expect("operation enqueues");
        journal
            .start_execution(operation)
            .expect("operation starts");
        journal
            .update_stage(operation, OperationStage::Cleanup)
            .expect("operation enters cleanup");

        let outcome = journal
            .request_cancellation(
                operation,
                CancellationAuthority::Internal(InternalCancellationAuthority::Shutdown),
            )
            .expect("control work cancellation succeeds");

        assert!(outcome.accepted());
        assert_eq!(outcome.operation.state, OperationState::Cancelling);
        assert!(outcome.operation.cancellation_requested);
    }

    #[test]
    fn publication_completion_respects_serialized_deadline_winner() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let owner = ClientInstanceId::new([47; 16]).expect("client identity is valid");
        let deadline_unix_ms = unix_time_ms()
            .expect("wall clock reads")
            .checked_add(60_000)
            .expect("deadline is representable");

        let expired = operation(47);
        journal
            .submit(
                OperationSubmission::new(
                    expired,
                    OperationKind::RepositoryIndex,
                    PlanHash::from_bytes([47; 32]),
                    owner,
                    true,
                    Some(deadline_unix_ms),
                    None,
                )
                .expect("submission is valid"),
            )
            .expect("operation submits");
        journal.start_execution(expired).expect("operation starts");
        journal
            .interrupt_deadline(expired)
            .expect("deadline winner persists");
        assert!(matches!(
            journal.complete_repository_publication(expired),
            Err(OperationError::CancellationWon)
        ));
        let terminal = journal.status(expired).expect("deadline state persists");
        assert_eq!(terminal.state, OperationState::Interrupted);
        assert_eq!(terminal.recovery_class, RecoveryClass::DeadlineElapsed);

        let authorized = operation(48);
        journal
            .submit(
                OperationSubmission::new(
                    authorized,
                    OperationKind::RepositoryIndex,
                    PlanHash::from_bytes([48; 32]),
                    owner,
                    true,
                    Some(deadline_unix_ms),
                    None,
                )
                .expect("submission is valid"),
            )
            .expect("operation submits");
        journal
            .start_execution(authorized)
            .expect("operation starts");
        journal
            .update_progress(authorized, Progress::new(5, 6).expect("progress is valid"))
            .expect("publication progress advances");
        let publication = journal
            .complete_repository_publication(authorized)
            .expect("publication wins before deadline");
        assert_eq!(publication.stage, OperationStage::Cleanup);
        assert_eq!(publication.state, OperationState::Succeeded);
        assert_eq!(
            publication.progress,
            Progress::new(6, 6).expect("completed progress is valid")
        );
        assert_eq!(
            journal
                .interrupt_deadline(authorized)
                .expect("late deadline delivery is idempotent"),
            publication
        );
        assert!(matches!(
            journal.request_cancellation(
                authorized,
                CancellationAuthority::Internal(InternalCancellationAuthority::ClientDisconnect),
            ),
            Err(OperationError::CancellationTooLate)
        ));
    }

    #[test]
    fn expired_activation_terminalizes_without_starting_work() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let owner = ClientInstanceId::new([49; 16]).expect("client identity is valid");
        let deadline_unix_ms = unix_time_ms()
            .expect("wall clock reads")
            .checked_add(60_000)
            .expect("deadline is representable");
        let operation = operation(49);
        journal
            .submit(
                OperationSubmission::new(
                    operation,
                    OperationKind::RepositoryIndex,
                    PlanHash::from_bytes([49; 32]),
                    owner,
                    true,
                    Some(deadline_unix_ms),
                    None,
                )
                .expect("submission is valid"),
            )
            .expect("operation submits");

        assert!(matches!(
            journal.start_execution_before(
                operation,
                Instant::now()
                    .checked_sub(Duration::from_millis(1))
                    .expect("test instant subtracts"),
            ),
            Err(OperationError::StartDeadlineElapsed)
        ));
        journal
            .interrupt_deadline(operation)
            .expect("elapsed start is terminalized");
        let terminal = journal.status(operation).expect("deadline state persists");
        assert_eq!(terminal.state, OperationState::Interrupted);
        assert_eq!(terminal.stage, OperationStage::Accepted);
        assert_eq!(terminal.recovery_class, RecoveryClass::DeadlineElapsed);
    }

    #[test]
    fn publication_after_prior_interruption_reports_cancellation() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let operation = operation(50);
        journal
            .submit(
                OperationSubmission::new(
                    operation,
                    OperationKind::RepositoryIndex,
                    PlanHash::from_bytes([50; 32]),
                    ClientInstanceId::new([50; 16]).expect("client identity is valid"),
                    true,
                    None,
                    None,
                )
                .expect("submission is valid"),
            )
            .expect("operation submits");
        journal
            .start_execution(operation)
            .expect("operation starts");
        journal
            .interrupt_deadline(operation)
            .expect("deadline interruption persists first");

        assert!(matches!(
            journal.complete_repository_publication(operation),
            Err(OperationError::CancellationWon)
        ));
        assert_eq!(
            journal
                .status(operation)
                .expect("terminal state loads")
                .state,
            OperationState::Interrupted
        );
    }

    #[test]
    fn idempotent_submission_reuses_identical_detached_work_across_clients() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let first = OperationSubmission::new(
            operation(2),
            OperationKind::ControlProbe,
            PlanHash::from_bytes([3; 32]),
            ClientInstanceId::new([1; 16]).expect("client identity is valid"),
            true,
            None,
            None,
        )
        .expect("submission is valid");
        let submitted = journal.submit(first).expect("submission succeeds");
        assert!(submitted.inserted);
        assert_eq!(submitted.operation.revision, 1);

        let retried = OperationSubmission {
            owner: ClientInstanceId::new([2; 16]).expect("client identity is valid"),
            ..first
        };
        let outcome = journal.submit(retried).expect("detached retry succeeds");
        assert!(!outcome.inserted);
        assert_eq!(outcome.operation.revision, 1);
        assert_eq!(outcome.operation.owner, first.owner);

        let conflict = OperationSubmission {
            plan_hash: PlanHash::from_bytes([9; 32]),
            ..retried
        };
        assert!(matches!(
            journal.submit(conflict),
            Err(OperationError::SubmissionConflict)
        ));
        assert_eq!(
            journal
                .retry_status(retried)
                .expect("existing retry loads without insertion"),
            submitted.operation
        );
        assert!(matches!(
            journal.retry_status(conflict),
            Err(OperationError::SubmissionConflict)
        ));
        assert!(matches!(
            journal.retry_status(OperationSubmission::control_probe(operation(29))),
            Err(OperationError::NotFound)
        ));
    }

    #[test]
    fn explicit_deadline_retry_requires_exact_metadata() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let first = OperationSubmission::new(
            operation(30),
            OperationKind::ControlProbe,
            PlanHash::from_bytes([3; 32]),
            ClientInstanceId::new([1; 16]).expect("client identity is valid"),
            true,
            Some(100),
            None,
        )
        .expect("submission is valid");
        let submitted = journal.submit(first).expect("submission succeeds");

        let retry = OperationSubmission {
            owner: ClientInstanceId::new([2; 16]).expect("client identity is valid"),
            deadline_unix_ms: Some(200),
            ..first
        };
        assert!(matches!(
            journal.submit(retry),
            Err(OperationError::SubmissionConflict)
        ));
        assert_eq!(
            journal
                .submit(first)
                .expect("exact retry succeeds")
                .operation,
            submitted.operation
        );
    }

    #[test]
    fn reanchored_relative_retry_requires_the_original_timeout_intent() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let journal = OperationJournal::open(&path).expect("journal opens");
        let first = OperationSubmission::new(
            operation(31),
            OperationKind::ControlProbe,
            PlanHash::from_bytes([3; 32]),
            ClientInstanceId::new([1; 16]).expect("client identity is valid"),
            true,
            Some(4_000_000_000_000),
            None,
        )
        .expect("submission is valid");
        let retry_intent = DeadlineRetry::ReanchoredRelative { timeout_ms: 100 };
        let submitted = journal
            .submit_with_deadline_retry(first, retry_intent)
            .expect("submission succeeds");
        drop(journal);
        let journal = OperationJournal::open(&path).expect("journal reopens");
        {
            let connection = journal.lock_connection().expect("catalog lock is healthy");
            assert_eq!(
                load_relative_timeout_intent(&connection, first.operation)
                    .expect("retry intent reads"),
                Some(100)
            );
            assert_eq!(
                pragma_u32(&connection, "user_version").expect("schema version reads"),
                OPERATION_SCHEMA_VERSION
            );
            assert!(
                !table_columns(&connection)
                    .expect("operation columns read")
                    .iter()
                    .any(|column| column == "relative_timeout_ms")
            );
        }
        let retry = OperationSubmission {
            owner: ClientInstanceId::new([2; 16]).expect("client identity is valid"),
            deadline_unix_ms: Some(4_000_000_000_100),
            ..first
        };
        let observed = journal
            .submit_with_deadline_retry(retry, retry_intent)
            .expect("relative retry succeeds");

        assert!(!observed.inserted);
        assert_eq!(observed.operation.operation, submitted.operation.operation);
        assert_eq!(observed.operation.plan_hash, submitted.operation.plan_hash);
        assert_eq!(observed.operation.deadline_unix_ms, Some(4_000_000_000_000));
        assert!(matches!(
            journal.submit_with_deadline_retry(
                retry,
                DeadlineRetry::ReanchoredRelative { timeout_ms: 200 },
            ),
            Err(OperationError::SubmissionConflict)
        ));
        assert!(matches!(
            journal.submit(OperationSubmission {
                deadline_unix_ms: None,
                ..retry
            }),
            Err(OperationError::SubmissionConflict)
        ));
        assert!(matches!(
            journal.submit(OperationSubmission {
                deadline_unix_ms: Some(4_000_000_000_000),
                ..retry
            }),
            Err(OperationError::SubmissionConflict)
        ));
        assert!(matches!(
            journal.submit_with_deadline_retry(
                retry,
                DeadlineRetry::ReanchoredRelative { timeout_ms: 0 },
            ),
            Err(OperationError::InvalidSubmission)
        ));

        drop(journal);
        let rollback = Connection::open(&path).expect("independent reader opens current schema");
        assert_eq!(
            pragma_u32(&rollback, "user_version").expect("schema version reads"),
            OPERATION_SCHEMA_VERSION
        );
        assert_eq!(
            normalize_sql(&table_definition(&rollback, "operations").expect("schema reads")),
            normalize_sql(OPERATIONS_SCHEMA_SQL)
        );
        assert_eq!(
            rollback
                .query_row(
                    "SELECT checksum FROM migrations WHERE migration_id = ?1",
                    [VERSION_TWO_MIGRATION_ID],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .expect("historical migration checksum reads"),
            VERSION_TWO_MIGRATION_CHECKSUM
        );
        assert_eq!(
            rollback
                .query_row(
                    "SELECT deadline_unix_ms FROM operations WHERE operation = ?1",
                    [first.operation.as_bytes().as_slice()],
                    |row| row.get::<_, i64>(0),
                )
                .expect("rollback operation query succeeds"),
            4_000_000_000_000_i64
        );
        store_relative_timeout_intent(&rollback, operation(32), Some(50))
            .expect("orphaned legacy sidecar inserts");
        drop(rollback);

        let reopened = OperationJournal::open(&path).expect("schema-two catalog reopens");
        let connection = reopened.lock_connection().expect("catalog lock is healthy");
        assert_eq!(
            load_relative_timeout_intent(&connection, first.operation)
                .expect("live retry intent reads"),
            Some(100)
        );
        assert_eq!(
            load_relative_timeout_intent(&connection, operation(32))
                .expect("orphaned retry intent reads"),
            None
        );
    }

    #[test]
    fn malformed_relative_retry_sidecar_fails_catalog_open() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let journal = OperationJournal::open(&path).expect("journal opens");
        let submission = OperationSubmission::new(
            operation(34),
            OperationKind::ControlProbe,
            PlanHash::from_bytes([3; 32]),
            ClientInstanceId::new([1; 16]).expect("client identity is valid"),
            true,
            Some(4_000_000_000_000),
            None,
        )
        .expect("submission is valid");
        journal
            .submit_with_deadline_retry(
                submission,
                DeadlineRetry::ReanchoredRelative { timeout_ms: 100 },
            )
            .expect("relative-timeout operation submits");
        journal
            .transition(submission.operation, OperationState::Running, None)
            .expect("operation starts");
        journal
            .transition(submission.operation, OperationState::Succeeded, None)
            .expect("operation succeeds");
        drop(journal);

        let connection = Connection::open(&path).expect("catalog opens for corruption fixture");
        connection
            .execute(
                "UPDATE application_meta SET value = ?3
                 WHERE key = ?1 || lower(hex(?2))",
                params![
                    RELATIVE_TIMEOUT_META_PREFIX,
                    submission.operation.as_bytes().as_slice(),
                    [1_u8].as_slice(),
                ],
            )
            .expect("retry sidecar is corrupted");
        drop(connection);

        assert!(matches!(
            OperationJournal::open(&path),
            Err(OperationError::CorruptState)
        ));
    }

    #[test]
    fn quick_checks_reject_post_open_relative_retry_sidecar_corruption() {
        #[derive(Clone, Copy)]
        enum Corruption {
            InvalidLength,
            ZeroTimeout,
            AttachedAssociation,
            Orphan,
        }

        for (seed, corruption) in [
            (40, Corruption::InvalidLength),
            (41, Corruption::ZeroTimeout),
            (42, Corruption::AttachedAssociation),
            (43, Corruption::Orphan),
        ] {
            let temporary = tempdir().expect("temporary directory is available");
            let path = temporary.path().join("operations.sqlite");
            let journal = OperationJournal::open(&path).expect("journal opens");
            let relative = OperationSubmission::new(
                operation(seed),
                OperationKind::ControlProbe,
                PlanHash::from_bytes([3; 32]),
                ClientInstanceId::new([1; 16]).expect("client identity is valid"),
                true,
                Some(4_000_000_000_000),
                None,
            )
            .expect("relative submission is valid");
            journal
                .submit_with_deadline_retry(
                    relative,
                    DeadlineRetry::ReanchoredRelative { timeout_ms: 100 },
                )
                .expect("relative-timeout operation submits");
            let attached = attached_submission(
                operation(seed.saturating_add(20)),
                ClientInstanceId::new([2; 16]).expect("client identity is valid"),
                None,
                4_000_000_000_000,
            );
            journal
                .submit(attached)
                .expect("attached operation submits");

            let connection =
                Connection::open(&path).expect("catalog opens for post-open corruption");
            match corruption {
                Corruption::InvalidLength => {
                    connection
                        .execute(
                            "UPDATE application_meta SET value = ?3
                             WHERE key = ?1 || lower(hex(?2))",
                            params![
                                RELATIVE_TIMEOUT_META_PREFIX,
                                relative.operation.as_bytes().as_slice(),
                                [1_u8].as_slice(),
                            ],
                        )
                        .expect("retry sidecar length is corrupted");
                }
                Corruption::ZeroTimeout => {
                    connection
                        .execute(
                            "UPDATE application_meta SET value = zeroblob(8)
                             WHERE key = ?1 || lower(hex(?2))",
                            params![
                                RELATIVE_TIMEOUT_META_PREFIX,
                                relative.operation.as_bytes().as_slice(),
                            ],
                        )
                        .expect("retry sidecar timeout is corrupted");
                }
                Corruption::AttachedAssociation => {
                    connection
                        .execute(
                            "UPDATE application_meta
                             SET key = ?1 || lower(hex(?3))
                             WHERE key = ?1 || lower(hex(?2))",
                            params![
                                RELATIVE_TIMEOUT_META_PREFIX,
                                relative.operation.as_bytes().as_slice(),
                                attached.operation.as_bytes().as_slice(),
                            ],
                        )
                        .expect("retry sidecar is associated with attached work");
                }
                Corruption::Orphan => {
                    connection
                        .execute(
                            "UPDATE application_meta
                             SET key = ?1 || lower(hex(?3))
                             WHERE key = ?1 || lower(hex(?2))",
                            params![
                                RELATIVE_TIMEOUT_META_PREFIX,
                                relative.operation.as_bytes().as_slice(),
                                operation(seed.saturating_add(40)).as_bytes().as_slice(),
                            ],
                        )
                        .expect("retry sidecar is orphaned");
                }
            }
            drop(connection);

            assert!(matches!(
                journal.quick_check(),
                Err(OperationError::CorruptState)
            ));
            assert!(matches!(
                OperationJournal::quick_check_path(&path),
                Err(OperationError::CorruptState)
            ));
        }
    }

    #[test]
    fn attached_submission_requires_the_original_owner() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let first = attached_submission(
            operation(12),
            ClientInstanceId::new([1; 16]).expect("client identity is valid"),
            None,
            10,
        );
        journal.submit(first).expect("submission succeeds");

        let retried = OperationSubmission {
            owner: ClientInstanceId::new([2; 16]).expect("client identity is valid"),
            ..first
        };
        assert!(matches!(
            journal.submit(retried),
            Err(OperationError::SubmissionConflict)
        ));
    }

    #[test]
    fn submitted_deadline_is_audit_metadata_only() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let submission = OperationSubmission::new(
            operation(13),
            OperationKind::ControlProbe,
            PlanHash::from_bytes([3; 32]),
            ClientInstanceId::new([1; 16]).expect("client identity is valid"),
            true,
            Some(1),
            None,
        )
        .expect("submission is valid");

        let record = journal.submit(submission).expect("submission succeeds");
        let token = journal
            .cancellation_token(submission.operation)
            .expect("cancellation token exists");

        assert_eq!(record.operation.deadline_unix_ms, Some(1));
        assert_eq!(token.reason(), None);
    }

    #[test]
    fn cancellation_is_durable_idempotent_and_blocks_success() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let owner = ClientInstanceId::SYSTEM;
        let queued_token = journal.enqueue(operation(3)).expect("operation enqueues");
        let queued = journal
            .cancel(operation(3), owner)
            .expect("queued cancellation succeeds");
        assert!(queued.accepted());
        assert_eq!(queued.operation.state, OperationState::Cancelled);
        assert_eq!(
            queued.operation.cancellation_reason,
            Some(CancellationReason::ClientRequest)
        );
        assert_eq!(
            queued_token.reason(),
            Some(CancellationReason::ClientRequest)
        );
        assert_eq!(
            journal
                .cancel(operation(3), owner)
                .expect("repeat is stable")
                .disposition,
            CancellationDisposition::Replayed
        );

        let running_token = journal.enqueue(operation(4)).expect("operation enqueues");
        journal
            .transition(operation(4), OperationState::Running, None)
            .expect("operation starts");
        let running = journal
            .cancel(operation(4), owner)
            .expect("running cancellation succeeds");
        assert_eq!(running.operation.state, OperationState::Cancelling);
        assert!(matches!(
            journal.transition(operation(4), OperationState::Succeeded, None),
            Err(OperationError::CancellationWon)
        ));
        let cancelled = journal
            .transition(operation(4), OperationState::Cancelled, None)
            .expect("cleanup completes");
        assert_eq!(cancelled.state, OperationState::Cancelled);
        assert_eq!(
            running_token.reason(),
            Some(CancellationReason::ClientRequest)
        );
        assert_eq!(
            journal
                .cancel(operation(4), owner)
                .expect("terminal cancel is stable")
                .disposition,
            CancellationDisposition::Replayed
        );
    }

    #[test]
    fn client_cancellation_authorization_is_atomic_and_revision_stable() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let owner = ClientInstanceId::new([41; 16]).expect("owner is valid");
        let foreign = ClientInstanceId::new([42; 16]).expect("foreign client is valid");
        let operation = operation(41);
        journal
            .submit(
                OperationSubmission::new(
                    operation,
                    OperationKind::ControlProbe,
                    PlanHash::from_bytes([41; 32]),
                    owner,
                    true,
                    None,
                    None,
                )
                .expect("submission is valid"),
            )
            .expect("operation submits");
        journal
            .start_execution(operation)
            .expect("operation starts");
        let token = journal
            .cancellation_token(operation)
            .expect("active token exists");
        let before_denial = journal.status(operation).expect("status loads");

        assert!(matches!(
            journal.request_cancellation(operation, CancellationAuthority::Client(foreign)),
            Err(OperationError::CancellationDenied)
        ));
        assert_eq!(
            journal.status(operation).expect("denied status loads"),
            before_denial
        );
        assert_eq!(token.reason(), None);

        let accepted = journal
            .request_cancellation(operation, CancellationAuthority::Client(owner))
            .expect("owner cancellation succeeds");
        assert_eq!(accepted.disposition, CancellationDisposition::Accepted);
        assert_eq!(accepted.operation.revision, before_denial.revision + 1);
        assert_eq!(token.reason(), Some(CancellationReason::ClientRequest));

        let replayed = journal
            .request_cancellation(operation, CancellationAuthority::Client(owner))
            .expect("same-owner replay succeeds");
        assert_eq!(replayed.disposition, CancellationDisposition::Replayed);
        assert_eq!(replayed.operation, accepted.operation);
        assert!(matches!(
            journal.request_cancellation(operation, CancellationAuthority::Client(foreign)),
            Err(OperationError::CancellationDenied)
        ));
        assert_eq!(
            journal.status(operation).expect("foreign replay loads"),
            accepted.operation
        );
        assert!(matches!(
            journal.request_cancellation(
                OperationId::from_bytes([99; 16]),
                CancellationAuthority::Client(owner),
            ),
            Err(OperationError::NotFound)
        ));
    }

    #[test]
    fn completed_and_publication_cleanup_cancellation_is_too_late() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let owner = ClientInstanceId::new([43; 16]).expect("owner is valid");
        for (seed, terminal) in [
            (43, OperationState::Succeeded),
            (44, OperationState::Failed),
        ] {
            let operation = operation(seed);
            journal
                .submit(
                    OperationSubmission::new(
                        operation,
                        OperationKind::ControlProbe,
                        PlanHash::from_bytes([seed; 32]),
                        owner,
                        true,
                        None,
                        None,
                    )
                    .expect("submission is valid"),
                )
                .expect("operation submits");
            journal
                .start_execution(operation)
                .expect("operation starts");
            let failure = PublicError::builder(ErrorCode::Internal, "operation failed")
                .operation(operation)
                .build()
                .expect("public failure builds");
            let completed = journal
                .transition(
                    operation,
                    terminal,
                    (terminal == OperationState::Failed).then_some(&failure),
                )
                .expect("operation completes");
            assert!(matches!(
                journal.request_cancellation(operation, CancellationAuthority::Client(owner)),
                Err(OperationError::CancellationTooLate)
            ));
            assert_eq!(
                journal.status(operation).expect("completed status loads"),
                completed
            );
        }

        let operation = operation(45);
        journal
            .submit(
                OperationSubmission::new(
                    operation,
                    OperationKind::RepositoryIndex,
                    PlanHash::from_bytes([45; 32]),
                    owner,
                    true,
                    None,
                    None,
                )
                .expect("submission is valid"),
            )
            .expect("repository operation submits");
        journal
            .start_execution(operation)
            .expect("repository operation starts");
        let cleanup = journal
            .update_stage(operation, OperationStage::Cleanup)
            .expect("publication cleanup starts");
        assert!(matches!(
            journal.request_cancellation(operation, CancellationAuthority::Client(owner)),
            Err(OperationError::CancellationTooLate)
        ));
        assert_eq!(
            journal.status(operation).expect("cleanup status loads"),
            cleanup
        );
    }

    #[test]
    fn attached_and_detached_lease_contracts_are_checked() {
        let owner = ClientInstanceId::new([5; 16]).expect("owner is valid");
        assert!(
            OperationSubmission::new(
                operation(5),
                OperationKind::ControlProbe,
                PlanHash::from_bytes([1; 32]),
                owner,
                false,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            OperationSubmission::new(
                operation(5),
                OperationKind::ControlProbe,
                PlanHash::from_bytes([1; 32]),
                owner,
                true,
                None,
                Some(10),
            )
            .is_err()
        );

        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let now = unix_time_ms().expect("system clock is valid");
        let initial_expiry = now.checked_add(1_000).expect("fixture expiry fits");
        let renewed_expiry = now.checked_add(2_000).expect("fixture expiry fits");
        journal
            .submit(attached_submission(
                operation(5),
                owner,
                None,
                initial_expiry,
            ))
            .expect("attached submission succeeds");
        assert!(matches!(
            journal.renew_lease(
                operation(5),
                ClientInstanceId::new([6; 16]).expect("other owner is valid"),
                renewed_expiry
            ),
            Err(OperationError::LeaseOwnerMismatch)
        ));
        assert!(matches!(
            journal.renew_lease(operation(5), owner, now),
            Err(OperationError::InvalidLease)
        ));
        let renewed = journal
            .renew_lease(operation(5), owner, renewed_expiry)
            .expect("owner renews");
        assert_eq!(renewed.lease_expires_unix_ms, Some(renewed_expiry));
        assert_eq!(
            journal
                .renew_lease(operation(5), owner, renewed_expiry)
                .expect("exact renewal retry is idempotent"),
            renewed
        );
    }

    #[test]
    fn renewed_lease_invalidates_a_previously_selected_expiry() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let owner = ClientInstanceId::new([6; 16]).expect("owner is valid");
        let initial_expiry = unix_time_ms()
            .expect("clock is valid")
            .checked_add(30_000)
            .expect("initial expiry fits");
        journal
            .submit(attached_submission(
                operation(33),
                owner,
                None,
                initial_expiry,
            ))
            .expect("lease submits");

        let renewed_expiry = initial_expiry
            .checked_add(30_000)
            .expect("renewed expiry fits");
        journal
            .renew_lease(operation(33), owner, renewed_expiry)
            .expect("lease renews");

        let observed = journal
            .interrupt_lease(operation(33), initial_expiry)
            .expect("stale expiry is ignored");
        assert_eq!(observed.state, OperationState::Queued);
        assert_eq!(observed.lease_expires_unix_ms, Some(renewed_expiry));
    }

    #[test]
    fn cancellation_winner_rejects_lease_renewal_without_mutation() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let owner = ClientInstanceId::new([9; 16]).expect("owner is valid");
        let initial_expiry = unix_time_ms()
            .expect("clock is valid")
            .checked_add(30_000)
            .expect("initial expiry fits");
        journal
            .submit(attached_submission(
                operation(35),
                owner,
                None,
                initial_expiry,
            ))
            .expect("lease submits");
        journal
            .start_execution(operation(35))
            .expect("operation starts");
        let cancelling = journal
            .request_cancellation(operation(35), CancellationAuthority::Client(owner))
            .expect("cancellation wins")
            .operation;
        let renewed_expiry = initial_expiry
            .checked_add(30_000)
            .expect("renewed expiry fits");

        assert!(matches!(
            journal.renew_lease(operation(35), owner, renewed_expiry),
            Err(OperationError::CancellationWon)
        ));
        assert_eq!(
            journal.status(operation(35)).expect("status loads"),
            cancelling
        );
    }

    #[test]
    fn restart_classifies_deadline_lease_and_generic_interruptions() {
        let connection = Connection::open_in_memory().expect("connection opens");
        let journal = OperationJournal::initialize(connection, CatalogStorage::Memory, 100)
            .expect("journal initializes");
        let owner = ClientInstanceId::new([7; 16]).expect("owner is valid");
        journal
            .submit(attached_submission(operation(6), owner, Some(90), 200))
            .expect("deadline operation submits");
        journal
            .submit(attached_submission(operation(7), owner, None, 90))
            .expect("lease operation submits");
        journal
            .submit(OperationSubmission::control_probe(operation(8)))
            .expect("generic operation submits");

        assert_eq!(
            journal
                .recover_nonterminal_batch(100, 10)
                .expect("recovery succeeds"),
            3
        );
        assert_eq!(
            journal
                .status(operation(6))
                .expect("status loads")
                .recovery_class,
            RecoveryClass::DeadlineElapsed
        );
        assert_eq!(
            journal
                .status(operation(7))
                .expect("status loads")
                .recovery_class,
            RecoveryClass::LeaseExpired
        );
        assert_eq!(
            journal
                .status(operation(8))
                .expect("status loads")
                .recovery_class,
            RecoveryClass::InterruptedByRestart
        );
    }

    #[test]
    fn restart_interrupts_cancellation_requested_work() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let operation = operation(34);
        {
            let journal = OperationJournal::open(&path).expect("journal opens");
            journal.enqueue(operation).expect("operation enqueues");
            journal
                .start_execution(operation)
                .expect("operation starts");
            let cancelling = journal
                .request_cancellation(
                    operation,
                    CancellationAuthority::Internal(
                        InternalCancellationAuthority::ClientDisconnect,
                    ),
                )
                .expect("cancellation is requested")
                .operation;
            assert_eq!(cancelling.state, OperationState::Cancelling);
        }

        let recovered = OperationJournal::open(&path).expect("journal reopens");
        let operation = recovered.status(operation).expect("status loads");
        assert_eq!(operation.state, OperationState::Interrupted);
        assert_eq!(
            operation.recovery_class,
            RecoveryClass::InterruptedByRestart
        );
        assert!(operation.cancellation_requested);
        assert_eq!(
            operation.cancellation_reason,
            Some(CancellationReason::ClientRequest)
        );
        assert_eq!(
            recovered.counts().expect("counts load"),
            OperationCounts {
                queued: 0,
                running: 0,
                cancelling: 0,
            }
        );
    }

    #[test]
    fn direct_expiry_transitions_signal_after_durable_state() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let owner = ClientInstanceId::new([8; 16]).expect("owner is valid");
        let deadline = journal
            .submit(attached_submission(operation(30), owner, Some(110), 200))
            .expect("deadline submits");
        let lease = journal
            .submit(attached_submission(operation(31), owner, None, 110))
            .expect("lease submits");
        let deadline_token = journal
            .cancellation_token(deadline.operation.operation)
            .expect("deadline token exists");
        let lease_token = journal
            .cancellation_token(lease.operation.operation)
            .expect("lease token exists");

        let deadline = journal
            .interrupt_deadline(deadline.operation.operation)
            .expect("deadline interruption succeeds");
        assert_eq!(deadline.recovery_class, RecoveryClass::DeadlineElapsed);
        assert_eq!(
            deadline_token.reason(),
            Some(CancellationReason::DeadlineExceeded)
        );

        let lease = journal
            .interrupt_lease(lease.operation.operation, 110)
            .expect("lease interruption succeeds");
        assert_eq!(lease.recovery_class, RecoveryClass::LeaseExpired);
        assert_eq!(
            lease_token.reason(),
            Some(CancellationReason::ParentCancelled)
        );
    }

    #[test]
    fn shutdown_interruption_signals_and_late_success_is_stable() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let token = journal.enqueue(operation(33)).expect("operation enqueues");
        journal
            .transition(operation(33), OperationState::Running, None)
            .expect("operation starts");

        assert_eq!(
            journal
                .interrupt_nonterminal(10)
                .expect("shutdown interruption succeeds"),
            1
        );
        assert_eq!(token.reason(), Some(CancellationReason::Shutdown));
        assert!(matches!(
            journal.cancellation_token(operation(33)),
            Err(OperationError::NotFound)
        ));
        let interrupted = journal.status(operation(33)).expect("status loads");
        assert_eq!(interrupted.state, OperationState::Interrupted);
        assert_eq!(
            interrupted.recovery_class,
            RecoveryClass::InterruptedByRestart
        );
        assert_eq!(
            journal
                .update_progress(
                    operation(33),
                    Progress::new(1, 1).expect("progress validates")
                )
                .expect("late progress observes interruption"),
            interrupted
        );
        assert_eq!(
            journal
                .transition(operation(33), OperationState::Succeeded, None)
                .expect("late success observes interruption"),
            interrupted
        );
    }

    #[cfg(windows)]
    #[test]
    fn catalog_writer_lock_uses_protected_account_dacl() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("catalog.writer.lock");
        let lock = CatalogWriterLock::acquire(&path, [8; 16]).expect("lock acquires");

        verify_private_windows_lock_dacl(&path).expect("protected account DACL verifies");

        drop(lock);
    }

    #[test]
    fn terminal_pruning_never_removes_active_records() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        for seed in 10..14 {
            journal
                .enqueue(operation(seed))
                .expect("operation enqueues");
            journal
                .transition(operation(seed), OperationState::Running, None)
                .expect("operation starts");
            journal
                .transition(operation(seed), OperationState::Succeeded, None)
                .expect("operation succeeds");
        }
        journal
            .enqueue(operation(20))
            .expect("active operation enqueues");
        journal.prune_to(2).expect("bounded pruning succeeds");

        assert!(matches!(
            journal.status(operation(10)),
            Err(OperationError::NotFound)
        ));
        assert!(matches!(
            journal.status(operation(11)),
            Err(OperationError::NotFound)
        ));
        assert!(journal.status(operation(12)).is_ok());
        assert!(journal.status(operation(13)).is_ok());
        assert_eq!(
            journal.status(operation(20)).expect("active remains").state,
            OperationState::Queued
        );
    }

    #[test]
    fn repository_history_delete_is_scoped_and_rejects_active_work() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let repository = RepositoryId::from_bytes([41; 16]);
        let other_repository = RepositoryId::from_bytes([42; 16]);
        let removed_operation = operation(41);
        let retained_operation = operation(42);

        for (operation, repository) in [
            (removed_operation, repository),
            (retained_operation, other_repository),
        ] {
            journal
                .submit(repository_submission(
                    operation,
                    repository,
                    1_700_000_000_000,
                ))
                .expect("repository operation submits");
            journal
                .interrupt_deadline(operation)
                .expect("repository operation becomes terminal");
        }

        assert_eq!(
            journal
                .delete_repository_history(repository)
                .expect("terminal repository history deletes"),
            1
        );
        assert!(matches!(
            journal.status(removed_operation),
            Err(OperationError::NotFound)
        ));
        assert!(journal.status(retained_operation).is_ok());
        assert!(
            journal
                .repository_operation_contexts()
                .expect("repository contexts load")
                .iter()
                .all(|context| context.repository != repository)
        );

        let active_operation = operation(43);
        journal
            .submit(repository_submission(
                active_operation,
                repository,
                1_700_000_000_001,
            ))
            .expect("active repository operation submits");
        assert!(matches!(
            journal.delete_repository_history(repository),
            Err(OperationError::RepositoryBusy)
        ));
        assert!(journal.status(active_operation).is_ok());
    }

    #[test]
    fn terminal_pruning_removes_relative_retry_intent_atomically() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        for seed in 10..14 {
            let submission = OperationSubmission::new(
                operation(seed),
                OperationKind::ControlProbe,
                PlanHash::from_bytes([3; 32]),
                ClientInstanceId::new([1; 16]).expect("client identity is valid"),
                true,
                Some(1_000 + u64::from(seed)),
                None,
            )
            .expect("submission is valid");
            journal
                .submit_with_deadline_retry(
                    submission,
                    DeadlineRetry::ReanchoredRelative { timeout_ms: 100 },
                )
                .expect("relative-timeout operation submits");
            journal
                .transition(operation(seed), OperationState::Running, None)
                .expect("operation starts");
            journal
                .transition(operation(seed), OperationState::Succeeded, None)
                .expect("operation succeeds");
        }

        journal.prune_to(2).expect("bounded pruning succeeds");

        let connection = journal.lock_connection().expect("catalog lock is healthy");
        for seed in 10..12 {
            assert_eq!(
                load_relative_timeout_intent(&connection, operation(seed))
                    .expect("pruned retry intent reads"),
                None
            );
        }
        for seed in 12..14 {
            assert_eq!(
                load_relative_timeout_intent(&connection, operation(seed))
                    .expect("retained retry intent reads"),
                Some(100)
            );
        }
    }

    #[test]
    fn recovery_and_pruning_cap_each_mutation_batch() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        {
            let connection = journal.lock_connection().expect("catalog lock is healthy");
            insert_generated_operations(
                &connection,
                CATALOG_MUTATION_BATCH + 44,
                OperationState::Queued,
            );
        }

        assert_eq!(
            journal
                .recover_nonterminal_batch(100, usize::MAX)
                .expect("first recovery batch succeeds"),
            u32::try_from(CATALOG_MUTATION_BATCH).expect("batch fits u32")
        );
        assert_eq!(
            journal
                .recover_nonterminal_batch(100, usize::MAX)
                .expect("second recovery batch succeeds"),
            44
        );
        assert_eq!(
            journal
                .recover_nonterminal_batch(100, usize::MAX)
                .expect("recovery reaches fixed point"),
            0
        );

        assert_eq!(
            journal
                .prune_batch(2, usize::MAX)
                .expect("first pruning batch succeeds"),
            CATALOG_MUTATION_BATCH
        );
        assert_eq!(
            journal
                .prune_batch(2, usize::MAX)
                .expect("second pruning batch succeeds"),
            42
        );
        assert_eq!(
            journal
                .prune_batch(2, usize::MAX)
                .expect("pruning reaches fixed point"),
            0
        );
        assert!(matches!(
            journal.status(generated_operation(1)),
            Err(OperationError::NotFound)
        ));
        assert!(
            journal
                .status(generated_operation(CATALOG_MUTATION_BATCH + 43))
                .is_ok()
        );
        assert!(
            journal
                .status(generated_operation(CATALOG_MUTATION_BATCH + 44))
                .is_ok()
        );
    }

    #[test]
    fn version_one_schema_rebuilds_as_strict_without_losing_rows() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let submitted = OperationSubmission::new(
            operation(22),
            OperationKind::ControlProbe,
            PlanHash::from_bytes([7; 32]),
            ClientInstanceId::new([8; 16]).expect("client identity is valid"),
            true,
            Some(4_000_000_000_000),
            None,
        )
        .expect("submission is valid");
        {
            let connection = Connection::open(&path).expect("database opens");
            connection
                .execute_batch(VERSION_ONE_OPERATIONS_SCHEMA_SQL)
                .expect("version-one schema creates");
            connection
                .execute(
                    "INSERT INTO operations (
                        operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                        lease_expires_unix_ms, state, stage, cancellation_requested,
                        cancellation_reason, recovery_class, revision, completed, total,
                        error_json, sequence
                     ) VALUES (?1, 'control_probe', ?2, ?3, 1, ?4, NULL, 'succeeded',
                               'cleanup', 0, NULL, 'not_applicable', 4, 3, 3, NULL, 1)",
                    params![
                        submitted.operation.as_bytes().as_slice(),
                        submitted.plan_hash.as_bytes().as_slice(),
                        submitted.owner.as_bytes().as_slice(),
                        u64_to_i64(submitted.deadline_unix_ms.expect("deadline exists"))
                            .expect("deadline fits SQLite"),
                    ],
                )
                .expect("version-one row inserts");
            connection
                .pragma_update(None, "user_version", 1)
                .expect("version-one marker writes");
        }

        let migrated = OperationJournal::open(&path).expect("version-one schema migrates");
        let record = migrated
            .status(submitted.operation)
            .expect("migrated row loads");
        assert_eq!(record.kind, submitted.kind);
        assert_eq!(record.plan_hash, submitted.plan_hash);
        assert_eq!(record.owner, submitted.owner);
        assert_eq!(record.deadline_unix_ms, submitted.deadline_unix_ms);
        assert_eq!(record.state, OperationState::Succeeded);
        assert_eq!(record.stage, OperationStage::Cleanup);
        assert_eq!(record.revision, 4);
        assert_eq!(
            record.progress,
            Progress::new(3, 3).expect("progress is valid")
        );
        assert!(
            table_is_strict(
                &migrated.lock_connection().expect("catalog lock is healthy"),
                "operations",
            )
            .expect("strict schema flag reads")
        );
        migrated.quick_check().expect("migrated catalog validates");
    }

    #[test]
    fn legacy_error_sentinel_survives_schema_migration() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let submitted = OperationSubmission::new(
            operation(23),
            OperationKind::ControlProbe,
            PlanHash::from_bytes([7; 32]),
            ClientInstanceId::new([8; 16]).expect("client identity is valid"),
            true,
            Some(4_000_000_000_000),
            None,
        )
        .expect("submission is valid");
        {
            let connection = Connection::open(&path).expect("database opens");
            connection
                .execute_batch(VERSION_ONE_OPERATIONS_SCHEMA_SQL)
                .expect("version-one schema creates");
            connection
                .execute(
                    "INSERT INTO operations (
                        operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                        lease_expires_unix_ms, state, stage, cancellation_requested,
                        cancellation_reason, recovery_class, revision, completed, total,
                        error_json, sequence
                     ) VALUES (?1, 'control_probe', ?2, ?3, 1, ?4, NULL, 'failed',
                               'cleanup', 0, NULL, 'not_applicable', 4, 3, 3, 'present', 1)",
                    params![
                        submitted.operation.as_bytes().as_slice(),
                        submitted.plan_hash.as_bytes().as_slice(),
                        submitted.owner.as_bytes().as_slice(),
                        u64_to_i64(submitted.deadline_unix_ms.expect("deadline exists"))
                            .expect("deadline fits SQLite"),
                    ],
                )
                .expect("legacy failed row inserts");
            connection
                .pragma_update(None, "user_version", 1)
                .expect("version-one marker writes");
        }

        let migrated = OperationJournal::open(&path).expect("version-one schema migrates");
        let record = migrated
            .status(submitted.operation)
            .expect("legacy failed status remains readable");

        assert_eq!(record.state, OperationState::Failed);
        assert!(record.has_persisted_error);
        assert_eq!(record.error, None);
        migrated.quick_check().expect("migrated catalog validates");

        migrated
            .lock_connection()
            .expect("catalog lock is healthy")
            .execute(
                "UPDATE operations SET error_json = 'invalid' WHERE operation = ?1",
                [submitted.operation.as_bytes().as_slice()],
            )
            .expect("non-sentinel malformed error inserts");
        assert!(matches!(
            migrated.status(submitted.operation),
            Err(OperationError::DeserializePublicError(_))
        ));
    }

    #[test]
    fn version_two_schema_migrates_atomically_and_preserves_ledger() {
        assert_eq!(
            version_two_migration_checksum(),
            VERSION_TWO_MIGRATION_CHECKSUM
        );
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        {
            let connection = Connection::open(&path).expect("database opens");
            connection
                .execute_batch(APPLICATION_META_SCHEMA_SQL)
                .expect("application metadata schema creates");
            connection
                .execute_batch(MIGRATIONS_SCHEMA_SQL)
                .expect("migration ledger schema creates");
            connection
                .execute_batch(VERSION_TWO_OPERATIONS_SCHEMA_SQL)
                .expect("version-two operations schema creates");
            connection
                .execute(
                    "INSERT INTO application_meta(key, value) VALUES ('catalog_kind', ?1)",
                    [b"rootlight".as_slice()],
                )
                .expect("catalog identity inserts");
            connection
                .execute(
                    "INSERT INTO migrations(migration_id, checksum) VALUES (?1, ?2)",
                    params![
                        VERSION_TWO_MIGRATION_ID,
                        VERSION_TWO_MIGRATION_CHECKSUM.as_slice()
                    ],
                )
                .expect("version-two migration row inserts");
            connection
                .pragma_update(None, "application_id", CATALOG_APPLICATION_ID)
                .expect("application ID writes");
            connection
                .pragma_update(None, "user_version", VERSION_TWO_MIGRATION_ID)
                .expect("version-two marker writes");
            connection
                .execute(
                    "INSERT INTO operations (
                        operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                        lease_expires_unix_ms, state, stage, cancellation_requested,
                        cancellation_reason, recovery_class, revision, completed, total,
                        error_json, sequence
                     ) VALUES (?1, 'control_probe', ?2, ?3, 1, NULL, NULL, 'succeeded',
                               'cleanup', 0, NULL, 'not_applicable', 3, 1, 1, NULL, 1)",
                    params![
                        operation(23).as_bytes().as_slice(),
                        [7_u8; 32].as_slice(),
                        [8_u8; 16].as_slice(),
                    ],
                )
                .expect("version-two operation inserts");
        }

        let migrated = OperationJournal::open(&path).expect("version-two catalog migrates");
        assert_eq!(
            migrated.status(operation(23)).expect("row survives").state,
            OperationState::Succeeded
        );
        let repository_index = OperationSubmission::new(
            operation(24),
            OperationKind::RepositoryIndex,
            PlanHash::from_bytes([9; 32]),
            ClientInstanceId::new([10; 16]).expect("client identity is valid"),
            true,
            None,
            None,
        )
        .expect("repository-index submission is valid");
        migrated
            .submit(repository_index)
            .expect("new operation kind persists after migration");
        assert_eq!(
            migrated
                .status(repository_index.operation)
                .expect("new operation reloads")
                .kind,
            OperationKind::RepositoryIndex
        );
        {
            let connection = migrated.lock_connection().expect("catalog lock is healthy");
            let ledger = connection
                .prepare("SELECT migration_id, checksum FROM migrations ORDER BY migration_id")
                .expect("ledger query prepares")
                .query_map([], |row| {
                    Ok((row.get::<_, u32>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .expect("ledger query runs")
                .collect::<Result<Vec<_>, _>>()
                .expect("ledger rows decode");
            assert_eq!(
                ledger,
                vec![
                    (
                        VERSION_TWO_MIGRATION_ID,
                        VERSION_TWO_MIGRATION_CHECKSUM.to_vec()
                    ),
                    (
                        VERSION_THREE_MIGRATION_ID,
                        VERSION_THREE_MIGRATION_CHECKSUM.to_vec()
                    ),
                    (
                        VERSION_FOUR_MIGRATION_ID,
                        VERSION_FOUR_MIGRATION_CHECKSUM.to_vec()
                    ),
                    (
                        OPERATION_SCHEMA_MIGRATION_ID,
                        OPERATION_SCHEMA_MIGRATION_CHECKSUM.to_vec(),
                    ),
                ]
            );
        }
        migrated.quick_check().expect("migrated catalog validates");
        drop(migrated);
        OperationJournal::open(&path)
            .expect("current schema reopens idempotently")
            .quick_check()
            .expect("reopened current catalog validates");
    }

    #[test]
    fn version_three_schema_migrates_resource_defaults_atomically() {
        assert_eq!(
            version_three_migration_checksum(),
            VERSION_THREE_MIGRATION_CHECKSUM
        );
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let operation = operation(34);
        {
            let connection = Connection::open(&path).expect("database opens");
            for statement in [
                APPLICATION_META_SCHEMA_SQL,
                MIGRATIONS_SCHEMA_SQL,
                VERSION_THREE_OPERATIONS_SCHEMA_SQL,
            ] {
                connection
                    .execute_batch(statement)
                    .expect("version-three schema creates");
            }
            connection
                .execute(
                    "INSERT INTO application_meta(key, value) VALUES ('catalog_kind', ?1)",
                    [b"rootlight".as_slice()],
                )
                .expect("catalog identity inserts");
            for (migration_id, checksum) in [
                (VERSION_TWO_MIGRATION_ID, VERSION_TWO_MIGRATION_CHECKSUM),
                (VERSION_THREE_MIGRATION_ID, VERSION_THREE_MIGRATION_CHECKSUM),
            ] {
                connection
                    .execute(
                        "INSERT INTO migrations(migration_id, checksum) VALUES (?1, ?2)",
                        params![migration_id, checksum.as_slice()],
                    )
                    .expect("migration ledger row inserts");
            }
            connection
                .execute(
                    "INSERT INTO operations (
                        operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                        lease_expires_unix_ms, state, stage, cancellation_requested,
                        cancellation_reason, recovery_class, revision, completed, total,
                        error_json, sequence
                     ) VALUES (?1, 'repository_index', zeroblob(32), zeroblob(16), 1,
                               NULL, NULL, 'succeeded', 'cleanup', 0, NULL,
                               'not_applicable', 3, 1, 1, NULL, 1)",
                    [operation.as_bytes().as_slice()],
                )
                .expect("version-three operation inserts");
            connection
                .pragma_update(None, "application_id", CATALOG_APPLICATION_ID)
                .expect("application ID writes");
            connection
                .pragma_update(None, "user_version", VERSION_THREE_MIGRATION_ID)
                .expect("version-three marker writes");
        }

        let migrated = OperationJournal::open(&path).expect("version-three catalog migrates");
        let record = migrated.status(operation).expect("migrated row loads");
        assert_eq!(record.peak_rss_bytes, 0);
        assert_eq!(record.written_bytes, 0);
        assert_eq!(
            table_columns(&migrated.lock_connection().expect("catalog lock is healthy"))
                .expect("operation columns read"),
            [
                "operation",
                "kind",
                "plan_hash",
                "owner",
                "detached",
                "deadline_unix_ms",
                "lease_expires_unix_ms",
                "state",
                "stage",
                "cancellation_requested",
                "cancellation_reason",
                "recovery_class",
                "revision",
                "completed",
                "total",
                "error_json",
                "sequence",
                "peak_rss_bytes",
                "written_bytes",
            ]
        );
        migrated.quick_check().expect("migrated catalog validates");
    }

    #[test]
    fn version_four_schema_migrates_and_persists_recovery_work() {
        assert_eq!(
            version_four_migration_checksum(),
            VERSION_FOUR_MIGRATION_CHECKSUM
        );
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let existing = operation(35);
        {
            let connection = Connection::open(&path).expect("database opens");
            for statement in [
                APPLICATION_META_SCHEMA_SQL,
                MIGRATIONS_SCHEMA_SQL,
                VERSION_FOUR_OPERATIONS_SCHEMA_SQL,
            ] {
                connection
                    .execute_batch(statement)
                    .expect("version-four schema creates");
            }
            connection
                .execute(
                    "INSERT INTO application_meta(key, value) VALUES ('catalog_kind', ?1)",
                    [b"rootlight".as_slice()],
                )
                .expect("catalog identity inserts");
            for (migration_id, checksum) in [
                (VERSION_TWO_MIGRATION_ID, VERSION_TWO_MIGRATION_CHECKSUM),
                (VERSION_THREE_MIGRATION_ID, VERSION_THREE_MIGRATION_CHECKSUM),
                (VERSION_FOUR_MIGRATION_ID, VERSION_FOUR_MIGRATION_CHECKSUM),
            ] {
                connection
                    .execute(
                        "INSERT INTO migrations(migration_id, checksum) VALUES (?1, ?2)",
                        params![migration_id, checksum.as_slice()],
                    )
                    .expect("migration ledger row inserts");
            }
            connection
                .execute(
                    "INSERT INTO operations (
                        operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                        lease_expires_unix_ms, state, stage, cancellation_requested,
                        cancellation_reason, recovery_class, revision, completed, total,
                        error_json, sequence, peak_rss_bytes, written_bytes
                     ) VALUES (?1, 'repository_index', zeroblob(32), zeroblob(16), 1,
                               NULL, NULL, 'succeeded', 'cleanup', 0, NULL,
                               'not_applicable', 3, 1, 1, NULL, 1, 1024, 2048)",
                    [existing.as_bytes().as_slice()],
                )
                .expect("version-four operation inserts");
            connection
                .pragma_update(None, "application_id", CATALOG_APPLICATION_ID)
                .expect("application ID writes");
            connection
                .pragma_update(None, "user_version", VERSION_FOUR_MIGRATION_ID)
                .expect("version-four marker writes");
        }

        let migrated = OperationJournal::open(&path).expect("version-four catalog migrates");
        let existing_record = migrated.status(existing).expect("existing row loads");
        assert_eq!(existing_record.peak_rss_bytes, 1024);
        assert_eq!(existing_record.written_bytes, 2048);

        let recovery_operation = operation(36);
        let repository = RepositoryId::from_bytes([36; 16]);
        let recovery = OperationSubmission::new(
            recovery_operation,
            OperationKind::Recovery,
            PlanHash::from_bytes([36; 32]),
            ClientInstanceId::SYSTEM,
            true,
            None,
            None,
        )
        .expect("recovery submission is valid")
        .with_repository_context(
            RepositoryOperationSubmission::new(
                repository,
                Some(GenerationId::from_bytes([36; 20])),
                36,
                4096,
                RepositoryOperationMode::Structural,
            )
            .expect("recovery context is valid"),
        )
        .expect("recovery context attaches");
        migrated.submit(recovery).expect("recovery work persists");

        assert_eq!(
            migrated
                .status(recovery_operation)
                .expect("recovery row loads")
                .kind,
            OperationKind::Recovery
        );
        assert_eq!(
            migrated
                .repository_operation_context(recovery_operation)
                .expect("recovery context loads")
                .repository,
            repository
        );
        migrated.quick_check().expect("migrated catalog validates");
    }

    #[test]
    fn version_two_schema_rejects_tampered_ledger_and_definition() {
        for tamper_schema in [false, true] {
            let temporary = tempdir().expect("temporary directory is available");
            let path = temporary.path().join("operations.sqlite");
            let connection = Connection::open(&path).expect("database opens");
            connection
                .execute_batch(APPLICATION_META_SCHEMA_SQL)
                .expect("application metadata schema creates");
            connection
                .execute_batch(MIGRATIONS_SCHEMA_SQL)
                .expect("migration ledger schema creates");
            let schema = if tamper_schema {
                VERSION_TWO_OPERATIONS_SCHEMA_SQL
                    .replace("CHECK(revision >= 1)", "CHECK(revision >= 0)")
            } else {
                VERSION_TWO_OPERATIONS_SCHEMA_SQL.to_owned()
            };
            connection
                .execute_batch(&schema)
                .expect("version-two operations schema creates");
            connection
                .execute(
                    "INSERT INTO application_meta(key, value) VALUES ('catalog_kind', ?1)",
                    [b"rootlight".as_slice()],
                )
                .expect("catalog identity inserts");
            let checksum = if tamper_schema {
                VERSION_TWO_MIGRATION_CHECKSUM
            } else {
                [0_u8; 32]
            };
            connection
                .execute(
                    "INSERT INTO migrations(migration_id, checksum) VALUES (?1, ?2)",
                    params![VERSION_TWO_MIGRATION_ID, checksum.as_slice()],
                )
                .expect("migration row inserts");
            connection
                .pragma_update(None, "application_id", CATALOG_APPLICATION_ID)
                .expect("application ID writes");
            connection
                .pragma_update(None, "user_version", VERSION_TWO_MIGRATION_ID)
                .expect("version-two marker writes");
            drop(connection);

            assert!(matches!(
                OperationJournal::open(&path),
                Err(OperationError::UnsupportedLegacySchema)
            ));
        }
    }

    #[test]
    fn version_two_rejects_auxiliary_schema_without_partial_migration() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        {
            let connection = Connection::open(&path).expect("database opens");
            connection
                .execute_batch(
                    "CREATE TABLE application_meta (
                        key TEXT PRIMARY KEY NOT NULL,
                        value BLOB NOT NULL,
                        unexpected BLOB
                    ) STRICT;",
                )
                .expect("tampered application metadata schema creates");
            connection
                .execute_batch(MIGRATIONS_SCHEMA_SQL)
                .expect("migration ledger schema creates");
            connection
                .execute_batch(VERSION_TWO_OPERATIONS_SCHEMA_SQL)
                .expect("version-two operations schema creates");
            connection
                .execute(
                    "INSERT INTO application_meta(key, value, unexpected)
                     VALUES ('catalog_kind', ?1, NULL)",
                    [b"rootlight".as_slice()],
                )
                .expect("catalog identity inserts");
            connection
                .execute(
                    "INSERT INTO migrations(migration_id, checksum) VALUES (?1, ?2)",
                    params![
                        VERSION_TWO_MIGRATION_ID,
                        VERSION_TWO_MIGRATION_CHECKSUM.as_slice()
                    ],
                )
                .expect("version-two migration row inserts");
            connection
                .pragma_update(None, "application_id", CATALOG_APPLICATION_ID)
                .expect("application ID writes");
            connection
                .pragma_update(None, "user_version", VERSION_TWO_MIGRATION_ID)
                .expect("version-two marker writes");
        }

        assert!(matches!(
            OperationJournal::open(&path),
            Err(OperationError::UnsupportedLegacySchema)
        ));
        let connection = Connection::open(&path).expect("rejected database reopens");
        assert_eq!(
            pragma_u32(&connection, "user_version").expect("schema version reads"),
            VERSION_TWO_MIGRATION_ID
        );
        assert_eq!(
            normalize_sql(&table_definition(&connection, "operations").expect("schema reads")),
            normalize_sql(VERSION_TWO_OPERATIONS_SCHEMA_SQL)
        );
        assert!(!table_exists(&connection, "operations_v2").expect("table lookup succeeds"));
        assert_eq!(
            migration_ledger(&connection).expect("ledger remains readable"),
            [(VERSION_TWO_MIGRATION_ID, VERSION_TWO_MIGRATION_CHECKSUM)]
        );
    }

    #[test]
    fn version_two_rejects_missing_or_foreign_identity_without_partial_migration() {
        for (label, catalog_kind) in [
            ("missing", None),
            ("foreign", Some(b"another-application".as_slice())),
        ] {
            let temporary = tempdir().expect("temporary directory is available");
            let path = temporary.path().join(format!("{label}.sqlite"));
            {
                let connection = Connection::open(&path).expect("database opens");
                connection
                    .execute_batch(APPLICATION_META_SCHEMA_SQL)
                    .expect("application metadata schema creates");
                connection
                    .execute_batch(MIGRATIONS_SCHEMA_SQL)
                    .expect("migration ledger schema creates");
                connection
                    .execute_batch(VERSION_TWO_OPERATIONS_SCHEMA_SQL)
                    .expect("version-two operations schema creates");
                if let Some(catalog_kind) = catalog_kind {
                    connection
                        .execute(
                            "INSERT INTO application_meta(key, value)
                             VALUES ('catalog_kind', ?1)",
                            [catalog_kind],
                        )
                        .expect("foreign catalog identity inserts");
                }
                connection
                    .execute(
                        "INSERT INTO migrations(migration_id, checksum) VALUES (?1, ?2)",
                        params![
                            VERSION_TWO_MIGRATION_ID,
                            VERSION_TWO_MIGRATION_CHECKSUM.as_slice()
                        ],
                    )
                    .expect("version-two migration row inserts");
                connection
                    .pragma_update(None, "application_id", CATALOG_APPLICATION_ID)
                    .expect("application ID writes");
                connection
                    .pragma_update(None, "user_version", VERSION_TWO_MIGRATION_ID)
                    .expect("version-two marker writes");
            }

            assert!(matches!(
                OperationJournal::open(&path),
                Err(OperationError::UnsupportedLegacySchema)
            ));
            let connection = Connection::open(&path).expect("rejected database reopens");
            assert_eq!(
                pragma_u32(&connection, "user_version").expect("schema version reads"),
                VERSION_TWO_MIGRATION_ID
            );
            assert_eq!(
                normalize_sql(&table_definition(&connection, "operations").expect("schema reads")),
                normalize_sql(VERSION_TWO_OPERATIONS_SCHEMA_SQL)
            );
            assert!(!table_exists(&connection, "operations_v2").expect("table lookup succeeds"));
            assert_eq!(
                migration_ledger(&connection).expect("ledger remains readable"),
                [(VERSION_TWO_MIGRATION_ID, VERSION_TWO_MIGRATION_CHECKSUM)]
            );
            let observed_kind: Option<Vec<u8>> = connection
                .query_row(
                    "SELECT value FROM application_meta WHERE key = 'catalog_kind'",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .expect("catalog identity remains readable");
            assert_eq!(observed_kind.as_deref(), catalog_kind);
        }
    }

    #[test]
    fn version_two_migration_does_not_invent_retry_intent() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let submitted = OperationSubmission::new(
            operation(23),
            OperationKind::ControlProbe,
            PlanHash::from_bytes([8; 32]),
            ClientInstanceId::new([9; 16]).expect("client identity is valid"),
            true,
            Some(4_000_000_000_000),
            None,
        )
        .expect("submission is valid");
        {
            let connection = Connection::open(&path).expect("database opens");
            for statement in [
                APPLICATION_META_SCHEMA_SQL,
                MIGRATIONS_SCHEMA_SQL,
                VERSION_TWO_OPERATIONS_SCHEMA_SQL,
            ] {
                connection
                    .execute_batch(statement)
                    .expect("version-two schema creates");
            }
            connection
                .execute(
                    "INSERT INTO application_meta(key, value) VALUES ('catalog_kind', ?1)",
                    [b"rootlight".as_slice()],
                )
                .expect("catalog identity inserts");
            connection
                .execute(
                    "INSERT INTO migrations(migration_id, checksum) VALUES (?1, ?2)",
                    params![
                        VERSION_TWO_MIGRATION_ID,
                        VERSION_TWO_MIGRATION_CHECKSUM.as_slice(),
                    ],
                )
                .expect("version-two ledger inserts");
            connection
                .execute(
                    "INSERT INTO operations (
                        operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                        lease_expires_unix_ms, state, stage, cancellation_requested,
                        cancellation_reason, recovery_class, revision, completed, total,
                        error_json, sequence
                     ) VALUES (?1, 'control_probe', ?2, ?3, 1, ?4, NULL, 'succeeded',
                               'cleanup', 0, NULL, 'not_applicable', 1, 1, 1, NULL, 1)",
                    params![
                        submitted.operation.as_bytes().as_slice(),
                        submitted.plan_hash.as_bytes().as_slice(),
                        submitted.owner.as_bytes().as_slice(),
                        u64_to_i64(submitted.deadline_unix_ms.expect("deadline exists"))
                            .expect("deadline fits SQLite"),
                    ],
                )
                .expect("version-two row inserts");
            connection
                .pragma_update(None, "application_id", CATALOG_APPLICATION_ID)
                .expect("application marker writes");
            connection
                .pragma_update(None, "user_version", VERSION_TWO_MIGRATION_ID)
                .expect("version-two marker writes");
        }

        let journal = OperationJournal::open(&path).expect("version-two schema migrates");
        assert_eq!(
            journal
                .submit(submitted)
                .expect("exact retry remains compatible")
                .operation,
            journal
                .status(submitted.operation)
                .expect("existing row loads")
        );
        assert!(matches!(
            journal.submit_with_deadline_retry(
                OperationSubmission {
                    deadline_unix_ms: Some(4_000_000_000_100),
                    ..submitted
                },
                DeadlineRetry::ReanchoredRelative { timeout_ms: 100 },
            ),
            Err(OperationError::SubmissionConflict)
        ));
        let connection = journal.lock_connection().expect("catalog lock is healthy");
        assert_eq!(
            load_relative_timeout_intent(&connection, submitted.operation)
                .expect("retry intent reads"),
            None
        );
        assert_eq!(
            table_columns(&connection).expect("operation columns read"),
            [
                "operation",
                "kind",
                "plan_hash",
                "owner",
                "detached",
                "deadline_unix_ms",
                "lease_expires_unix_ms",
                "state",
                "stage",
                "cancellation_requested",
                "cancellation_reason",
                "recovery_class",
                "revision",
                "completed",
                "total",
                "error_json",
                "sequence",
                "peak_rss_bytes",
                "written_bytes",
            ]
        );
        assert_eq!(
            pragma_u32(&connection, "user_version").expect("schema version reads"),
            OPERATION_SCHEMA_VERSION
        );
    }

    #[test]
    fn prototype_schema_migrates_and_future_schema_is_rejected() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        {
            let connection = Connection::open(&path).expect("database opens");
            connection
                .execute_batch(
                    "CREATE TABLE operations (
                        operation BLOB PRIMARY KEY NOT NULL CHECK(length(operation) = 16),
                        state TEXT NOT NULL,
                        revision INTEGER NOT NULL CHECK(revision >= 1),
                        completed INTEGER NOT NULL CHECK(completed >= 0),
                        total INTEGER NOT NULL CHECK(total >= 0),
                        error_json TEXT,
                        sequence INTEGER NOT NULL UNIQUE
                     );",
                )
                .expect("prototype schema creates");
            connection
                .execute(
                    "INSERT INTO operations VALUES (?1, 'running', 1, 0, 0, NULL, 1)",
                    [operation(21).as_bytes().as_slice()],
                )
                .expect("prototype row inserts");
        }
        let migrated = OperationJournal::open(&path).expect("prototype migrates");
        let record = migrated.status(operation(21)).expect("migrated row loads");
        assert_eq!(record.kind, OperationKind::ControlProbe);
        assert_eq!(record.state, OperationState::Interrupted);
        drop(migrated);

        let connection = Connection::open(&path).expect("database reopens");
        connection
            .pragma_update(None, "user_version", OPERATION_SCHEMA_VERSION + 1)
            .expect("future version writes");
        drop(connection);
        assert!(matches!(
            OperationJournal::open(&path),
            Err(OperationError::UnsupportedSchemaVersion { .. })
        ));
    }

    #[test]
    fn sqlite_busy_and_locked_failures_map_to_stable_busy() {
        for code in [
            rusqlite::ffi::ErrorCode::DatabaseBusy,
            rusqlite::ffi::ErrorCode::DatabaseLocked,
        ] {
            let source = rusqlite::ffi::Error {
                code,
                extended_code: 0,
            };
            assert!(matches!(
                map_sqlite_error(rusqlite::Error::SqliteFailure(source, None)),
                OperationError::Busy
            ));
        }
    }

    #[test]
    fn read_only_counts_report_active_persistent_operations() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let journal = OperationJournal::open(&path).expect("catalog opens");
        let queued = operation(61);
        let running = operation(62);
        let cancelling = operation(63);
        for operation in [queued, running, cancelling] {
            journal.enqueue(operation).expect("operation enqueues");
        }
        journal
            .start_execution(running)
            .expect("running operation starts");
        journal
            .start_execution(cancelling)
            .expect("cancelling operation starts");
        journal
            .request_cancellation(
                cancelling,
                CancellationAuthority::Internal(InternalCancellationAuthority::ClientDisconnect),
            )
            .expect("cancellation commits");

        let counts = OperationJournal::counts_path_with_timeout(&path, Duration::from_secs(1))
            .expect("read-only counts load");

        assert_eq!(
            counts,
            OperationCounts {
                queued: 1,
                running: 1,
                cancelling: 1,
            }
        );
        assert_eq!(counts, journal.counts().expect("writer counts load"));
    }

    #[test]
    fn read_only_counts_reject_zero_and_expired_budgets_before_opening() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("missing.sqlite");

        assert!(matches!(
            OperationJournal::counts_path_with_timeout(&path, Duration::ZERO),
            Err(OperationError::DiagnosticTimedOut)
        ));
        assert!(matches!(
            OperationJournal::counts_path_until(
                &path,
                Instant::now()
                    .checked_sub(Duration::from_millis(1))
                    .expect("test instant subtracts"),
            ),
            Err(OperationError::DiagnosticTimedOut)
        ));
        assert!(!path.exists());
    }

    #[test]
    fn read_only_counts_reject_foreign_and_tampered_catalogs() {
        let temporary = tempdir().expect("temporary directory is available");
        let foreign_path = temporary.path().join("foreign.sqlite");
        {
            let connection = Connection::open(&foreign_path).expect("foreign database opens");
            connection
                .execute_batch("CREATE TABLE unrelated(value TEXT NOT NULL);")
                .expect("foreign schema creates");
        }
        assert!(matches!(
            OperationJournal::counts_path_with_timeout(&foreign_path, Duration::from_secs(1)),
            Err(OperationError::ForeignCatalog)
        ));

        let tampered_path = temporary.path().join("tampered.sqlite");
        drop(OperationJournal::open(&tampered_path).expect("catalog creates"));
        {
            let connection = Connection::open(&tampered_path).expect("catalog reopens");
            connection
                .execute_batch(
                    "ALTER TABLE operations RENAME TO operations_original;
                     CREATE TABLE operations(value TEXT);",
                )
                .expect("schema is tampered");
        }
        assert!(matches!(
            OperationJournal::counts_path_with_timeout(&tampered_path, Duration::from_secs(1)),
            Err(OperationError::CorruptSchema)
        ));
    }

    #[test]
    fn read_only_counts_do_not_interrupt_a_live_writer() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let journal = Arc::new(OperationJournal::open(&path).expect("catalog opens"));
        let operation = operation(64);
        journal.enqueue(operation).expect("operation enqueues");
        journal
            .start_execution(operation)
            .expect("operation starts");
        let (committed_tx, committed_rx) = std::sync::mpsc::sync_channel(0);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
        journal
            .install_cancellation_signal_hook(committed_tx, release_rx)
            .expect("cancellation hook installs");
        let cancellation_journal = Arc::clone(&journal);
        let cancellation = thread::spawn(move || {
            cancellation_journal.request_cancellation(
                operation,
                CancellationAuthority::Internal(InternalCancellationAuthority::ClientDisconnect),
            )
        });
        committed_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("writer commits before signalling");
        assert!(matches!(
            journal.connection.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ));

        let counts = OperationJournal::counts_path_until(
            &path,
            Instant::now()
                .checked_add(Duration::from_secs(1))
                .expect("test deadline is representable"),
        )
        .expect("read-only counts load while writer is live");

        assert_eq!(
            counts,
            OperationCounts {
                queued: 0,
                running: 0,
                cancelling: 1,
            }
        );
        release_tx.send(()).expect("writer signalling resumes");
        let outcome = cancellation
            .join()
            .expect("writer thread joins")
            .expect("writer completes after the read");
        assert!(outcome.accepted());
        assert_eq!(outcome.operation.state, OperationState::Cancelling);
    }

    #[test]
    fn read_only_quick_check_uses_an_independent_catalog_connection() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let journal = OperationJournal::open(&path).expect("catalog opens");
        let connection = journal.lock_connection().expect("catalog lock is healthy");

        OperationJournal::quick_check_path(&path).expect("read-only quick check passes");
        drop(connection);
        journal
            .quick_check()
            .expect("writer connection remains healthy");
    }

    #[test]
    fn persistent_open_rejects_oversized_catalog_files_before_sqlite() {
        let temporary = tempdir().expect("temporary directory is available");
        for (name, suffix, maximum) in [
            ("oversized-main.sqlite", None, MAX_CATALOG_BYTES),
            ("oversized-wal.sqlite", Some("-wal"), MAX_CATALOG_WAL_BYTES),
            ("oversized-shm.sqlite", Some("-shm"), MAX_CATALOG_SHM_BYTES),
        ] {
            let path = temporary.path().join(name);
            let artifact =
                suffix.map_or_else(|| path.clone(), |suffix| sqlite_sidecar_path(&path, suffix));
            File::create(&artifact)
                .and_then(|file| file.set_len(maximum + 1))
                .expect("oversized sparse fixture creates");

            let error = OperationJournal::open(&path).expect_err("oversized catalog is rejected");
            assert!(matches!(error, OperationError::CatalogTooLarge));
            assert!(!error.to_string().contains(name));
            assert!(matches!(
                OperationJournal::quick_check_path(&path),
                Err(OperationError::CatalogTooLarge)
            ));
        }
    }

    #[test]
    fn catalog_row_limit_bounds_reopen_and_new_submission() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let journal = OperationJournal::open(&path).expect("catalog opens");
        {
            let connection = journal.lock_connection().expect("catalog lock is healthy");
            insert_generated_operations(&connection, MAX_OPERATION_ROWS, OperationState::Succeeded);
        }
        assert!(matches!(
            journal.submit(OperationSubmission::control_probe(OperationId::from_bytes(
                [0xff; 16]
            ))),
            Err(OperationError::CatalogRowLimitExceeded)
        ));
        {
            let connection = journal.lock_connection().expect("catalog lock is healthy");
            connection
                .execute(
                    "INSERT INTO operations (
                        operation, kind, plan_hash, owner, detached, deadline_unix_ms,
                        lease_expires_unix_ms, state, stage, cancellation_requested,
                        cancellation_reason, recovery_class, revision, completed, total,
                        error_json, sequence
                     ) VALUES (?1, 'control_probe', zeroblob(32), zeroblob(16), 1,
                               NULL, NULL, 'succeeded', 'accepted', 0, NULL,
                               'not_applicable', 1, 0, 0, NULL, ?2)",
                    params![
                        [0xff_u8; 16].as_slice(),
                        i64::try_from(MAX_OPERATION_ROWS + 1).expect("row limit fits SQLite")
                    ],
                )
                .expect("hostile overflow row inserts");
        }
        drop(journal);

        assert!(matches!(
            OperationJournal::open(&path),
            Err(OperationError::CatalogRowLimitExceeded)
        ));
        // Use an explicit generous budget here: this asserts limit detection, not
        // the fail-fast default. Revalidating a full catalog can exceed the 250ms
        // CATALOG_BUSY_TIMEOUT on slow or loaded runners, which would surface as a
        // timeout and make the assertion flaky. The default budget's timing
        // behavior is covered by the dedicated quick-check timing tests below.
        assert!(matches!(
            OperationJournal::quick_check_path_with_timeout(&path, Duration::from_secs(5)),
            Err(OperationError::CatalogRowLimitExceeded)
        ));
    }

    #[test]
    fn read_only_quick_check_honors_zero_timeout_before_opening() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        OperationJournal::open(&path).expect("catalog opens");

        assert!(matches!(
            OperationJournal::quick_check_path_with_timeout(&path, Duration::ZERO),
            Err(OperationError::DiagnosticTimedOut)
        ));
    }

    #[test]
    fn read_only_quick_check_rejects_an_expired_absolute_deadline() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        File::create(&path)
            .and_then(|file| file.set_len(MAX_CATALOG_BYTES + 1))
            .expect("oversized sparse fixture creates");

        assert!(matches!(
            OperationJournal::quick_check_path_until(
                &path,
                Instant::now()
                    .checked_sub(Duration::from_millis(1))
                    .expect("test instant subtracts"),
            ),
            Err(OperationError::DiagnosticTimedOut)
        ));
    }

    #[test]
    fn read_only_quick_check_caps_nonzero_lock_contention_to_the_caller_budget() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        OperationJournal::open(&path).expect("catalog opens");
        let lock = Connection::open(&path).expect("contending connection opens");
        lock.busy_timeout(Duration::ZERO)
            .expect("lock connection timeout configures");
        lock.execute_batch("PRAGMA journal_mode = DELETE; BEGIN EXCLUSIVE;")
            .expect("exclusive catalog lock starts");
        let budget = Duration::from_millis(25);
        let started = Instant::now();

        let result = OperationJournal::quick_check_path_with_timeout(&path, budget);
        let elapsed = started.elapsed();

        assert!(
            matches!(
                result,
                Err(OperationError::Busy | OperationError::DiagnosticTimedOut)
            ),
            "unexpected contention result: {result:?}"
        );
        assert!(
            elapsed < Duration::from_millis(150),
            "caller budget took {elapsed:?}"
        );
        drop(lock);
    }

    #[test]
    fn catalog_bootstrap_records_identity_and_defensive_policy() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let journal = OperationJournal::open(&path).expect("catalog opens");

        journal.quick_check().expect("catalog validates");
        let connection = journal.lock_connection().expect("catalog lock is healthy");
        assert_eq!(
            pragma_u32(&connection, "application_id").expect("application ID reads"),
            CATALOG_APPLICATION_ID
        );
        assert_eq!(
            pragma_u32(&connection, "user_version").expect("schema version reads"),
            OPERATION_SCHEMA_VERSION
        );
        assert_eq!(
            catalog_storage(&connection).expect("storage mode reads"),
            CatalogStorage::Persistent
        );
        assert_eq!(
            connection
                .query_row("PRAGMA synchronous", [], |row| row.get::<_, i64>(0))
                .expect("synchronous policy reads"),
            2
        );
        assert_eq!(
            connection
                .query_row("PRAGMA trusted_schema", [], |row| row.get::<_, i64>(0))
                .expect("trusted schema policy reads"),
            0
        );
        assert!(
            connection
                .db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE)
                .expect("defensive mode reads")
        );
        assert_eq!(
            connection
                .query_row(
                    "SELECT value FROM application_meta WHERE key = 'sqlite_version'",
                    [],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .expect("SQLite version metadata reads"),
            rusqlite::version().as_bytes()
        );
        assert_eq!(
            connection
                .query_row(
                    "SELECT checksum FROM migrations WHERE migration_id = ?1",
                    [OPERATION_SCHEMA_MIGRATION_ID],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .expect("migration checksum reads"),
            OPERATION_SCHEMA_MIGRATION_CHECKSUM
        );
        assert_eq!(
            migration_ledger(&connection).expect("complete ledger reads"),
            [
                (VERSION_TWO_MIGRATION_ID, VERSION_TWO_MIGRATION_CHECKSUM),
                (VERSION_THREE_MIGRATION_ID, VERSION_THREE_MIGRATION_CHECKSUM),
                (VERSION_FOUR_MIGRATION_ID, VERSION_FOUR_MIGRATION_CHECKSUM),
                (
                    OPERATION_SCHEMA_MIGRATION_ID,
                    OPERATION_SCHEMA_MIGRATION_CHECKSUM
                ),
            ]
        );
    }

    #[test]
    fn catalog_bootstrap_rejects_foreign_and_tampered_databases() {
        let temporary = tempdir().expect("temporary directory is available");
        let foreign_path = temporary.path().join("foreign.sqlite");
        {
            let connection = Connection::open(&foreign_path).expect("foreign database opens");
            connection
                .execute_batch("CREATE TABLE unrelated(value TEXT NOT NULL);")
                .expect("foreign schema creates");
        }
        assert!(matches!(
            OperationJournal::open(&foreign_path),
            Err(OperationError::ForeignCatalog)
        ));

        let checksum_path = temporary.path().join("checksum.sqlite");
        drop(OperationJournal::open(&checksum_path).expect("catalog creates"));
        {
            let connection = Connection::open(&checksum_path).expect("catalog reopens");
            connection
                .execute(
                    "UPDATE migrations SET checksum = zeroblob(32) WHERE migration_id = ?1",
                    [OPERATION_SCHEMA_MIGRATION_ID],
                )
                .expect("checksum is tampered");
        }
        assert!(matches!(
            OperationJournal::open(&checksum_path),
            Err(OperationError::MigrationChecksumMismatch)
        ));

        let missing_history_path = temporary.path().join("missing-history.sqlite");
        drop(OperationJournal::open(&missing_history_path).expect("catalog creates"));
        {
            let connection = Connection::open(&missing_history_path).expect("catalog reopens");
            connection
                .execute(
                    "DELETE FROM migrations WHERE migration_id = ?1",
                    [VERSION_TWO_MIGRATION_ID],
                )
                .expect("historical migration row is deleted");
        }
        assert!(matches!(
            OperationJournal::open(&missing_history_path),
            Err(OperationError::MigrationChecksumMismatch)
        ));

        let unexpected_history_path = temporary.path().join("unexpected-history.sqlite");
        drop(OperationJournal::open(&unexpected_history_path).expect("catalog creates"));
        {
            let connection = Connection::open(&unexpected_history_path).expect("catalog reopens");
            connection
                .execute(
                    "INSERT INTO migrations(migration_id, checksum) VALUES (99, zeroblob(32))",
                    [],
                )
                .expect("unexpected migration row inserts");
        }
        assert!(matches!(
            OperationJournal::open(&unexpected_history_path),
            Err(OperationError::MigrationChecksumMismatch)
        ));

        let schema_path = temporary.path().join("schema.sqlite");
        drop(OperationJournal::open(&schema_path).expect("catalog creates"));
        {
            let connection = Connection::open(&schema_path).expect("catalog reopens");
            connection
                .execute_batch(
                    "ALTER TABLE operations RENAME TO operations_original;
                     CREATE TABLE operations(value TEXT);",
                )
                .expect("schema is tampered");
        }
        assert!(matches!(
            OperationJournal::open(&schema_path),
            Err(OperationError::CorruptSchema)
        ));

        let application_path = temporary.path().join("application.sqlite");
        drop(OperationJournal::open(&application_path).expect("catalog creates"));
        {
            let connection = Connection::open(&application_path).expect("catalog reopens");
            connection
                .pragma_update(None, "application_id", CATALOG_APPLICATION_ID + 1)
                .expect("application ID is tampered");
        }
        assert!(matches!(
            OperationJournal::open(&application_path),
            Err(OperationError::ForeignCatalog)
        ));
    }

    #[test]
    fn catalog_authorizer_denies_attachments_temp_schema_and_virtual_tables() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let journal = OperationJournal::open(&path).expect("catalog opens");
        let connection = journal.lock_connection().expect("catalog lock is healthy");

        assert!(
            connection
                .execute_batch("ATTACH ':memory:' AS other;")
                .is_err()
        );
        assert!(
            connection
                .execute_batch("CREATE TEMP TABLE forbidden(value INTEGER);")
                .is_err()
        );
        assert!(
            connection
                .execute_batch("CREATE VIRTUAL TABLE forbidden USING fts5(value);")
                .is_err()
        );
        assert!(
            connection
                .query_row(
                    "SELECT 1 FROM pragma_database_list WHERE name = 'other'",
                    [],
                    |_| Ok(()),
                )
                .optional()
                .expect("attached database list reads")
                .is_none()
        );
    }

    #[test]
    fn failed_public_error_survives_journal_restart() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let expected = PublicError::builder(ErrorCode::Internal, "operation failed")
            .operation(operation(22))
            .build()
            .expect("public error builds");
        {
            let journal = OperationJournal::open(&path).expect("journal opens");
            journal.enqueue(operation(22)).expect("operation enqueues");
            journal
                .transition(operation(22), OperationState::Failed, Some(&expected))
                .expect("operation fails");
        }
        let reopened = OperationJournal::open(&path).expect("journal reopens");
        let actual = reopened.status(operation(22)).expect("status loads");
        assert_eq!(actual.error, Some(expected));
        assert!(actual.has_persisted_error);
    }

    #[test]
    fn recent_terminal_records_are_bounded_newest_first_and_restart_safe() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("operations.sqlite");
        let expected_error = PublicError::builder(ErrorCode::Internal, "operation failed")
            .operation(operation(22))
            .build()
            .expect("public error builds");
        {
            let journal = OperationJournal::open(&path).expect("journal opens");
            for seed in 20..=22 {
                journal
                    .enqueue(operation(seed))
                    .expect("operation enqueues");
                journal
                    .start_execution(operation(seed))
                    .expect("operation starts");
                if seed == 22 {
                    journal
                        .transition(
                            operation(seed),
                            OperationState::Failed,
                            Some(&expected_error),
                        )
                        .expect("operation fails");
                } else {
                    journal
                        .transition(operation(seed), OperationState::Succeeded, None)
                        .expect("operation succeeds");
                }
            }
        }

        let reopened = OperationJournal::open(&path).expect("journal reopens");
        let records = reopened
            .recent_terminal(2)
            .expect("recent terminal records load");
        assert_eq!(
            records
                .iter()
                .map(|record| record.operation)
                .collect::<Vec<_>>(),
            vec![operation(22), operation(21)]
        );
        assert_eq!(records[0].error, Some(expected_error));
        assert!(records[0].has_persisted_error);
        assert!(
            reopened
                .recent_terminal(0)
                .expect("zero-sized snapshot loads")
                .is_empty()
        );
    }

    #[test]
    fn support_snapshot_reports_bounded_catalog_allocation() {
        let journal = OperationJournal::open_in_memory().expect("journal opens");
        let snapshot = journal.support_snapshot().expect("support snapshot loads");

        assert_eq!(snapshot.schema_version, OPERATION_SCHEMA_VERSION);
        assert!(!snapshot.sqlite_version.is_empty());
        assert!(!snapshot.persistent);
        assert!(snapshot.page_size_bytes > 0);
        assert!(snapshot.page_count > 0);
        assert_eq!(
            snapshot.allocated_bytes,
            snapshot.page_size_bytes * snapshot.page_count
        );
        assert_eq!(snapshot.maximum_catalog_bytes, MAX_CATALOG_BYTES);
        assert_eq!(snapshot.maximum_wal_bytes, MAX_CATALOG_WAL_BYTES);
        assert_eq!(snapshot.maximum_shm_bytes, MAX_CATALOG_SHM_BYTES);
    }

    #[cfg(unix)]
    #[test]
    fn catalog_writer_lock_rejects_public_or_linked_artifacts() {
        use std::{
            fs,
            os::unix::fs::{PermissionsExt as _, symlink},
        };

        let temporary = tempdir().expect("temporary directory is available");
        let public_path = temporary.path().join("public.lock");
        fs::write(&public_path, b"").expect("lock fixture writes");
        fs::set_permissions(&public_path, fs::Permissions::from_mode(0o644))
            .expect("public permissions set");
        assert!(matches!(
            CatalogWriterLock::acquire(&public_path, [1; 16]),
            Err(OperationError::InsecureLockFile)
        ));

        let target = temporary.path().join("target.lock");
        fs::write(&target, b"").expect("target writes");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600))
            .expect("private permissions set");
        let linked = temporary.path().join("linked.lock");
        symlink(target, &linked).expect("link creates");
        assert!(matches!(
            CatalogWriterLock::acquire(&linked, [1; 16]),
            Err(OperationError::LockIo(_))
        ));
    }

    #[test]
    fn catalog_writer_lock_is_exclusive_and_reuses_persistent_file() {
        let temporary = tempdir().expect("temporary directory is available");
        let path = temporary.path().join("writer.lock");
        let first = CatalogWriterLock::acquire(&path, [1; 16]).expect("first lock succeeds");
        assert!(matches!(
            CatalogWriterLock::acquire(&path, [2; 16]),
            Err(OperationError::WriterBusy)
        ));
        drop(first);
        assert!(path.exists());
        let _second = CatalogWriterLock::acquire(&path, [2; 16]).expect("second lock succeeds");
    }
}
