//! Typed production mapping between the MCP tool catalog and a daemon client port.
//!
//! The port supplies facts absent from the current client DTOs so this layer
//! never fabricates index-plan, freshness, coverage, cache, or trace metadata.

use std::{
    collections::BTreeSet,
    fmt,
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

use rootlight_agent::{
    batch::{
        BatchExecutionError, BatchOrchestrationError, BatchPlan, BatchPublicErrors, BatchService,
        BatchValidationError, StaticBatchPlan, mcp_tool_for_batch,
        resolve_dependencies as resolve_batch_dependencies,
    },
    change::{
        PlanChangeError, PlanChangePort, PlanChangePortOutput, PlanChangeRequest, PlanChangeResult,
        PlanChangeService, PlanChangeServiceError, PlanImpactResult, normalize_plan_change,
    },
    context_continuation::{
        ContextContinuationBinding, ContextContinuationCodec, ContextContinuationError,
        ContextContinuationState,
    },
    context_evidence::{
        ContextEvidenceCallContext, ContextEvidencePort, ContextEvidencePortError,
        ContextEvidencePortErrorKind, EvidenceAnchor, EvidenceProvider, EvidenceProviderInvocation,
        EvidenceProviderObservation, EvidenceProviderObservationKind, EvidenceProviderOutput,
    },
    context_pack::{ContextPackService, ContextPackServiceError},
    context_pack_request::CanonicalContextPackRequest,
    policy::{BudgetCharge, BudgetLimits, is_compact_profile},
    port::{
        AgentCallContext, AgentIdentityRequest, AgentPortError, AgentPortFuture,
        AgentResolutionContext, AgentResolvedIdentity, AgentToolPort, AgentToolRequest,
    },
};
use rootlight_client::{
    self as client, CodeLocate, LocateMode, RepositoryCatalogPage, RepositoryIndex,
    RepositoryOperationAction, RepositoryOperationStatus, RepositoryStatus, SourceRead,
    SymbolExplain,
};
use rootlight_ids::{GenerationId, OperationId, RepositoryId, SymbolId};
use rootlight_ir::{EntityKind as IrEntityKind, LineRange, SourceRef, SourceSpan};
use rootlight_mcp_contract::change::{
    ArchitectureDelta, BreakingCandidate, ChangeClassification, ChangeImpactData,
    ChangeImpactInput, ChangePlanStep, CompareChangeKind, ContextPackRequest, HistoryCompareData,
    HistoryCompareInput, ImpactEntry, ImpactGroup, ImpactRiskSummary, LineageMatch, MatchedStates,
    PlanChangeInput, PlanDecision, PlanObjective, PlanSymbolTarget, PlanTargetSelector, RankedTest,
    RelationPolicy, ResolvedChange, RevisionSelector, RiskLevel, SemanticChange,
    SemanticChangeKind, ServiceImpact, ServiceImpactKind, TestCandidate, TestCoverageStrategy,
    TestGap, TestKind, TestsSelectData, TestsSelectInput,
};
use rootlight_mcp_contract::intent::{
    ArchitectureCommunity, ArchitectureComponent, ArchitectureConnection, ArchitectureCyclesData,
    ArchitectureCyclesInput, ArchitectureDetail, ArchitectureOverviewData,
    ArchitectureOverviewInput, ArchitectureView, BlindSpot, CodeDeadData, CodeDeadInput,
    CycleBreakCandidate, CycleLevel, CycleRankBy, DeadCandidate, DeadClassification,
    DeadReachabilitySummary, DerivedViewInfo, Direction, EntryPointPolicy, EntryPointPolicyKind,
    EntryPointSummary, FlowTraceData, FlowTraceInput, FrontierSummary, Hotspot, MinimalCycle,
    NamedEntryPointPolicy, NodeSelector, RelationKind, RelationProjection, RelationshipGroup,
    RelationshipTarget, RelationshipTotals, RuleSummary, ServedCycleProjection,
    StronglyConnectedComponent, SymbolRelationshipsData, SymbolRelationshipsInput, TraceEdge,
    TracePath,
};
use rootlight_mcp_contract::source_text::{
    LosslessContentEncoding, SourceChunkV1_3, SourceReadDataV1_3, SourceReadInputV1_3,
    SourceTextChunk, SourceTextEncoding,
};
use rootlight_mcp_contract::{
    DetailKey, ErrorCode, ExposureProfile, GenerationSelector, McpPublicError, McpTool, NextAction,
    PublicError, PublicErrorBuildError, PublicValue, RepoIndexInput, RepositorySelector, SafeLabel,
    SchemaVersion, SourceFreeMessage, SourceReadInput, SymbolExplainInput, ToolResponse,
    TrustClassification, VerticalTool,
    batch::{BatchResponseProfilePolicy, batch_descriptor},
    completeness::{
        CompletenessState, ContinuationAvailability, ContinuationGuidance,
        LimitingResource as ContractLimitingResource,
        LimitingResourceKind as ContractLimitingResourceKind, ResultCompleteness,
    },
    conditional_activity::{
        CodeLocateDataV1_10 as CodeLocateData, ConditionalActivityAssessment,
        ConditionalActivityBasis, ConditionalActivityInventory, ConditionalActivityReason,
        ConditionalActivityScope, ConditionalActivityState, SourceReadDataV1_2 as SourceReadData,
        is_conditional_activity_language,
    },
    context::{
        BatchOperationResult, BatchOperationStatus, BatchStatus, BatchTool, ColumnSchema,
        ColumnType, ContextPackData, ContextPackInput, PlanExplanation, QueryAdvancedData,
        QueryAdvancedInput, QueryBatchData, QueryBatchInput, QueryCompleteness,
    },
    error_definition,
    pagination::{AuthenticatedCursor, CursorContext},
    repository::{
        CatalogEnvelope, CatalogSnapshotId, CoverageDetail, CoverageReport, FreshnessRequirement,
        GenerationPublicationState, LanguageCoverageReport, LogicalSnapshotIdentity,
        LogicalSnapshotSchemaVersion, OperationSummary, RepoListData, RepoListInput,
        RepoListSchemaVersion, RepoStatusData, RepoStatusInput, RepoStatusReadEnvelope,
        RepoStatusSchemaVersion, RepositoryEntry, RepositoryState,
    },
    vertical::{
        ActiveGeneration, AnalysisTier, CacheStatus, CodeLocateInput, ContinuationCursor,
        CoverageSummary, DetailHandle, Diagnostic, EntityKind, Freshness, GenerationSummary,
        IndexMode, IndexPlanScope, IndexPlanSummary, LanguageCoverage, LocateReason, LocatedItem,
        OperationAction, OperationAffectedAnalysisUnitIds, OperationAffectedFileIds,
        OperationBuildStrategy, OperationDetailV1_6 as CurrentOperationDetail,
        OperationFactWorkCause, OperationFactWorkDisposition, OperationFallbackReason,
        OperationIncrementalEvidenceV1_6 as OperationIncrementalEvidence,
        OperationIncrementalFactWorkEvidence,
        OperationInvalidationTraceV1_6 as OperationInvalidationTrace,
        OperationNormalizedFactDomain, OperationNormalizedFactWorkCollection,
        OperationNormalizedFactWorkGroup, OperationPlannedFactDomain,
        OperationPlannedFactWorkCollection, OperationPlannedFactWorkGroup, OperationPlanning,
        OperationPlanningDependencyKey, OperationPlanningDependencyKeys, OperationProgress,
        OperationResourcesV1_2 as OperationResources, OperationSchemaVersion, OperationState,
        OperationStatusData, OperationStatusInput, OperationStatusSchemaVersion,
        OperationStatusSuccess, ProvenanceLevel, ProvenanceSummary, QueryInterpretation,
        ReadEnvelope, RepoIndexDataV1_1 as RepoIndexData, RepoIndexSuccessV1_3 as RepoIndexSuccess,
        RequiredNullable, ResolvedRepository, ResponseBudget, ResponseProfile, ResponseWarning,
        ScopeSelector, SearchMode, SourceChunk, SourceElision, SourceEncoding,
        SourceEncodingRequest, SourceReadSelector, StaleSourceReference, SymbolExplainData,
        SymbolExplanation, UsageSummary,
    },
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::advanced::{
    AdvancedQueryError, AdvancedQueryPlan, MAX_ADVANCED_TRAVERSAL, bind_query_parameters,
};
use crate::{
    RequestCancellation, ToolExecutionError, ToolExecutionFailure, ToolExecutionFuture,
    ToolExecutor,
    error_mapping::{
        MappedDomainFailure, public_error as mapped_public_error, public_error_with_details,
    },
    tools::{
        CapabilityBindingPolicy, MaterializedInputError, MaterializedToolValidator,
        validate_capability_input,
    },
};

const DEFAULT_LOCATE_RESULTS: u16 = 20;
const MAX_LOCATE_LANGUAGES: usize = 32;
const MAX_LOCATE_LANGUAGE_BYTES: usize = 64;
const DEFAULT_ADVANCED_RESULTS: u16 = 100;
const ANALYTICAL_TRANSPORT_OVERHEAD: Duration = Duration::from_secs(1);
const ANALYTICAL_WORK_DURATION: Duration = Duration::from_secs(2);
#[cfg(test)]
const INVALID_ARGUMENT_MESSAGE: &str = error_definition(ErrorCode::InvalidArgument).message;
#[cfg(test)]
const UNSUPPORTED_MESSAGE: &str = error_definition(ErrorCode::UnsupportedCapability).message;
const BATCH_OPERATION_FAILED_MESSAGE: &str = "batch operation failed";

#[derive(Debug, Clone, Copy)]
struct AnalyticalBudget {
    limits: BudgetLimits,
    options: client::RequestOptions,
    source_duration: Option<bool>,
}

impl AnalyticalBudget {
    fn new(requested: Option<&ResponseBudget>) -> Result<Self, ToolExecutionError> {
        Self::validate(requested)?;
        let limits = BudgetLimits::server_ceiling().constrained_by_response_budget(requested);
        Self::from_limits(limits)
    }

    fn projected_response_options(self) -> Result<client::RequestOptions, ToolExecutionError> {
        let mut maximums = self.limits.maximums();
        // The rich daemon DTO precedes the public projection. Its transport
        // allowance uses the existing JSON bound while final shaping retains
        // the caller's output-token limit and all server ceilings.
        maximums.tokens = maximums
            .tokens
            .max(maximums.json_bytes)
            .min(BudgetLimits::server_ceiling().maximums().tokens);
        Self::from_limits_with_source_duration(
            BudgetLimits::from_maximums(maximums),
            self.source_duration,
        )
        .map(|budget| budget.options)
    }

    fn with_source_limit(
        requested: Option<&ResponseBudget>,
        source_bytes: Option<u32>,
    ) -> Result<Self, ToolExecutionError> {
        Self::validate(requested)?;
        let limits = BudgetLimits::server_ceiling().constrained_by_response_budget(requested);
        let mut maximums = limits.maximums();
        if let Some(source_bytes) = source_bytes {
            maximums.source_bytes = maximums.source_bytes.min(u64::from(source_bytes));
        }
        Self::from_source_limits(
            BudgetLimits::from_maximums(maximums),
            requested.is_some_and(|budget| budget.timeout_ms.is_some()),
        )
    }

    fn new_source(requested: Option<&ResponseBudget>) -> Result<Self, ToolExecutionError> {
        Self::with_source_limit(requested, None)
    }

    fn validate(requested: Option<&ResponseBudget>) -> Result<(), ToolExecutionError> {
        if requested.is_some_and(|budget| budget.evidence_level.is_some()) {
            return Err(unsupported_field("budget"));
        }
        Ok(())
    }

    fn from_limits(limits: BudgetLimits) -> Result<Self, ToolExecutionError> {
        Self::from_limits_with_source_duration(limits, None)
    }

    fn from_source_limits(
        limits: BudgetLimits,
        explicit: bool,
    ) -> Result<Self, ToolExecutionError> {
        Self::from_limits_with_source_duration(limits, Some(explicit))
    }

    fn from_limits_with_source_duration(
        limits: BudgetLimits,
        source_duration: Option<bool>,
    ) -> Result<Self, ToolExecutionError> {
        let maximums = limits.maximums();
        // Queueing, IPC, and mapping use the outer allowance. Ordinary daemon
        // work retains the two-second engine policy; explicit full-source
        // verification separately admits the caller's duration up to the
        // existing protocol maximum.
        let inclusive_duration = Duration::from_millis(maximums.time_ms);
        let execution_duration = inclusive_duration.min(if source_duration == Some(true) {
            client::EffectiveBudget::MAXIMUM_DURATION
        } else {
            ANALYTICAL_WORK_DURATION
        });
        // An explicit transport deadline also covers negotiation and response
        // framing. Source-only requests with omitted duration retain all byte
        // and memory ceilings but do not invent a full-verification timeout.
        let transport_duration = inclusive_duration
            .checked_add(ANALYTICAL_TRANSPORT_OVERHEAD)
            .ok_or_else(|| internal(ToolExecutionFailure::Executor))?
            .min(client::RequestTimeout::MAXIMUM);
        let timeout = client::RequestTimeout::new(transport_duration)
            .map_err(|_| internal(ToolExecutionFailure::Executor))?;
        let mut effective = client::EffectiveBudget::new(client::EffectiveBudgetLimits {
            rows: maximums.rows,
            edges: maximums.traversal_facts,
            results: maximums.results,
            source_bytes: maximums.source_bytes,
            json_bytes: maximums.json_bytes,
            estimated_tokens: maximums.tokens,
            memory_bytes: maximums.memory_bytes,
            duration: execution_duration,
            depth: Some(maximums.depth),
            paths: Some(maximums.paths),
        })
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
        if let Some(explicit) = source_duration {
            effective = effective.with_source_verification_duration_explicit(explicit);
        }
        let mut options = client::RequestOptions::new().with_effective_budget(effective);
        if source_duration != Some(false) {
            options = options.with_timeout(timeout);
        }
        Ok(Self {
            limits,
            options,
            source_duration,
        })
    }
}

/// Future returned by one injected first-slice client-port operation.
pub type ClientPortFuture<T> =
    Pin<Box<dyn Future<Output = Result<T, ClientPortError>> + Send + 'static>>;

pub use code_occurrences::CodeOccurrencesPortRequest;
pub use source_find::SourceFindPortRequest;

/// Client-free `plan.change` request admitted by the agent boundary.
pub type PlanChangePortRequest = PlanChangeRequest;

/// Narrow asynchronous daemon-client boundary used by the production MCP executor.
///
/// Implementations own transport and may use the supplied cancellation signal
/// to stop deeper work. The executor also races and drops every pending port
/// future when that signal fires. The response wrappers carry mandatory MCP
/// facts that the current `rootlight-client` DTOs do not yet expose.
pub trait FirstSliceClientPort: Send + Sync + 'static {
    /// Reads complete retained evidence for one exact immutable physical field.
    fn code_occurrences(
        &self,
        _request: CodeOccurrencesPortRequest,
        _options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<client::CodeOccurrencesResult> {
        Box::pin(async {
            Err(ClientPortError::Public(Box::new(authoritative_error(
                MappedDomainFailure::unsupported_capability("code.occurrences"),
            ))))
        })
    }

    /// Resolves settings for an immutable whole-file source.
    fn source_editorconfig(
        &self,
        _source: client::SourceReference,
        _options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<client::SourceEditorConfigResult> {
        Box::pin(async {
            Err(ClientPortError::Public(Box::new(authoritative_error(
                MappedDomainFailure::unsupported_capability("source.editorconfig"),
            ))))
        })
    }

    /// Finds exact literals in one generation-pinned file without source bodies.
    fn source_find(
        &self,
        _request: SourceFindPortRequest,
        _options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<client::SourceFindResult> {
        Box::pin(async {
            Err(ClientPortError::Public(Box::new(authoritative_error(
                MappedDomainFailure::unsupported_capability("source.find"),
            ))))
        })
    }
    /// Establishes daemon readiness before tool execution accounting begins.
    ///
    /// In-memory and unavailable ports need no preparation. Production uses
    /// this boundary to keep bounded startup recovery separate from the
    /// request's own execution budget.
    fn prepare(&self, _cancellation: RequestCancellation) -> ClientPortFuture<()> {
        Box::pin(async { Ok(()) })
    }

    /// Starts one whole-repository first-slice index operation.
    ///
    /// The MCP input has no request-scoped idempotency key. Implementations
    /// must preserve update semantics and may assign a fresh operation ID;
    /// repeated unchanged snapshots converge through content-derived generation
    /// identity. Do not memoize solely by root and options because source may
    /// change between otherwise identical calls.
    fn repository_index(
        &self,
        request: RepositoryIndexPortRequest,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<RepositoryIndexPortResponse>;

    /// Reads or cooperatively cancels one repository-index operation.
    fn operation_status(
        &self,
        request: OperationStatusPortRequest,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<RepositoryOperationStatus>;

    /// Executes one bounded exact or lexical locate request.
    fn code_locate(
        &self,
        request: CodeLocatePortRequest,
        options: client::RequestOptions,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<CodeLocatePortResponse>;

    /// Explains one bounded set of stable symbols.
    fn symbol_explain(
        &self,
        request: SymbolExplainPortRequest,
        options: client::RequestOptions,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<SymbolExplainPortResponse>;

    /// Reads one bounded set of exact generation-pinned source references.
    fn source_read(
        &self,
        request: SourceReadPortRequest,
        options: client::RequestOptions,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<SourceReadPortResponse>;

    /// Reads lossless text using shared selectors and context controls.
    /// The legacy encoding field in the control request is not consulted.
    fn source_read_lossless_text(
        &self,
        _request: SourceReadPortRequest,
        _options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<SourceReadLosslessPortResponse> {
        Box::pin(async {
            Err(ClientPortError::Public(Box::new(authoritative_error(
                MappedDomainFailure::unsupported_capability("encoding"),
            ))))
        })
    }

    /// Reads scalar-bounded text prefixes while retaining full editing references.
    /// This internal route is not exposed as an exact MCP source read.
    fn source_read_lossless_text_prefix(
        &self,
        _request: SourceReadPortRequest,
        _maximum_text_bytes_per_chunk: u32,
        _options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<client::SourceTextPrefixReadResult> {
        Box::pin(async {
            Err(ClientPortError::Public(Box::new(authoritative_error(
                MappedDomainFailure::unsupported_capability("encoding"),
            ))))
        })
    }

    /// Quotes source-prefix metadata without reading source bodies.
    /// This internal reservation route is not a public MCP tool.
    fn source_text_prefix_metadata_quote(
        &self,
        _request: SourceReadPortRequest,
        _options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<client::SourceTextPrefixMetadataQuoteResult> {
        Box::pin(async {
            Err(ClientPortError::Public(Box::new(authoritative_error(
                MappedDomainFailure::unsupported_capability("source_metadata"),
            ))))
        })
    }

    /// Lists the repositories known to the daemon process.
    fn repository_catalog_page(
        &self,
        request: RepositoryCatalogPagePortRequest,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<RepositoryCatalogPage>;

    /// Reads one repository's active generation status.
    fn repository_status(
        &self,
        request: RepositoryStatusPortRequest,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<RepositoryStatus>;

    /// Expands bounded typed relation neighborhoods for stable symbols.
    fn symbol_relationships(
        &self,
        request: SymbolRelationshipsPortRequest,
        options: client::RequestOptions,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<SymbolRelationshipsPortResponse>;

    /// Traces bounded directed paths between stable symbols.
    fn flow_trace(
        &self,
        request: FlowTracePortRequest,
        options: client::RequestOptions,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<FlowTracePortResponse>;

    /// Detects bounded architecture cycles over a relation projection.
    fn architecture_cycles(
        &self,
        request: ArchitectureCyclesPortRequest,
        options: client::RequestOptions,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<ArchitectureCyclesPortResponse>;

    /// Reports bounded static reachability observations over one generation.
    fn code_dead(
        &self,
        request: CodeDeadPortRequest,
        options: client::RequestOptions,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<CodeDeadPortResponse>;

    /// Aggregates a bounded file-granularity architecture overview over one
    /// generation.
    fn architecture_overview(
        &self,
        request: ArchitectureOverviewPortRequest,
        options: client::RequestOptions,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<ArchitectureOverviewPortResponse>;

    /// Selects bounded relevant tests for a seed set over one generation.
    fn tests_select(
        &self,
        request: TestsSelectPortRequest,
        options: client::RequestOptions,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<TestsSelectPortResponse>;

    /// Maps bounded change impact for an explicit change set over one
    /// generation.
    fn change_impact(
        &self,
        request: ChangeImpactPortRequest,
        options: client::RequestOptions,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<ChangeImpactPortResponse>;

    /// Builds a bounded ordered change plan for an explicit target set over one
    /// generation.
    fn plan_change(
        &self,
        request: PlanChangePortRequest,
        options: client::RequestOptions,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<PlanChangePortResponse>;

    /// Compares two explicit generations for bounded semantic changes.
    fn history_compare(
        &self,
        request: HistoryComparePortRequest,
        options: client::RequestOptions,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<HistoryComparePortResponse>;

    /// Executes one bounded advanced query over a safe typed AST.
    fn query_advanced(
        &self,
        request: QueryAdvancedPortRequest,
        options: client::RequestOptions,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<QueryAdvancedPortResponse>;
}

/// Source-free failure emitted by an injected daemon client port.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientPortError {
    /// The daemon returned an expected checked domain failure.
    Public(Box<PublicError>),
    /// The local daemon transport failed.
    Transport,
    /// The daemon response violated the typed client-port contract.
    InvalidResponse,
    /// The port failed before a valid request or response existed.
    Executor,
}

/// Checked daemon catalog-page request used by the MCP boundary.
pub type RepositoryCatalogPagePortRequest = client::RepositoryCatalogPageRequest;

/// Normalized `repo.status` request accepted by the current first-slice daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryStatusPortRequest {
    repository: RepositoryId,
    generation: client::GenerationSelector,
    coverage_detail: client::RepositoryStatusCoverageDetail,
    include_operations: bool,
    require_freshness: client::RepositoryStatusFreshnessRequirement,
}

impl RepositoryStatusPortRequest {
    /// Creates an aggregate status request without operation details or a freshness gate.
    #[must_use]
    pub const fn new(repository: RepositoryId, generation: client::GenerationSelector) -> Self {
        Self {
            repository,
            generation,
            coverage_detail: client::RepositoryStatusCoverageDetail::Summary,
            include_operations: false,
            require_freshness: client::RepositoryStatusFreshnessRequirement::None,
        }
    }

    /// Applies the supported detail controls after MCP capability preflight.
    #[must_use]
    pub const fn with_controls(
        mut self,
        coverage_detail: client::RepositoryStatusCoverageDetail,
        include_operations: bool,
        require_freshness: client::RepositoryStatusFreshnessRequirement,
    ) -> Self {
        self.coverage_detail = coverage_detail;
        self.include_operations = include_operations;
        self.require_freshness = require_freshness;
        self
    }

    /// Returns the resolved repository identity.
    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }

    /// Returns the active or explicit generation selector.
    #[must_use]
    pub const fn generation(&self) -> client::GenerationSelector {
        self.generation
    }

    /// Returns the requested supported coverage projection.
    #[must_use]
    pub const fn coverage_detail(&self) -> client::RepositoryStatusCoverageDetail {
        self.coverage_detail
    }

    /// Reports whether bounded operation summaries were requested.
    #[must_use]
    pub const fn include_operations(&self) -> bool {
        self.include_operations
    }

    /// Returns the minimum acceptable freshness.
    #[must_use]
    pub const fn freshness_requirement(&self) -> client::RepositoryStatusFreshnessRequirement {
        self.require_freshness
    }
}

/// Normalized `repo.index` request accepted by the current first-slice daemon.
#[derive(Clone, PartialEq, Eq)]
pub struct RepositoryIndexPortRequest {
    root: String,
    mode: IndexMode,
    wait_ms: Option<u32>,
    detached: bool,
}

impl RepositoryIndexPortRequest {
    /// Returns the local repository root supplied by the MCP caller.
    #[must_use]
    pub fn root(&self) -> &str {
        &self.root
    }

    /// Returns the admitted indexing mode.
    #[must_use]
    pub const fn mode(&self) -> IndexMode {
        self.mode
    }

    /// Returns the maximum time to wait for operation progress or completion.
    #[must_use]
    pub const fn wait_ms(&self) -> Option<u32> {
        self.wait_ms
    }

    /// Reports whether work may continue after transport disconnect.
    #[must_use]
    pub const fn detached(&self) -> bool {
        self.detached
    }
}

impl fmt::Debug for RepositoryIndexPortRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RepositoryIndexPortRequest")
            .field("root_bytes", &self.root.len())
            .field("mode", &self.mode)
            .field("wait_ms", &self.wait_ms)
            .field("detached", &self.detached)
            .finish()
    }
}

/// Daemon result plus mandatory admitted-plan facts for `repo.index`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryIndexPortResponse {
    result: RepositoryIndex,
    accepted_plan: IndexPlanSummary,
    diagnostics: Vec<Diagnostic>,
}

impl RepositoryIndexPortResponse {
    /// Creates a complete repository-index response for MCP mapping.
    #[must_use]
    pub const fn new(
        result: RepositoryIndex,
        accepted_plan: IndexPlanSummary,
        diagnostics: Vec<Diagnostic>,
    ) -> Self {
        Self {
            result,
            accepted_plan,
            diagnostics,
        }
    }
}

/// Normalized `operation.status` request accepted by the daemon client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationStatusPortRequest {
    operation: OperationId,
    action: RepositoryOperationAction,
    wait_ms: Option<u32>,
    after_revision: Option<u64>,
}

impl OperationStatusPortRequest {
    /// Returns the stable operation identity.
    #[must_use]
    pub const fn operation(&self) -> OperationId {
        self.operation
    }

    /// Returns the requested read or cancellation action.
    #[must_use]
    pub const fn action(&self) -> RepositoryOperationAction {
        self.action
    }

    /// Returns the bounded long-poll duration.
    #[must_use]
    pub const fn wait_ms(&self) -> Option<u32> {
        self.wait_ms
    }

    /// Returns the optional journal revision gate.
    #[must_use]
    pub const fn after_revision(&self) -> Option<u64> {
        self.after_revision
    }
}

/// Normalized `code.locate` request supported by the current daemon protocol.
#[derive(Clone, PartialEq, Eq)]
pub struct CodeLocatePortRequest {
    repository: RepositoryId,
    generation: client::GenerationSelector,
    query: String,
    mode: LocateMode,
    languages: Vec<String>,
    path_prefixes: Vec<String>,
    kinds: Option<Vec<String>>,
    maximum_results: u32,
    page_offset: u64,
}

impl CodeLocatePortRequest {
    /// Returns the selected repository.
    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }

    /// Returns the active or explicit immutable-generation selector.
    #[must_use]
    pub const fn generation(&self) -> client::GenerationSelector {
        self.generation
    }

    /// Returns the user-supplied locate query.
    #[must_use]
    pub fn query(&self) -> &str {
        &self.query
    }

    /// Returns the admitted exact or lexical search mode.
    #[must_use]
    pub const fn mode(&self) -> LocateMode {
        self.mode
    }

    /// Returns the canonical language union in deterministic order.
    #[must_use]
    pub fn languages(&self) -> &[String] {
        &self.languages
    }

    /// Returns canonical repository-relative path prefixes.
    #[must_use]
    pub fn path_prefixes(&self) -> &[String] {
        &self.path_prefixes
    }

    /// Returns the canonical raw kind union; absent and empty remain distinct.
    #[must_use]
    pub fn kinds(&self) -> Option<&[String]> {
        self.kinds.as_deref()
    }

    /// Returns the effective result ceiling.
    #[must_use]
    pub const fn maximum_results(&self) -> u32 {
        self.maximum_results
    }

    /// Returns the deterministic page offset.
    #[must_use]
    pub const fn page_offset(&self) -> u64 {
        self.page_offset
    }
}

impl fmt::Debug for CodeLocatePortRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CodeLocatePortRequest")
            .field("repository", &self.repository)
            .field("generation", &self.generation)
            .field("query_bytes", &self.query.len())
            .field("mode", &self.mode)
            .field("languages", &self.languages)
            .field("path_prefix_count", &self.path_prefixes.len())
            .field("maximum_results", &self.maximum_results)
            .field("page_offset", &self.page_offset)
            .finish()
    }
}

/// Located daemon data plus mandatory MCP read metadata and query tokens.
#[derive(Clone, PartialEq, Eq)]
pub struct CodeLocatePortResponse {
    result: CodeLocate,
    metadata: ReadResponseMetadata,
    query_tokens: Vec<String>,
}

impl CodeLocatePortResponse {
    /// Creates a complete `code.locate` response for MCP mapping.
    #[must_use]
    pub const fn new(
        result: CodeLocate,
        metadata: ReadResponseMetadata,
        query_tokens: Vec<String>,
    ) -> Self {
        Self {
            result,
            metadata,
            query_tokens,
        }
    }
}

impl fmt::Debug for CodeLocatePortResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CodeLocatePortResponse")
            .field("result", &self.result)
            .field("metadata", &self.metadata)
            .field("query_token_count", &self.query_tokens.len())
            .finish()
    }
}

/// Normalized `symbol.explain` request supported by the current daemon protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolExplainPortRequest {
    repository: RepositoryId,
    generation: client::GenerationSelector,
    symbols: Vec<SymbolId>,
    sections: Vec<String>,
    relation_sample_limit: Option<u8>,
    source_preview_lines: Option<u8>,
    include_provenance: ProvenanceLevel,
}

impl SymbolExplainPortRequest {
    /// Returns the selected repository.
    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }

    /// Returns the active or explicit immutable-generation selector.
    #[must_use]
    pub const fn generation(&self) -> client::GenerationSelector {
        self.generation
    }

    /// Returns stable symbols in deterministic request order.
    #[must_use]
    pub fn symbols(&self) -> &[SymbolId] {
        &self.symbols
    }

    /// Returns the requested section labels.
    #[must_use]
    pub fn sections(&self) -> &[String] {
        &self.sections
    }

    /// Returns the per-relation sample ceiling.
    #[must_use]
    pub const fn relation_sample_limit(&self) -> Option<u8> {
        self.relation_sample_limit
    }

    /// Returns the source-preview line ceiling.
    #[must_use]
    pub const fn source_preview_lines(&self) -> Option<u8> {
        self.source_preview_lines
    }

    /// Reports whether provenance was requested.
    #[must_use]
    pub const fn include_provenance(&self) -> bool {
        !matches!(self.include_provenance, ProvenanceLevel::None)
    }

    /// Returns the requested provenance projection.
    #[must_use]
    pub const fn provenance_level(&self) -> ProvenanceLevel {
        self.include_provenance
    }
}

/// Explained daemon data plus mandatory MCP read metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolExplainPortResponse {
    result: SymbolExplain,
    metadata: ReadResponseMetadata,
}

impl SymbolExplainPortResponse {
    /// Creates a complete `symbol.explain` response for MCP mapping.
    #[must_use]
    pub const fn new(result: SymbolExplain, metadata: ReadResponseMetadata) -> Self {
        Self { result, metadata }
    }
}

/// Normalized `symbol.relationships` request supported by the current daemon protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolRelationshipsPortRequest {
    repository: RepositoryId,
    generation: client::GenerationSelector,
    seeds: Vec<SymbolId>,
    relations: Vec<String>,
    direction: Option<String>,
    min_confidence: Option<u16>,
    max_results: Option<u16>,
    page_offset: u64,
}

impl SymbolRelationshipsPortRequest {
    /// Returns the selected repository.
    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }

    /// Returns the active or explicit immutable-generation selector.
    #[must_use]
    pub const fn generation(&self) -> client::GenerationSelector {
        self.generation
    }

    /// Returns seed symbols in deterministic request order.
    #[must_use]
    pub fn seeds(&self) -> &[SymbolId] {
        &self.seeds
    }

    /// Returns requested relation family labels.
    #[must_use]
    pub fn relations(&self) -> &[String] {
        &self.relations
    }

    /// Returns the optional direction label.
    #[must_use]
    pub fn direction(&self) -> Option<&str> {
        self.direction.as_deref()
    }

    /// Returns the optional confidence floor.
    #[must_use]
    pub const fn min_confidence(&self) -> Option<u16> {
        self.min_confidence
    }

    /// Returns the optional result bound.
    #[must_use]
    pub const fn max_results(&self) -> Option<u16> {
        self.max_results
    }

    /// Returns the deterministic page offset.
    #[must_use]
    pub const fn page_offset(&self) -> u64 {
        self.page_offset
    }
}

/// Expanded daemon data plus mandatory MCP read metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolRelationshipsPortResponse {
    result: client::SymbolRelationships,
    metadata: ReadResponseMetadata,
}

impl SymbolRelationshipsPortResponse {
    /// Creates a complete `symbol.relationships` response for MCP mapping.
    #[must_use]
    pub const fn new(result: client::SymbolRelationships, metadata: ReadResponseMetadata) -> Self {
        Self { result, metadata }
    }
}

/// Normalized `flow.trace` request supported by the current daemon protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowTracePortRequest {
    repository: RepositoryId,
    generation: client::GenerationSelector,
    from: SymbolId,
    to: Option<SymbolId>,
    relations: Vec<String>,
    direction: Option<String>,
    max_depth: Option<u8>,
    max_paths: Option<u16>,
    min_confidence: Option<u16>,
    cross_repository: bool,
}

impl FlowTracePortRequest {
    /// Returns the selected repository.
    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }

    /// Returns the active or explicit immutable-generation selector.
    #[must_use]
    pub const fn generation(&self) -> client::GenerationSelector {
        self.generation
    }

    /// Returns the trace source symbol.
    #[must_use]
    pub const fn from(&self) -> SymbolId {
        self.from
    }

    /// Returns the optional trace target symbol.
    #[must_use]
    pub const fn to(&self) -> Option<SymbolId> {
        self.to
    }

    /// Returns requested relation family labels.
    #[must_use]
    pub fn relations(&self) -> &[String] {
        &self.relations
    }

    /// Returns the optional direction label.
    #[must_use]
    pub fn direction(&self) -> Option<&str> {
        self.direction.as_deref()
    }

    /// Returns the optional depth bound.
    #[must_use]
    pub const fn max_depth(&self) -> Option<u8> {
        self.max_depth
    }

    /// Returns the optional path bound.
    #[must_use]
    pub const fn max_paths(&self) -> Option<u16> {
        self.max_paths
    }

    /// Returns the optional confidence floor.
    #[must_use]
    pub const fn min_confidence(&self) -> Option<u16> {
        self.min_confidence
    }

    /// Returns whether target-directed active-catalog stitching is enabled.
    #[must_use]
    pub const fn cross_repository(&self) -> bool {
        self.cross_repository
    }
}

/// Traced daemon data plus mandatory MCP read metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowTracePortResponse {
    result: client::FlowTrace,
    metadata: ReadResponseMetadata,
}

impl FlowTracePortResponse {
    /// Creates a complete `flow.trace` response for MCP mapping.
    #[must_use]
    pub const fn new(result: client::FlowTrace, metadata: ReadResponseMetadata) -> Self {
        Self { result, metadata }
    }
}

/// Normalized `architecture.cycles` request supported by the current daemon protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchitectureCyclesPortRequest {
    repository: RepositoryId,
    generation: client::GenerationSelector,
    relations: Vec<String>,
    min_size: Option<u8>,
    max_cycles: Option<u16>,
    include_self_cycles: Option<bool>,
    contract: client::ArchitectureCyclesOptions,
}

impl ArchitectureCyclesPortRequest {
    /// Returns the selected repository.
    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }

    /// Returns the active or explicit immutable-generation selector.
    #[must_use]
    pub const fn generation(&self) -> client::GenerationSelector {
        self.generation
    }

    /// Returns requested relation family labels.
    #[must_use]
    pub fn relations(&self) -> &[String] {
        &self.relations
    }

    /// Returns the optional minimum component size.
    #[must_use]
    pub const fn min_size(&self) -> Option<u8> {
        self.min_size
    }

    /// Returns the optional cycle bound.
    #[must_use]
    pub const fn max_cycles(&self) -> Option<u16> {
        self.max_cycles
    }

    /// Returns the optional self-cycle opt-in.
    #[must_use]
    pub const fn include_self_cycles(&self) -> Option<bool> {
        self.include_self_cycles
    }

    /// Returns the typed scope, projection level, and ranking contract.
    #[must_use]
    pub const fn contract(&self) -> &client::ArchitectureCyclesOptions {
        &self.contract
    }
}

/// Detected daemon data plus mandatory MCP read metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchitectureCyclesPortResponse {
    result: client::ArchitectureCycles,
    metadata: ReadResponseMetadata,
}

impl ArchitectureCyclesPortResponse {
    /// Creates a complete `architecture.cycles` response for MCP mapping.
    #[must_use]
    pub const fn new(result: client::ArchitectureCycles, metadata: ReadResponseMetadata) -> Self {
        Self { result, metadata }
    }
}

/// Normalized `code.dead` request supported by the current daemon protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeDeadPortRequest {
    repository: RepositoryId,
    generation: client::GenerationSelector,
    entry_point_policy: Option<String>,
    include_exported: Option<bool>,
    include_tests: Option<bool>,
    min_confidence: Option<u16>,
    max_candidates: Option<u16>,
    contract: client::CodeDeadOptions,
}

impl CodeDeadPortRequest {
    /// Returns the selected repository.
    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }

    /// Returns the active or explicit immutable-generation selector.
    #[must_use]
    pub const fn generation(&self) -> client::GenerationSelector {
        self.generation
    }

    /// Returns the optional entry-point policy label.
    #[must_use]
    pub fn entry_point_policy(&self) -> Option<&str> {
        self.entry_point_policy.as_deref()
    }

    /// Returns the optional exported-inclusion flag.
    #[must_use]
    pub const fn include_exported(&self) -> Option<bool> {
        self.include_exported
    }

    /// Returns the optional test-inclusion flag.
    #[must_use]
    pub const fn include_tests(&self) -> Option<bool> {
        self.include_tests
    }

    /// Returns the optional confidence floor.
    #[must_use]
    pub const fn min_confidence(&self) -> Option<u16> {
        self.min_confidence
    }

    /// Returns the optional candidate cap.
    #[must_use]
    pub const fn max_candidates(&self) -> Option<u16> {
        self.max_candidates
    }

    /// Returns the typed scope and explicit entry roots.
    #[must_use]
    pub const fn contract(&self) -> &client::CodeDeadOptions {
        &self.contract
    }
}

/// Detected daemon data plus mandatory MCP read metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeDeadPortResponse {
    result: client::CodeDead,
    metadata: ReadResponseMetadata,
}

impl CodeDeadPortResponse {
    /// Creates a complete `code.dead` response for MCP mapping.
    #[must_use]
    pub const fn new(result: client::CodeDead, metadata: ReadResponseMetadata) -> Self {
        Self { result, metadata }
    }
}

/// Normalized `architecture.overview` request supported by the current daemon
/// protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchitectureOverviewPortRequest {
    repository: RepositoryId,
    generation: client::GenerationSelector,
    views: Vec<String>,
    max_components: Option<u16>,
    include_edges: Option<bool>,
    min_confidence: Option<u16>,
    contract: client::ArchitectureOverviewOptions,
}

impl ArchitectureOverviewPortRequest {
    /// Returns the selected repository.
    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }

    /// Returns the active or explicit immutable-generation selector.
    #[must_use]
    pub const fn generation(&self) -> client::GenerationSelector {
        self.generation
    }

    /// Returns the accepted derived-view labels.
    #[must_use]
    pub fn views(&self) -> &[String] {
        &self.views
    }

    /// Returns the optional component cap.
    #[must_use]
    pub const fn max_components(&self) -> Option<u16> {
        self.max_components
    }

    /// Returns the optional edge-inclusion flag.
    #[must_use]
    pub const fn include_edges(&self) -> Option<bool> {
        self.include_edges
    }

    /// Returns the optional confidence floor.
    #[must_use]
    pub const fn min_confidence(&self) -> Option<u16> {
        self.min_confidence
    }

    /// Returns the typed scope and detail contract.
    #[must_use]
    pub const fn contract(&self) -> &client::ArchitectureOverviewOptions {
        &self.contract
    }
}

/// Detected daemon data plus mandatory MCP read metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchitectureOverviewPortResponse {
    result: client::ArchitectureOverview,
    metadata: ReadResponseMetadata,
}

impl ArchitectureOverviewPortResponse {
    /// Creates a complete `architecture.overview` response for MCP mapping.
    #[must_use]
    pub const fn new(result: client::ArchitectureOverview, metadata: ReadResponseMetadata) -> Self {
        Self { result, metadata }
    }
}

/// Normalized `tests.select` request supported by the current daemon protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestsSelectPortRequest {
    repository: RepositoryId,
    generation: client::GenerationSelector,
    seeds: Vec<SymbolId>,
    seed_paths: Vec<String>,
    seed_build_targets: Vec<String>,
    frameworks: Vec<String>,
    max_total_ms: Option<u32>,
    max_slow_tests: Option<u16>,
    change_working_tree: Option<String>,
    change_revision_range: Option<String>,
    test_kinds: Vec<String>,
    max_tests: Option<u16>,
    include_commands: Option<bool>,
}

impl TestsSelectPortRequest {
    /// Returns the selected repository.
    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }

    /// Returns the active or explicit immutable-generation selector.
    #[must_use]
    pub const fn generation(&self) -> client::GenerationSelector {
        self.generation
    }

    /// Returns the seed symbol identifiers.
    #[must_use]
    pub fn seeds(&self) -> &[SymbolId] {
        &self.seeds
    }

    /// Returns repository-relative path seeds.
    #[must_use]
    pub fn seed_paths(&self) -> &[String] {
        &self.seed_paths
    }

    /// Returns build-target identity seeds.
    #[must_use]
    pub fn seed_build_targets(&self) -> &[String] {
        &self.seed_build_targets
    }

    /// Returns framework filters.
    #[must_use]
    pub fn frameworks(&self) -> &[String] {
        &self.frameworks
    }

    /// Returns the aggregate estimated execution-time ceiling.
    #[must_use]
    pub const fn max_total_ms(&self) -> Option<u32> {
        self.max_total_ms
    }

    /// Returns the slow-test ceiling.
    #[must_use]
    pub const fn max_slow_tests(&self) -> Option<u16> {
        self.max_slow_tests
    }

    /// Returns the requested working-tree change selector.
    #[must_use]
    pub fn change_working_tree(&self) -> Option<&str> {
        self.change_working_tree.as_deref()
    }

    /// Returns the requested revision-range change selector.
    #[must_use]
    pub fn change_revision_range(&self) -> Option<&str> {
        self.change_revision_range.as_deref()
    }

    /// Returns the requested test-kind labels.
    #[must_use]
    pub fn test_kinds(&self) -> &[String] {
        &self.test_kinds
    }

    /// Returns the optional test cap.
    #[must_use]
    pub const fn max_tests(&self) -> Option<u16> {
        self.max_tests
    }

    /// Returns the optional command-inclusion flag.
    #[must_use]
    pub const fn include_commands(&self) -> Option<bool> {
        self.include_commands
    }
}

/// Detected daemon data plus mandatory MCP read metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestsSelectPortResponse {
    result: client::TestsSelect,
    metadata: ReadResponseMetadata,
}

impl TestsSelectPortResponse {
    /// Creates a complete `tests.select` response for MCP mapping.
    #[must_use]
    pub const fn new(result: client::TestsSelect, metadata: ReadResponseMetadata) -> Self {
        Self { result, metadata }
    }
}

/// Normalized `change.impact` request ready for the daemon client port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeImpactPortRequest {
    repository: RepositoryId,
    generation: client::GenerationSelector,
    changed_symbols: Vec<SymbolId>,
    changed_paths: Vec<String>,
    working_tree: Option<String>,
    revision_range: Option<String>,
    scope_paths: Vec<String>,
    scope_packages: Vec<String>,
    scope_services: Vec<String>,
    relation_policy: String,
    include_history: bool,
    max_depth: Option<u8>,
    min_confidence: Option<u16>,
    include_tests: Option<bool>,
    max_dependents: Option<u16>,
}

impl ChangeImpactPortRequest {
    /// Returns the selected repository.
    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }

    /// Returns the active or explicit immutable-generation selector.
    #[must_use]
    pub const fn generation(&self) -> client::GenerationSelector {
        self.generation
    }

    /// Returns the explicit changed symbol identifiers.
    #[must_use]
    pub fn changed_symbols(&self) -> &[SymbolId] {
        &self.changed_symbols
    }

    /// Returns the explicit changed repository-relative paths.
    #[must_use]
    pub fn changed_paths(&self) -> &[String] {
        &self.changed_paths
    }

    /// Returns the requested working-tree selector.
    #[must_use]
    pub fn working_tree(&self) -> Option<&str> {
        self.working_tree.as_deref()
    }

    /// Returns the requested revision range.
    #[must_use]
    pub fn revision_range(&self) -> Option<&str> {
        self.revision_range.as_deref()
    }

    /// Returns repository-relative impact-scope paths.
    #[must_use]
    pub fn scope_paths(&self) -> &[String] {
        &self.scope_paths
    }

    /// Returns package impact-scope identities.
    #[must_use]
    pub fn scope_packages(&self) -> &[String] {
        &self.scope_packages
    }

    /// Returns service impact-scope identities.
    #[must_use]
    pub fn scope_services(&self) -> &[String] {
        &self.scope_services
    }

    /// Returns the selected relation-policy label.
    #[must_use]
    pub fn relation_policy(&self) -> &str {
        &self.relation_policy
    }

    /// Reports whether bounded historical signals were requested.
    #[must_use]
    pub const fn include_history(&self) -> bool {
        self.include_history
    }

    /// Returns the optional transitive depth bound.
    #[must_use]
    pub const fn max_depth(&self) -> Option<u8> {
        self.max_depth
    }

    /// Returns the optional minimum propagation confidence.
    #[must_use]
    pub const fn min_confidence(&self) -> Option<u16> {
        self.min_confidence
    }

    /// Returns the optional test-inclusion flag.
    #[must_use]
    pub const fn include_tests(&self) -> Option<bool> {
        self.include_tests
    }

    /// Returns the optional dependent cap.
    #[must_use]
    pub const fn max_dependents(&self) -> Option<u16> {
        self.max_dependents
    }
}

/// Detected daemon change-impact data plus mandatory MCP read metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeImpactPortResponse {
    result: client::ChangeImpact,
    metadata: ReadResponseMetadata,
}

impl ChangeImpactPortResponse {
    /// Creates a complete `change.impact` response for MCP mapping.
    #[must_use]
    pub const fn new(result: client::ChangeImpact, metadata: ReadResponseMetadata) -> Self {
        Self { result, metadata }
    }
}

/// Detected daemon change-plan data plus mandatory MCP read metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanChangePortResponse {
    result: client::PlanChange,
    metadata: ReadResponseMetadata,
}

impl PlanChangePortResponse {
    /// Creates a complete `plan.change` response for MCP mapping.
    #[must_use]
    pub const fn new(result: client::PlanChange, metadata: ReadResponseMetadata) -> Self {
        Self { result, metadata }
    }
}

/// Normalized `history.compare` request ready for the daemon client port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryComparePortRequest {
    repository: RepositoryId,
    base: client::HistoryRevisionSelector,
    head: client::HistoryRevisionSelector,
    scope: client::HistoryCompareScope,
    change_kinds: Vec<String>,
    include_unchanged_context: bool,
    max_results: Option<u16>,
}

impl HistoryComparePortRequest {
    /// Returns the selected repository.
    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }

    /// Returns the resolved base generation.
    #[must_use]
    pub const fn base(&self) -> &client::HistoryRevisionSelector {
        &self.base
    }

    /// Returns the resolved head generation.
    #[must_use]
    pub const fn head(&self) -> &client::HistoryRevisionSelector {
        &self.head
    }

    /// Returns the combined structural scope.
    #[must_use]
    pub const fn scope(&self) -> &client::HistoryCompareScope {
        &self.scope
    }

    /// Returns the change-kind filter labels.
    #[must_use]
    pub fn change_kinds(&self) -> &[String] {
        &self.change_kinds
    }

    /// Reports whether unchanged lineage context was requested.
    #[must_use]
    pub const fn include_unchanged_context(&self) -> bool {
        self.include_unchanged_context
    }

    /// Returns the optional result cap.
    #[must_use]
    pub const fn max_results(&self) -> Option<u16> {
        self.max_results
    }
}

/// Detected daemon history-compare data plus mandatory MCP read metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryComparePortResponse {
    result: client::HistoryCompare,
    metadata: ReadResponseMetadata,
}

impl HistoryComparePortResponse {
    /// Creates a complete `history.compare` response for MCP mapping.
    #[must_use]
    pub const fn new(result: client::HistoryCompare, metadata: ReadResponseMetadata) -> Self {
        Self { result, metadata }
    }
}

/// Normalized `query.advanced` request ready for the daemon client port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryAdvancedPortRequest {
    repository: RepositoryId,
    generation: client::GenerationSelector,
    query_ast: String,
    explain: Option<bool>,
    max_results: Option<u16>,
    max_depth: Option<u8>,
    cost_limit: Option<u64>,
    page_offset: u64,
}

impl QueryAdvancedPortRequest {
    /// Returns the selected repository.
    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }

    /// Returns the pinned generation selector.
    #[must_use]
    pub const fn generation(&self) -> client::GenerationSelector {
        self.generation
    }

    /// Returns the JSON-encoded safe typed AST.
    #[must_use]
    pub fn query_ast(&self) -> &str {
        &self.query_ast
    }

    /// Returns whether a plan explanation was requested without execution.
    #[must_use]
    pub const fn explain(&self) -> Option<bool> {
        self.explain
    }

    /// Returns the optional result cap.
    #[must_use]
    pub const fn max_results(&self) -> Option<u16> {
        self.max_results
    }

    /// Returns the optional maximum plan or traversal depth.
    #[must_use]
    pub const fn max_depth(&self) -> Option<u8> {
        self.max_depth
    }

    /// Returns the optional client cost ceiling.
    #[must_use]
    pub const fn cost_limit(&self) -> Option<u64> {
        self.cost_limit
    }

    /// Returns the deterministic page offset.
    #[must_use]
    pub const fn page_offset(&self) -> u64 {
        self.page_offset
    }
}

/// Detected daemon advanced-query data plus mandatory MCP read metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct QueryAdvancedPortResponse {
    result: client::AdvancedQuery,
    metadata: ReadResponseMetadata,
}

impl QueryAdvancedPortResponse {
    /// Creates a complete `query.advanced` response for MCP mapping.
    #[must_use]
    pub const fn new(result: client::AdvancedQuery, metadata: ReadResponseMetadata) -> Self {
        Self { result, metadata }
    }
}

/// Normalized exact-reference `source.read` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceReadPortRequest {
    repository: RepositoryId,
    generation: client::GenerationSelector,
    references: Vec<client::SourceReference>,
    reference_selector_indexes: Vec<usize>,
    symbol_selectors: Vec<(usize, SymbolId)>,
    selector_count: usize,
    context_lines_before: u8,
    context_lines_after: u8,
    merge_overlaps: bool,
    include_line_numbers: bool,
    encoding: SourceEncodingRequest,
}

impl SourceReadPortRequest {
    /// Returns the selected repository.
    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }

    /// Returns the active or explicit immutable-generation selector.
    #[must_use]
    pub const fn generation(&self) -> client::GenerationSelector {
        self.generation
    }

    /// Returns exact generation-bound source references in request order.
    #[must_use]
    pub fn references(&self) -> &[client::SourceReference] {
        &self.references
    }

    /// Returns the leading line-context expansion.
    #[must_use]
    pub const fn context_lines_before(&self) -> u8 {
        self.context_lines_before
    }

    /// Returns the trailing line-context expansion.
    #[must_use]
    pub const fn context_lines_after(&self) -> u8 {
        self.context_lines_after
    }

    /// Reports whether overlapping ranges are merged.
    #[must_use]
    pub const fn merge_overlaps(&self) -> bool {
        self.merge_overlaps
    }

    /// Reports whether returned chunks include line numbers.
    #[must_use]
    pub const fn include_line_numbers(&self) -> bool {
        self.include_line_numbers
    }

    /// Returns the requested source representation.
    #[must_use]
    pub const fn encoding(&self) -> SourceEncodingRequest {
        self.encoding
    }
}

/// Source daemon data plus mandatory MCP metadata and truncation dispositions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceReadPortResponse {
    result: SourceRead,
    metadata: ReadResponseMetadata,
    stale_references: Vec<StaleSourceReference>,
    elisions: Vec<SourceElision>,
}

impl SourceReadPortResponse {
    /// Creates a complete `source.read` response for MCP mapping.
    #[must_use]
    pub const fn new(
        result: SourceRead,
        metadata: ReadResponseMetadata,
        stale_references: Vec<StaleSourceReference>,
        elisions: Vec<SourceElision>,
    ) -> Self {
        Self {
            result,
            metadata,
            stale_references,
            elisions,
        }
    }
}

/// Lossless daemon text plus server-owned metadata and range dispositions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceReadLosslessPortResponse {
    result: client::SourceTextReadResult,
    metadata: ReadResponseMetadata,
    stale_references: Vec<StaleSourceReference>,
    elisions: Vec<SourceElision>,
}

impl SourceReadLosslessPortResponse {
    /// Creates complete lossless source data and server-owned metadata.
    #[must_use]
    pub const fn new(
        result: client::SourceTextReadResult,
        metadata: ReadResponseMetadata,
        stale_references: Vec<StaleSourceReference>,
        elisions: Vec<SourceElision>,
    ) -> Self {
        Self {
            result,
            metadata,
            stale_references,
            elisions,
        }
    }
}

/// Mandatory read facts not yet represented by `rootlight-client` DTOs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadResponseMetadata {
    display_name: String,
    structural_freshness: Freshness,
    semantic_freshness: Freshness,
    languages: Vec<LanguageCoverage>,
    cache_status: CacheStatus,
    trace_id: String,
    warnings: Vec<ResponseWarning>,
}

impl ReadResponseMetadata {
    /// Creates complete server-owned metadata for one MCP read response.
    #[must_use]
    pub const fn new(
        display_name: String,
        structural_freshness: Freshness,
        semantic_freshness: Freshness,
        languages: Vec<LanguageCoverage>,
        cache_status: CacheStatus,
        trace_id: String,
        warnings: Vec<ResponseWarning>,
    ) -> Self {
        Self {
            display_name,
            structural_freshness,
            semantic_freshness,
            languages,
            cache_status,
            trace_id,
            warnings,
        }
    }

    #[cfg(test)]
    pub(crate) fn warnings(&self) -> &[ResponseWarning] {
        &self.warnings
    }
}

/// Construction failure for the production first-slice executor.
#[derive(Debug, Error)]
pub enum ToolExecutorBuildError {
    /// The built-in unsupported-capability error violated the public contract.
    #[error("built-in unsupported capability error is invalid")]
    UnsupportedError(#[source] PublicErrorBuildError),
    /// The built-in invalid-argument error violated the public contract.
    #[error("built-in invalid argument error is invalid")]
    InvalidArgumentError(#[source] PublicErrorBuildError),
    /// Secure entropy for the cursor signing key was unavailable.
    #[error("secure cursor signing key initialization failed")]
    CursorKeyInitialization,
    /// Checked MCP contracts could not be compiled for batch child validation.
    #[error("batch child validator initialization failed")]
    BatchValidator(#[source] crate::ToolRegistryError),
}

/// Process-local material used to authenticate pagination cursors.
///
/// The secret never leaves the executor. The public identifier allows a
/// restarted process to reject cursors from a retired key before attempting
/// authentication.
#[derive(Clone, Copy)]
struct CursorSigningKey {
    secret: [u8; 32],
    key_id: u64,
}

impl CursorSigningKey {
    fn new(secret: [u8; 32], key_id: u64) -> Result<Self, ToolExecutorBuildError> {
        if secret.iter().all(|byte| *byte == 0) || key_id == 0 {
            return Err(ToolExecutorBuildError::CursorKeyInitialization);
        }
        Ok(Self { secret, key_id })
    }

    #[cfg(test)]
    fn deterministic(secret: [u8; 32]) -> Result<Self, ToolExecutorBuildError> {
        let digest = blake3::hash(&secret);
        let key_id = u64::from_le_bytes(
            digest.as_bytes()[..8]
                .try_into()
                .expect("BLAKE3 digest contains eight key-id bytes"),
        );
        Self::new(secret, key_id)
    }
}

impl fmt::Debug for CursorSigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CursorSigningKey")
            .field("key_id", &self.key_id)
            .field("secret", &"<redacted>")
            .finish()
    }
}

trait CursorKeyProvider {
    fn load(&self) -> Result<CursorSigningKey, ToolExecutorBuildError>;
}

struct SystemCursorKeyProvider;

impl CursorKeyProvider for SystemCursorKeyProvider {
    fn load(&self) -> Result<CursorSigningKey, ToolExecutorBuildError> {
        let mut material = [0_u8; 40];
        getrandom::fill(&mut material)
            .map_err(|_| ToolExecutorBuildError::CursorKeyInitialization)?;
        let secret = material[..32]
            .try_into()
            .expect("cursor key material contains a 32-byte secret");
        let key_id = u64::from_le_bytes(
            material[32..]
                .try_into()
                .expect("cursor key material contains an eight-byte identifier"),
        );
        CursorSigningKey::new(secret, key_id)
    }
}

/// Production MCP executor over an injected asynchronous daemon-client port.
pub struct FirstSliceToolExecutor<P> {
    port: Arc<P>,
    invalid_arguments: PublicError,
    unsupported: PublicError,
    invalid_cursor: PublicError,
    batch_validator: Arc<MaterializedToolValidator>,
    /// Process-local secret used to authenticate pagination cursors.
    ///
    /// It rotates on process restart, gracefully invalidating outstanding
    /// cursors (they fail validation and clients restart the listing).
    cursor_key: CursorSigningKey,
}

impl<P> FirstSliceToolExecutor<P>
where
    P: FirstSliceClientPort,
{
    /// Creates an executor after checking its server-owned public error.
    ///
    /// # Errors
    ///
    /// Returns [`ToolExecutorBuildError`] if a built-in source-free error
    /// cannot be represented by the shared public error contract, or if secure
    /// entropy for the cursor signing key is unavailable.
    pub fn new(port: P) -> Result<Self, ToolExecutorBuildError> {
        Self::with_cursor_key_provider(port, &SystemCursorKeyProvider)
    }

    /// Creates an executor with a caller-provided cursor key.
    ///
    /// Test-only: a deterministic key makes cursor round-trips reproducible.
    /// Production must use [`Self::new`], which fails closed on missing entropy.
    #[cfg(test)]
    pub(crate) fn with_cursor_key(
        port: P,
        cursor_key: [u8; 32],
    ) -> Result<Self, ToolExecutorBuildError> {
        Self::build(port, CursorSigningKey::deterministic(cursor_key)?)
    }

    fn with_cursor_key_provider(
        port: P,
        provider: &impl CursorKeyProvider,
    ) -> Result<Self, ToolExecutorBuildError> {
        Self::build(port, provider.load()?)
    }

    fn build(port: P, cursor_key: CursorSigningKey) -> Result<Self, ToolExecutorBuildError> {
        let unsupported =
            mapped_public_error(MappedDomainFailure::unsupported_capability("arguments"))
                .map_err(ToolExecutorBuildError::UnsupportedError)?;
        let invalid_arguments =
            mapped_public_error(MappedDomainFailure::invalid_argument("arguments"))
                .map_err(ToolExecutorBuildError::InvalidArgumentError)?;
        let invalid_cursor = mapped_public_error(MappedDomainFailure::invalid_cursor())
            .map_err(ToolExecutorBuildError::InvalidArgumentError)?;
        let batch_validator = Arc::new(
            MaterializedToolValidator::compile().map_err(ToolExecutorBuildError::BatchValidator)?,
        );
        Ok(Self {
            port: Arc::new(port),
            invalid_arguments,
            unsupported,
            invalid_cursor,
            batch_validator,
            cursor_key,
        })
    }
}

impl<P> ToolExecutor for FirstSliceToolExecutor<P>
where
    P: FirstSliceClientPort,
{
    fn execute(
        &self,
        tool: VerticalTool,
        arguments: Map<String, Value>,
        exposure_profile: ExposureProfile,
        cancellation: RequestCancellation,
    ) -> ToolExecutionFuture {
        let port = Arc::clone(&self.port);
        let invalid_arguments = self.invalid_arguments.clone();
        let unsupported = self.unsupported.clone();
        let invalid_cursor = self.invalid_cursor.clone();
        let cursor_key = self.cursor_key;
        let batch_validator = Arc::clone(&self.batch_validator);
        Box::pin(async move {
            match tool {
                VerticalTool::RepoIndex => {
                    execute_repository_index(
                        port,
                        arguments,
                        cancellation,
                        &unsupported,
                        &invalid_arguments,
                    )
                    .await
                }
                VerticalTool::RepoStatus => {
                    execute_repo_status(port, arguments, cancellation, &unsupported).await
                }
                VerticalTool::RepoList => {
                    execute_repo_list(
                        port,
                        arguments,
                        exposure_profile,
                        cancellation,
                        &invalid_cursor,
                        cursor_key,
                    )
                    .await
                }
                VerticalTool::ChangeImpact => {
                    execute_change_impact(
                        port,
                        arguments,
                        ResponseShaping::Public,
                        cancellation,
                        &unsupported,
                    )
                    .await
                }
                VerticalTool::PlanChange => {
                    execute_plan_change(
                        port,
                        batch_validator,
                        arguments,
                        exposure_profile,
                        cancellation,
                        &unsupported,
                        &invalid_arguments,
                        &invalid_cursor,
                        cursor_key,
                    )
                    .await
                }
                VerticalTool::HistoryCompare => {
                    execute_history_compare(port, arguments, cancellation, &unsupported).await
                }
                VerticalTool::QueryAdvanced => {
                    execute_query_advanced(
                        port,
                        arguments,
                        exposure_profile,
                        cancellation,
                        &unsupported,
                        &invalid_cursor,
                        cursor_key,
                    )
                    .await
                }
                VerticalTool::SymbolRelationships => {
                    execute_symbol_relationships(
                        port,
                        arguments,
                        CursorPresentation {
                            shaping: ResponseShaping::Public,
                            exposure_profile,
                        },
                        cancellation,
                        &unsupported,
                        &invalid_cursor,
                        cursor_key,
                    )
                    .await
                }
                VerticalTool::FlowTrace => {
                    execute_flow_trace(
                        port,
                        arguments,
                        ResponseShaping::Public,
                        cancellation,
                        &unsupported,
                    )
                    .await
                }
                VerticalTool::ArchitectureCycles => {
                    execute_architecture_cycles(
                        port,
                        arguments,
                        ResponseShaping::Public,
                        cancellation,
                        &unsupported,
                    )
                    .await
                }
                VerticalTool::CodeDead => {
                    execute_code_dead(
                        port,
                        arguments,
                        ResponseShaping::Public,
                        cancellation,
                        &unsupported,
                    )
                    .await
                }
                VerticalTool::ArchitectureOverview => {
                    execute_architecture_overview(
                        port,
                        arguments,
                        ResponseShaping::Public,
                        cancellation,
                        &unsupported,
                    )
                    .await
                }
                VerticalTool::TestsSelect => {
                    execute_tests_select(
                        port,
                        arguments,
                        ResponseShaping::Public,
                        cancellation,
                        &unsupported,
                    )
                    .await
                }
                VerticalTool::ContextPack => {
                    execute_context_pack(
                        port,
                        batch_validator,
                        arguments,
                        exposure_profile,
                        cancellation,
                        &unsupported,
                        &invalid_arguments,
                        &invalid_cursor,
                        cursor_key,
                    )
                    .await
                }
                VerticalTool::QueryBatch => {
                    execute_query_batch(
                        port,
                        batch_validator,
                        arguments,
                        exposure_profile,
                        cancellation,
                        &unsupported,
                        &invalid_arguments,
                        &invalid_cursor,
                        cursor_key,
                    )
                    .await
                }
                VerticalTool::OperationStatus => {
                    execute_operation_status(port, arguments, cancellation).await
                }
                VerticalTool::CodeLocate => {
                    execute_code_locate(
                        port,
                        arguments,
                        CursorPresentation {
                            shaping: ResponseShaping::Public,
                            exposure_profile,
                        },
                        cancellation,
                        &unsupported,
                        &invalid_arguments,
                        &invalid_cursor,
                        cursor_key,
                    )
                    .await
                }
                VerticalTool::SymbolExplain => {
                    execute_symbol_explain(
                        port,
                        arguments,
                        ResponseShaping::Public,
                        cancellation,
                        &unsupported,
                    )
                    .await
                }
                VerticalTool::SourceRead => {
                    execute_source_read(
                        port,
                        arguments,
                        cancellation,
                        &unsupported,
                        &invalid_arguments,
                    )
                    .await
                }
                VerticalTool::CodeOccurrences => {
                    execute_code_occurrences(port, arguments, cancellation, &invalid_arguments)
                        .await
                }
                VerticalTool::SourceEditorConfig => {
                    execute_source_editorconfig(port, arguments, cancellation, &invalid_arguments)
                        .await
                }
                VerticalTool::SourceFind => {
                    execute_source_find(
                        port,
                        arguments,
                        exposure_profile,
                        cancellation,
                        &unsupported,
                        &invalid_arguments,
                        &invalid_cursor,
                        cursor_key,
                    )
                    .await
                }
            }
        })
    }
}

impl<P> fmt::Debug for FirstSliceToolExecutor<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FirstSliceToolExecutor")
            .finish_non_exhaustive()
    }
}

/// Builds the source-free `query.batch` plan without executing retrieval.
///
/// Only repository metadata is read (to pin the shared generation); the batch
/// plan is validated but no operation runs. Each operation is reported as
/// not-run so the bounded result schema stays satisfied.
async fn explain_query_batch<P>(
    port: Arc<P>,
    repository: RepositoryId,
    plan: &StaticBatchPlan,
    cancellation: RequestCancellation,
) -> Result<ReadEnvelope<QueryBatchData>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let status_request =
        RepositoryStatusPortRequest::new(repository, client_generation(plan.generation().cloned()));
    let status = await_port(
        port.repository_status(status_request, cancellation.clone()),
        cancellation,
    )
    .await?;
    let explanation = rootlight_agent::explain::finalize_plan_for_identity(
        rootlight_agent::explain::static_query_batch_plan(plan),
        status.repository_id,
        status.resolved_generation,
    );
    let operation_results = plan
        .operations()
        .iter()
        .map(|operation| BatchOperationResult {
            id: operation.id().to_owned(),
            tool: operation.tool(),
            status: BatchOperationStatus::NotRun,
            data: None,
            error: None,
            truncated: false,
            next_cursor: RequiredNullable(None),
            usage: None,
            warnings: Vec::new(),
        })
        .collect();
    let data = QueryBatchData {
        batch_status: BatchStatus::Planned,
        generation_id: status.resolved_generation,
        operation_results,
        explanation: Some(explanation),
    };
    explain_envelope_from_status(status, data)
}

#[expect(
    clippy::too_many_arguments,
    reason = "the batch boundary carries checked validators, public errors, and cursor state explicitly"
)]
async fn execute_query_batch<P>(
    port: Arc<P>,
    batch_validator: Arc<MaterializedToolValidator>,
    arguments: Map<String, Value>,
    exposure_profile: ExposureProfile,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
    invalid_arguments: &PublicError,
    invalid_cursor: &PublicError,
    cursor_key: CursorSigningKey,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: QueryBatchInput = decode_input(arguments)?;
    let budget = AnalyticalBudget::new(input.budget.as_ref())?;
    let explain_only = input.explain == Some(true);
    let tools: Vec<McpTool> = input
        .operations
        .iter()
        .map(|operation| mcp_tool_for_batch(operation.tool))
        .collect();
    let dependencies =
        resolve_batch_dependencies(&input.operations).map_err(batch_dependency_error)?;
    BatchPlan::validate(&tools, &dependencies).map_err(batch_plan_error)?;
    preflight_batch_capabilities(&input)?;
    let plan =
        StaticBatchPlan::build(input, exposure_profile).map_err(map_batch_orchestration_error)?;
    preflight_static_batch_inputs(
        &plan,
        batch_validator.as_ref(),
        exposure_profile,
        invalid_arguments,
    )?;

    let repository = repository_id(plan.repository().clone(), unsupported)?;
    let started_at = prepare_port(&port, &cancellation).await?;
    if explain_only {
        let output = explain_query_batch(port, repository, &plan, cancellation).await?;
        return serialize_measured_read_success(output, started_at, budget.limits);
    }
    let operation_failed =
        PublicError::builder(ErrorCode::Internal, BATCH_OPERATION_FAILED_MESSAGE)
            .build()
            .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    let budget_exceeded = authoritative_error(MappedDomainFailure::budget_exceeded());
    let adapter = Arc::new(McpAgentToolPort {
        port: Arc::clone(&port),
        validator: batch_validator,
        unsupported: unsupported.clone(),
        invalid_arguments: invalid_arguments.clone(),
        invalid_cursor: invalid_cursor.clone(),
        exposure_profile,
        cursor_key,
    });
    let errors = BatchPublicErrors::new(binding_invalid_error(), operation_failed, budget_exceeded);
    let output = BatchService
        .execute_plan(adapter, plan, repository, cancellation, errors)
        .await
        .map_err(map_batch_orchestration_error)?;
    serialize_measured_batch_success(output, started_at, budget.limits)
}

fn preflight_batch_capabilities(input: &QueryBatchInput) -> Result<(), ToolExecutionError> {
    for (index, operation) in input.operations.iter().enumerate() {
        let Some(tool) = vertical_tool_for_batch(operation.tool) else {
            return Err(unsupported_field("operations"));
        };
        let arguments = Value::Object(operation.arguments.clone().into());
        if let Err(error) = validate_capability_input(
            tool,
            &arguments,
            CapabilityBindingPolicy::RejectUnprovenRestrictedBindings,
        ) {
            let prefix = format!("operations.{index}.arguments");
            let public = error
                .to_public_error(Some(&prefix))
                .map_err(|_| internal(ToolExecutionFailure::Executor))?;
            return Err(ToolExecutionError::new(public));
        }
    }
    Ok(())
}

fn preflight_static_batch_inputs(
    plan: &StaticBatchPlan,
    validator: &MaterializedToolValidator,
    exposure_profile: ExposureProfile,
    invalid_arguments: &PublicError,
) -> Result<(), ToolExecutionError> {
    for operation in plan.operations() {
        let mut arguments = operation
            .witness_arguments()
            .map_err(map_batch_orchestration_error)?;
        arguments.insert(
            "repository".to_owned(),
            serde_json::to_value(plan.repository())
                .map_err(|_| internal(ToolExecutionFailure::Executor))?,
        );
        if let Some(generation) = plan.generation() {
            arguments.insert(
                "generation".to_owned(),
                serde_json::to_value(generation)
                    .map_err(|_| internal(ToolExecutionFailure::Executor))?,
            );
        }
        validate_local_child_budget(operation.tool(), operation.local_budget())?;
        apply_child_budget(
            operation.tool(),
            operation.effective_budget(),
            &mut arguments,
        )?;
        apply_child_profile(operation.tool(), plan.response_profile(), &mut arguments)?;
        validator
            .validate(operation.descriptor().adapter, &arguments, exposure_profile)
            .map_err(|error| match error {
                MaterializedInputError::Invalid { .. } => {
                    ToolExecutionError::new(invalid_arguments.clone())
                }
                MaterializedInputError::Public(error) => ToolExecutionError::new(*error),
            })?;
    }
    Ok(())
}

/// MCP adapter for the client-free agent tool port.
struct McpAgentToolPort<P> {
    port: Arc<P>,
    validator: Arc<MaterializedToolValidator>,
    unsupported: PublicError,
    invalid_arguments: PublicError,
    invalid_cursor: PublicError,
    exposure_profile: ExposureProfile,
    cursor_key: CursorSigningKey,
}

impl<P> AgentToolPort<RequestCancellation> for McpAgentToolPort<P>
where
    P: FirstSliceClientPort,
{
    fn resolve_identity(
        &self,
        request: AgentIdentityRequest,
        context: AgentResolutionContext<RequestCancellation>,
    ) -> AgentPortFuture<Result<AgentResolvedIdentity, AgentPortError>> {
        let port = Arc::clone(&self.port);
        let unsupported = self.unsupported.clone();
        let deadline = context.deadline();
        let cancellation = context.into_cancellation();
        Box::pin(async move {
            if cancellation.is_cancelled() {
                return Err(AgentPortError::Cancelled);
            }
            let (repository, generation) = request.into_selectors();
            let repository =
                repository_id(repository, &unsupported).map_err(map_agent_child_error)?;
            let requested_generation = generation.clone();
            let request =
                RepositoryStatusPortRequest::new(repository, client_generation(generation));
            let operation = port.repository_status(request, cancellation.clone());
            let mut cancellation_wait = cancellation.clone();
            let response = tokio::select! {
                biased;
                _ = cancellation_wait.cancelled() => {
                    return Err(AgentPortError::Cancelled);
                }
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                    return Err(AgentPortError::DeadlineExceeded);
                }
                response = operation => response,
            }
            .map_err(|error| match error {
                ClientPortError::Public(error) => AgentPortError::Public(error),
                ClientPortError::InvalidResponse => AgentPortError::InvalidResponse,
                ClientPortError::Transport | ClientPortError::Executor => {
                    AgentPortError::Unavailable
                }
            })?;
            if response.repository_id != repository {
                return Err(AgentPortError::InvalidResponse);
            }
            if matches!(
                requested_generation,
                Some(GenerationSelector::Explicit(expected))
                    if response.resolved_generation != expected
            ) {
                return Err(AgentPortError::Public(Box::new(stale_generation_error())));
            }
            Ok(agent_identity_from_status(response))
        })
    }

    fn execute(
        &self,
        request: AgentToolRequest,
        context: AgentCallContext<RequestCancellation>,
    ) -> AgentPortFuture<Result<ReadEnvelope<Value>, AgentPortError>> {
        let port = Arc::clone(&self.port);
        let unsupported = self.unsupported.clone();
        let invalid_arguments = self.invalid_arguments.clone();
        let invalid_cursor = self.invalid_cursor.clone();
        let exposure_profile = self.exposure_profile;
        let cursor_key = self.cursor_key;
        let validator = Arc::clone(&self.validator);
        let budget = context.budget().clone();
        let local_budget = context.local_budget().cloned();
        let response_profile = context.response_profile();
        let pinned_identity = context.pinned_identity().cloned();
        let deadline = context.deadline();
        let local_deadline = context.has_local_deadline();
        let cancellation = context.into_cancellation();
        Box::pin(async move {
            if cancellation.is_cancelled() {
                return Err(AgentPortError::Cancelled);
            }
            let (tool, mut arguments, binding_paths) = request.into_parts();
            validate_local_child_budget(tool, local_budget.as_ref())
                .map_err(map_agent_child_error)?;
            let vertical_tool = vertical_tool_for_batch(tool)
                .ok_or_else(|| AgentPortError::Public(Box::new(unsupported.clone())))?;
            validator
                .validate(vertical_tool, &arguments, exposure_profile)
                .map_err(|error| {
                    map_materialized_input_error(error, &binding_paths, &invalid_arguments)
                })?;
            apply_child_budget(tool, &budget, &mut arguments).map_err(map_agent_child_error)?;
            apply_child_profile(tool, response_profile, &mut arguments)
                .map_err(map_agent_child_error)?;
            validator
                .validate(vertical_tool, &arguments, exposure_profile)
                .map_err(|error| {
                    map_materialized_input_error(error, &binding_paths, &invalid_arguments)
                })?;
            let child_started_at = Instant::now();
            #[cfg(feature = "process-test-hooks")]
            if std::env::var_os("ROOTLIGHT_PROCESS_TEST_BATCH_CANCEL").is_some() {
                return Err(
                    AgentPortError::Cancelled.with_usage(measured_failure_usage(child_started_at))
                );
            }
            let operation = execute_agent_child(
                tool,
                port,
                validator,
                arguments,
                exposure_profile,
                cancellation.clone(),
                &unsupported,
                &invalid_arguments,
                &invalid_cursor,
                cursor_key,
                pinned_identity,
                deadline,
            );
            let response = if let Some(deadline) = deadline {
                let mut cancellation_wait = cancellation.clone();
                tokio::select! {
                    biased;
                    _ = cancellation_wait.cancelled() => {
                        return Err(AgentPortError::Cancelled.with_usage(
                            measured_failure_usage(child_started_at),
                        ));
                    }
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                        let error = if local_deadline {
                            AgentPortError::LocalDeadlineExceeded
                        } else {
                            AgentPortError::DeadlineExceeded
                        };
                        return Err(error.with_usage(measured_failure_usage(child_started_at)));
                    }
                    response = operation => response,
                }
            } else {
                operation.await
            };
            let response = response.map_err(|error| {
                map_agent_child_error(error).with_usage(measured_failure_usage(child_started_at))
            })?;
            let envelope: ReadEnvelope<Value> = serde_json::from_value(Value::Object(response))
                .map_err(|_| {
                    AgentPortError::InvalidResponse
                        .with_usage(measured_failure_usage(child_started_at))
                })?;
            Ok(envelope)
        })
    }
}

impl<P> ContextContinuationCodec for McpAgentToolPort<P>
where
    P: FirstSliceClientPort,
{
    fn open_context_continuation(
        &self,
        cursor: &ContinuationCursor,
        binding: ContextContinuationBinding,
    ) -> Result<ContextContinuationState, ContextContinuationError> {
        let authenticated = AuthenticatedCursor::from_wire(cursor.as_str())
            .map_err(|_| ContextContinuationError::Invalid)?;
        let context =
            context_pack_cursor_context(binding, self.exposure_profile, self.cursor_key.key_id);
        authenticated
            .validate(&context, now_unix_ms(), &self.cursor_key.secret)
            .map_err(|_| ContextContinuationError::Invalid)?;
        let state = ContextContinuationState::decode(authenticated.last_sort_key())?;
        if state.output_budget() > u32::from(binding.token_budget) {
            return Err(ContextContinuationError::Invalid);
        }
        Ok(state)
    }

    fn seal_context_continuation(
        &self,
        state: ContextContinuationState,
        binding: ContextContinuationBinding,
    ) -> Result<ContinuationCursor, ContextContinuationError> {
        if state.output_budget() > u32::from(binding.token_budget) {
            return Err(ContextContinuationError::Invalid);
        }
        let context =
            context_pack_cursor_context(binding, self.exposure_profile, self.cursor_key.key_id);
        let cursor = AuthenticatedCursor::create(
            context,
            state.encode(),
            now_unix_ms(),
            &self.cursor_key.secret,
        )
        .map_err(|_| ContextContinuationError::Unavailable)?;
        ContinuationCursor::parse(&cursor.to_wire())
            .map_err(|_| ContextContinuationError::Unavailable)
    }
}

impl<P> PlanChangePort<RequestCancellation> for McpAgentToolPort<P>
where
    P: FirstSliceClientPort,
{
    fn plan_change(
        &self,
        request: PlanChangeRequest,
        context: AgentCallContext<RequestCancellation>,
    ) -> rootlight_agent::change::PlanChangePortFuture<Result<PlanChangePortOutput, AgentPortError>>
    {
        let port = Arc::clone(&self.port);
        let deadline = context.deadline();
        let requested_budget = context.budget().clone();
        let cancellation = context.into_cancellation();
        Box::pin(async move {
            if cancellation.is_cancelled() {
                return Err(AgentPortError::Cancelled);
            }
            let expected = request.clone();
            let budget =
                AnalyticalBudget::new(Some(&requested_budget)).map_err(map_agent_child_error)?;
            let operation = port.plan_change(request, budget.options, cancellation.clone());
            let response = if let Some(deadline) = deadline {
                let mut cancellation_wait = cancellation.clone();
                tokio::select! {
                    biased;
                    _ = cancellation_wait.cancelled() => {
                        return Err(AgentPortError::Cancelled);
                    }
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                        return Err(AgentPortError::DeadlineExceeded);
                    }
                    response = operation => response,
                }
            } else {
                operation.await
            }
            .map_err(map_port_error)
            .map_err(map_agent_child_error)?;
            adapt_plan_change_response(response, &expected).map_err(map_agent_child_error)
        })
    }
}

fn vertical_tool_for_batch(tool: BatchTool) -> Option<VerticalTool> {
    Some(batch_descriptor(tool).adapter)
}

fn apply_child_budget(
    tool: BatchTool,
    budget: &ResponseBudget,
    arguments: &mut Map<String, Value>,
) -> Result<(), ToolExecutionError> {
    if budget.evidence_level.is_some() {
        return Err(unsupported_field("budget"));
    }
    if tool != BatchTool::ContextPack {
        let mut transported = budget.clone();
        // The batch ledger accounts public estimated tokens after the
        // canonical child envelope is mapped. Applying that aggregate limit
        // to a daemon's richer internal DTO would reject child results whose
        // public representation still fits the authoritative parent budget.
        transported.max_tokens = None;
        if tool == BatchTool::CodeLocate {
            let requested_max_results = arguments
                .get("max_results")
                .and_then(Value::as_u64)
                .unwrap_or(20)
                .min(200);
            let requested_max_results = u16::try_from(requested_max_results)
                .map_err(|_| internal(ToolExecutionFailure::Executor))?;
            transported.max_results = Some(
                transported
                    .max_results
                    .unwrap_or(requested_max_results)
                    .min(requested_max_results),
            );
        }
        // The daemon protocol cannot represent sub-10 ms request timeouts.
        // The outer batch deadline still wins the biased cancellation race.
        if transported.timeout_ms.is_some_and(|timeout| timeout < 10) {
            transported.timeout_ms = Some(10);
        }
        arguments.insert(
            "budget".to_owned(),
            serde_json::to_value(transported)
                .map_err(|_| internal(ToolExecutionFailure::Executor))?,
        );
    }
    match tool {
        BatchTool::ContextPack => {
            if let Some(tokens) = budget.max_tokens {
                if tokens < 500 {
                    return Err(ToolExecutionError::new(authoritative_error(
                        MappedDomainFailure::budget_exceeded(),
                    )));
                }
                lower_numeric_argument(arguments, "token_budget", Some(u64::from(tokens)));
            }
        }
        BatchTool::PlanChange => {
            lower_numeric_argument(
                arguments,
                "max_steps",
                budget.max_results.map(|limit| u64::from(limit).min(100)),
            );
        }
        BatchTool::CodeLocate
        | BatchTool::SymbolExplain
        | BatchTool::SymbolRelationships
        | BatchTool::FlowTrace
        | BatchTool::ChangeImpact
        | BatchTool::TestsSelect
        | BatchTool::ArchitectureOverview
        | BatchTool::ArchitectureCycles
        | BatchTool::CodeDead
        | BatchTool::SourceRead => {}
    }
    Ok(())
}

fn apply_child_profile(
    tool: BatchTool,
    profile: ResponseProfile,
    arguments: &mut Map<String, Value>,
) -> Result<(), ToolExecutionError> {
    match batch_descriptor(tool).response_profiles {
        BatchResponseProfilePolicy::Fixed(fixed) if fixed == profile => Ok(()),
        BatchResponseProfilePolicy::Fixed(_) => Err(unsupported_field("response_profile")),
        BatchResponseProfilePolicy::Selectable {
            wire_field,
            supported,
            ..
        } if supported.contains(&profile) => {
            arguments.insert(
                wire_field.to_owned(),
                serde_json::to_value(profile)
                    .map_err(|_| internal(ToolExecutionFailure::Executor))?,
            );
            Ok(())
        }
        BatchResponseProfilePolicy::Selectable { .. } => Err(unsupported_field("response_profile")),
    }
}

fn measured_failure_usage(started_at: Instant) -> UsageSummary {
    UsageSummary {
        rows: 0,
        edges: 0,
        source_bytes: 0,
        json_bytes: 0,
        estimated_tokens: 0,
        wall_time_ms: u64::try_from(started_at.elapsed().as_micros())
            .unwrap_or(u64::MAX)
            .div_ceil(1_000),
        cache_status: CacheStatus::Miss,
        trace_id: "batch-child-failure".to_owned(),
    }
}

fn validate_local_child_budget(
    tool: BatchTool,
    local: Option<&ResponseBudget>,
) -> Result<(), ToolExecutionError> {
    let Some(local) = local else {
        return Ok(());
    };
    if local.evidence_level.is_some() {
        return Err(unsupported_field("local_budget_evidence_level"));
    }
    if tool == BatchTool::ContextPack
        && (local.max_results.is_some()
            || local.max_source_bytes.is_some()
            || local.max_traversal_facts.is_some()
            || local.max_depth.is_some()
            || local.max_paths.is_some())
    {
        return Err(unsupported_field("local_budget"));
    }
    Ok(())
}

fn lower_numeric_argument(arguments: &mut Map<String, Value>, field: &str, limit: Option<u64>) {
    let Some(limit) = limit else {
        return;
    };
    match arguments.get_mut(field) {
        Some(Value::Number(current)) => {
            if let Some(value) = current.as_u64() {
                *current = serde_json::Number::from(value.min(limit));
            }
        }
        Some(_) => {}
        None => {
            arguments.insert(field.to_owned(), Value::from(limit));
        }
    }
}

fn map_materialized_input_error(
    error: MaterializedInputError,
    binding_paths: &[String],
    invalid_arguments: &PublicError,
) -> AgentPortError {
    match error {
        MaterializedInputError::Invalid { instance_path } => {
            let public = if instance_path
                .as_deref()
                .is_some_and(|path| binding_path_overlaps(path, binding_paths))
            {
                binding_type_mismatch_error()
            } else {
                invalid_arguments.clone()
            };
            AgentPortError::Public(Box::new(public))
        }
        MaterializedInputError::Public(error) => {
            if error.code() == ErrorCode::TypeMismatch
                && public_error_overlaps_bindings(&error, binding_paths)
            {
                AgentPortError::Public(Box::new(binding_type_mismatch_error()))
            } else {
                AgentPortError::Public(error)
            }
        }
    }
}

fn public_error_overlaps_bindings(error: &PublicError, binding_paths: &[String]) -> bool {
    error.next_actions().iter().any(|action| {
        let NextAction::CorrectField { field } = action else {
            return false;
        };
        let path = format!("/{}", field.as_str());
        binding_path_overlaps(&path, binding_paths)
    })
}

fn binding_path_overlaps(error_path: &str, binding_paths: &[String]) -> bool {
    if error_path.is_empty() {
        return false;
    }
    binding_paths.iter().any(|binding_path| {
        json_pointer_is_ancestor(error_path, binding_path)
            || json_pointer_is_ancestor(binding_path, error_path)
    })
}

fn json_pointer_is_ancestor(ancestor: &str, descendant: &str) -> bool {
    ancestor == descendant
        || descendant
            .strip_prefix(ancestor)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

/// Maps one admitted child request to its concrete MCP/daemon adapter.
#[expect(
    clippy::too_many_arguments,
    reason = "the child boundary carries checked validators, public errors, and cursor state explicitly"
)]
async fn execute_agent_child<P>(
    tool: BatchTool,
    port: Arc<P>,
    validator: Arc<MaterializedToolValidator>,
    arguments: Map<String, Value>,
    exposure_profile: ExposureProfile,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
    invalid_arguments: &PublicError,
    invalid_cursor: &PublicError,
    cursor_key: CursorSigningKey,
    pinned_identity: Option<AgentResolvedIdentity>,
    pinned_deadline: Option<Instant>,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    match tool {
        BatchTool::CodeLocate => {
            execute_code_locate(
                port,
                arguments,
                CursorPresentation {
                    shaping: ResponseShaping::CanonicalInternal,
                    exposure_profile,
                },
                cancellation,
                unsupported,
                invalid_arguments,
                invalid_cursor,
                cursor_key,
            )
            .await
        }
        BatchTool::SymbolExplain => {
            execute_symbol_explain(
                port,
                arguments,
                ResponseShaping::CanonicalInternal,
                cancellation,
                unsupported,
            )
            .await
        }
        BatchTool::SourceRead => {
            let output = execute_source_read(
                port,
                arguments,
                cancellation,
                unsupported,
                invalid_arguments,
            )
            .await?;
            if output
                .get("data")
                .and_then(|data| data.get("source_recovery"))
                .is_some_and(|recovery| !recovery.is_null())
            {
                return Err(source_recovery::retained_contract_error());
            }
            Ok(output)
        }
        BatchTool::SymbolRelationships => {
            execute_symbol_relationships(
                port,
                arguments,
                CursorPresentation {
                    shaping: ResponseShaping::CanonicalInternal,
                    exposure_profile,
                },
                cancellation,
                unsupported,
                invalid_cursor,
                cursor_key,
            )
            .await
        }
        BatchTool::FlowTrace => {
            execute_flow_trace(
                port,
                arguments,
                ResponseShaping::CanonicalInternal,
                cancellation,
                unsupported,
            )
            .await
        }
        BatchTool::ChangeImpact => {
            execute_change_impact(
                port,
                arguments,
                ResponseShaping::CanonicalInternal,
                cancellation,
                unsupported,
            )
            .await
        }
        BatchTool::TestsSelect => {
            execute_tests_select(
                port,
                arguments,
                ResponseShaping::CanonicalInternal,
                cancellation,
                unsupported,
            )
            .await
        }
        BatchTool::ArchitectureOverview => {
            execute_architecture_overview(
                port,
                arguments,
                ResponseShaping::CanonicalInternal,
                cancellation,
                unsupported,
            )
            .await
        }
        BatchTool::ArchitectureCycles => {
            execute_architecture_cycles(
                port,
                arguments,
                ResponseShaping::CanonicalInternal,
                cancellation,
                unsupported,
            )
            .await
        }
        BatchTool::CodeDead => {
            execute_code_dead(
                port,
                arguments,
                ResponseShaping::CanonicalInternal,
                cancellation,
                unsupported,
            )
            .await
        }
        BatchTool::ContextPack => {
            let identity =
                pinned_identity.ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
            let deadline =
                pinned_deadline.ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
            execute_context_pack_with_identity(
                port,
                validator,
                arguments,
                exposure_profile,
                cancellation,
                identity,
                deadline,
                unsupported,
                invalid_arguments,
                invalid_cursor,
                cursor_key,
            )
            .await
        }
        BatchTool::PlanChange => {
            let identity =
                pinned_identity.ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
            let deadline =
                pinned_deadline.ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
            execute_plan_change_with_identity(
                port,
                validator,
                arguments,
                exposure_profile,
                cancellation,
                identity,
                deadline,
                unsupported,
                invalid_arguments,
                invalid_cursor,
                cursor_key,
            )
            .await
        }
    }
}

fn map_agent_child_error(error: ToolExecutionError) -> AgentPortError {
    if let Some(public) = error.public_error() {
        return AgentPortError::Public(Box::new(public.clone()));
    }
    match error.failure() {
        Some(ToolExecutionFailure::InvalidResponse) => AgentPortError::InvalidResponse,
        Some(ToolExecutionFailure::Transport | ToolExecutionFailure::Executor) | None => {
            AgentPortError::Unavailable
        }
    }
}

fn map_batch_orchestration_error(error: BatchOrchestrationError) -> ToolExecutionError {
    match error {
        BatchOrchestrationError::InvalidArguments => invalid_input(),
        BatchOrchestrationError::UnsupportedProfile => unsupported_field("response_profile"),
        BatchOrchestrationError::BudgetExceeded | BatchOrchestrationError::DeadlineExceeded => {
            ToolExecutionError::new(authoritative_error(MappedDomainFailure::budget_exceeded()))
        }
        BatchOrchestrationError::IdentityResolution(error) => ToolExecutionError::new(*error),
        BatchOrchestrationError::Cancelled | BatchOrchestrationError::Internal => {
            internal(ToolExecutionFailure::Executor)
        }
        BatchOrchestrationError::InvalidResponse => internal(ToolExecutionFailure::InvalidResponse),
        _ => internal(ToolExecutionFailure::Executor),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "context assembly carries checked validators, public errors, and cursor state explicitly"
)]
async fn execute_context_pack<P>(
    port: Arc<P>,
    validator: Arc<MaterializedToolValidator>,
    arguments: Map<String, Value>,
    exposure_profile: ExposureProfile,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
    invalid_arguments: &PublicError,
    invalid_cursor: &PublicError,
    cursor_key: CursorSigningKey,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let mut input: ContextPackInput = decode_input(arguments)?;
    let limits = BudgetLimits::server_ceiling();
    let repository = repository_id(input.repository.clone(), unsupported)?;
    let adapter = Arc::new(McpAgentToolPort {
        port: Arc::clone(&port),
        validator,
        unsupported: unsupported.clone(),
        invalid_arguments: invalid_arguments.clone(),
        invalid_cursor: invalid_cursor.clone(),
        exposure_profile,
        cursor_key,
    });
    if let Some(cursor) = input.continuation.as_ref() {
        let authenticated = AuthenticatedCursor::from_wire(cursor.as_str())
            .map_err(|_| ToolExecutionError::new(invalid_cursor.clone()))?;
        let cursor_generation = authenticated.generation();
        if matches!(
            input.generation.as_ref(),
            Some(GenerationSelector::Explicit(explicit)) if *explicit != cursor_generation
        ) {
            return Err(ToolExecutionError::new(invalid_cursor.clone()));
        }
        let canonical = CanonicalContextPackRequest::new(&input, repository, cursor_generation)
            .map_err(|_| ToolExecutionError::new(invalid_arguments.clone()))?;
        let binding = ContextContinuationBinding {
            repository: canonical.repository(),
            generation: canonical.generation(),
            request_digest: canonical.digest_bytes(),
            response_profile: canonical.response_profile(),
            token_budget: canonical.token_budget(),
            planner_version: rootlight_mcp_contract::context::PLANNER_VERSION,
            role_policy_version: rootlight_mcp_contract::context::OBJECTIVE_ROLE_POLICY_VERSION,
        };
        adapter
            .open_context_continuation(cursor, binding)
            .map_err(|_| ToolExecutionError::new(invalid_cursor.clone()))?;
        input.generation = Some(GenerationSelector::Explicit(cursor_generation));
    }
    prepare_port(&port, &cancellation).await?;
    let output = ContextPackService
        .execute(adapter, input, repository, cancellation)
        .await
        .map_err(|error| map_context_pack_service_error(error, unsupported, invalid_cursor))?;
    serialize_context_pack_success(output, limits)
}

#[expect(
    clippy::too_many_arguments,
    reason = "the batch adapter carries its checked validator, pinned identity, public errors, and cursor state"
)]
async fn execute_context_pack_with_identity<P>(
    port: Arc<P>,
    validator: Arc<MaterializedToolValidator>,
    arguments: Map<String, Value>,
    exposure_profile: ExposureProfile,
    cancellation: RequestCancellation,
    identity: AgentResolvedIdentity,
    deadline: Instant,
    unsupported: &PublicError,
    invalid_arguments: &PublicError,
    invalid_cursor: &PublicError,
    cursor_key: CursorSigningKey,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: ContextPackInput = decode_input(arguments)?;
    let limits = BudgetLimits::server_ceiling();
    let repository = repository_id(input.repository.clone(), unsupported)?;
    let adapter = Arc::new(McpAgentToolPort {
        port,
        validator,
        unsupported: unsupported.clone(),
        invalid_arguments: invalid_arguments.clone(),
        invalid_cursor: invalid_cursor.clone(),
        exposure_profile,
        cursor_key,
    });
    let output = ContextPackService
        .execute_with_identity(adapter, input, repository, identity, cancellation, deadline)
        .await
        .map_err(|error| map_context_pack_service_error(error, unsupported, invalid_cursor))?;
    serialize_context_pack_success(output, limits)
}

fn map_context_pack_service_error(
    error: ContextPackServiceError,
    unsupported: &PublicError,
    invalid_cursor: &PublicError,
) -> ToolExecutionError {
    match error {
        ContextPackServiceError::UnsupportedField(field) => unsupported_field(field),
        ContextPackServiceError::EmptySeeds => ToolExecutionError::new(unsupported.clone()),
        ContextPackServiceError::InvalidContinuation => {
            ToolExecutionError::new(invalid_cursor.clone())
        }
        ContextPackServiceError::Public(error) => ToolExecutionError::new(*error),
        ContextPackServiceError::DeadlineExceeded | ContextPackServiceError::BudgetExceeded => {
            ToolExecutionError::new(authoritative_error(MappedDomainFailure::budget_exceeded()))
        }
        ContextPackServiceError::InvalidResponse => internal(ToolExecutionFailure::InvalidResponse),
        ContextPackServiceError::Cancelled | ContextPackServiceError::Unavailable => {
            internal(ToolExecutionFailure::Executor)
        }
        _ => internal(ToolExecutionFailure::Executor),
    }
}

/// Lists one immutable page of repositories known to the daemon process.
async fn execute_repo_list<P>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    exposure_profile: ExposureProfile,
    cancellation: RequestCancellation,
    invalid_cursor: &PublicError,
    cursor_key: CursorSigningKey,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: RepoListInput = decode_input(arguments)?;
    let explain_only = input.explain == Some(true);
    if !is_compact_profile(input.response_profile) {
        return Err(unsupported_field("response_profile"));
    }
    let page_size = input.max_results.unwrap_or(DEFAULT_REPO_LIST_RESULTS);
    let states_were_present = input.states.is_some();
    let mut states = input.states.unwrap_or_default();
    states.sort_unstable();
    states.dedup();
    let client_states: Vec<_> = states.iter().copied().map(client_catalog_state).collect();
    let client_states = states_were_present.then_some(client_states);
    let normalized = client::RepositoryCatalogPageRequest::new(
        page_size,
        input.query.as_deref(),
        client_states.as_deref(),
        None,
        None,
    )
    .map_err(|_| invalid_input())?;
    let normalized_query = normalized.normalized_query().map(str::to_owned);
    let canonical_states = normalized.states().map(<[_]>::to_vec);
    let plan_context = rootlight_agent::explain::RepoListPlanContext::new(
        page_size,
        normalized_query.is_some(),
        states.iter().copied(),
        ResponseProfile::Compact,
    )
    .map_err(|_| invalid_input())?;
    let plan = rootlight_agent::explain::repo_list_plan(&plan_context);

    // Snapshot bytes are read from the opaque cursor only to construct the
    // expected context. No daemon lookup occurs until the MAC and every bound
    // request dimension have been validated.
    let parsed_cursor = input
        .cursor
        .as_ref()
        .map(|cursor| {
            AuthenticatedCursor::from_wire(cursor.as_str())
                .map_err(|_| ToolExecutionError::new(invalid_cursor.clone()))
        })
        .transpose()?;
    let cursor_snapshot = parsed_cursor.as_ref().map(AuthenticatedCursor::snapshot_id);
    let continuation = if let Some(parsed) = parsed_cursor.as_ref() {
        let snapshot = cursor_snapshot.expect("parsed cursor exposes its snapshot");
        let context = repo_list_cursor_context(
            normalized_query.as_deref(),
            canonical_states.as_deref(),
            page_size,
            snapshot,
            &plan,
            exposure_profile,
            cursor_key.key_id,
        );
        parsed
            .validate(&context, now_unix_ms(), &cursor_key.secret)
            .map_err(|_| ToolExecutionError::new(invalid_cursor.clone()))?;
        Some(
            client::RepositoryCatalogSortKey::from_bytes(parsed.last_sort_key())
                .map_err(|_| ToolExecutionError::new(invalid_cursor.clone()))?,
        )
    } else {
        None
    };

    let snapshot = cursor_snapshot.map(client::RepositoryCatalogSnapshotId::from_bytes);
    let request = client::RepositoryCatalogPageRequest::new(
        page_size,
        normalized_query.as_deref(),
        canonical_states.as_deref(),
        snapshot,
        continuation,
    )
    .map_err(|_| invalid_input())?;
    let started_at = prepare_port(&port, &cancellation).await?;
    let future = port.repository_catalog_page(request, cancellation.clone());
    let page = await_port(future, cancellation).await?;
    let total_count = page
        .total_count
        .ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
    let snapshot_bytes = *page.snapshot_id.as_bytes();
    let snapshot_id = printable_catalog_snapshot(snapshot_bytes)?;
    let repositories = if explain_only {
        Vec::new()
    } else {
        page.repositories
            .into_iter()
            .map(map_catalog_entry)
            .collect::<Result<Vec<_>, _>>()?
    };
    let rows = u64::try_from(repositories.len())
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
    let truncated = !explain_only && page.truncated;
    let context = repo_list_cursor_context(
        normalized_query.as_deref(),
        canonical_states.as_deref(),
        page_size,
        snapshot_bytes,
        &plan,
        exposure_profile,
        cursor_key.key_id,
    );
    let next_cursor = if truncated {
        let next_after = page
            .next_after
            .ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
        let next = AuthenticatedCursor::create(
            context,
            next_after.as_bytes().to_vec(),
            now_unix_ms(),
            &cursor_key.secret,
        )
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
        RequiredNullable(Some(
            ContinuationCursor::parse(&next.to_wire())
                .map_err(|_| internal(ToolExecutionFailure::Executor))?,
        ))
    } else {
        RequiredNullable(None)
    };
    let data = RepoListData {
        repositories,
        total_count,
        explanation: explain_only
            .then(|| rootlight_agent::explain::finalize_plan(plan, snapshot_id.as_str())),
    };
    let envelope = CatalogEnvelope {
        schema_version: RepoListSchemaVersion::V2_0,
        snapshot_id,
        data,
        truncated,
        next_cursor,
        usage: UsageSummary {
            rows,
            edges: 0,
            source_bytes: 0,
            json_bytes: 0,
            estimated_tokens: 0,
            wall_time_ms: 0,
            cache_status: CacheStatus::NotApplicable,
            trace_id: "catalog-page".to_owned(),
        },
        warnings: Vec::new(),
        trust: TrustClassification::UntrustedRepositoryData,
    };
    serialize_catalog_success(envelope, started_at)
}

fn map_catalog_entry(
    entry: client::RepositoryCatalogEntry,
) -> Result<RepositoryEntry, ToolExecutionError> {
    let has_active_generation = entry.active_generation.is_some();
    let coverage = if entry.coverage.is_empty() {
        None
    } else {
        Some(status_coverage_report_checked(&entry.coverage)?)
    };
    Ok(RepositoryEntry {
        repository_id: entry.repository_id,
        display_name: entry.display_name,
        state: catalog_repository_state(entry.state),
        active_generation: RequiredNullable(entry.active_generation),
        generation_count: entry.generation_count,
        alias: RequiredNullable(entry.alias),
        languages: entry.languages,
        structural_freshness: RequiredNullable(
            has_active_generation.then(|| catalog_freshness(entry.structural_freshness)),
        ),
        semantic_freshness: RequiredNullable(
            has_active_generation.then(|| catalog_freshness(entry.semantic_freshness)),
        ),
        coverage: RequiredNullable(coverage),
    })
}

fn status_coverage_report_checked(
    entries: &[client::RepositoryCoverageEntry],
) -> Result<CoverageReport, ToolExecutionError> {
    let total_files = checked_coverage_sum(entries, |entry| entry.discovered_files)?;
    let indexed_files = checked_coverage_sum(entries, |entry| entry.indexed_files)?;
    let languages = entries
        .iter()
        .map(|entry| LanguageCoverageReport {
            language: entry.language.clone(),
            tier: tier_label(&entry.tier),
            files_indexed: entry.indexed_files,
            files_skipped: entry.discovered_files.saturating_sub(entry.indexed_files),
            missing_build_context: 0,
        })
        .collect();
    Ok(CoverageReport {
        status: aggregate_coverage_status(entries),
        languages,
        total_files,
        indexed_files,
        skipped_files: total_files.saturating_sub(indexed_files),
    })
}

fn checked_coverage_sum(
    entries: &[client::RepositoryCoverageEntry],
    value: impl Fn(&client::RepositoryCoverageEntry) -> u64,
) -> Result<u64, ToolExecutionError> {
    entries.iter().try_fold(0_u64, |sum, entry| {
        sum.checked_add(value(entry))
            .ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))
    })
}

/// Default page size for `repo.list`.
const DEFAULT_REPO_LIST_RESULTS: u16 = 20;

/// Builds the list-level cursor context for `repo.list`.
///
/// `repo.list` has no single repository generation, so the cursor derives
/// catalog-level identities from the immutable snapshot rather than using
/// ambiguous all-zero sentinels.
fn repo_list_cursor_context(
    query: Option<&str>,
    states: Option<&[client::RepositoryCatalogState]>,
    page_size: u16,
    snapshot_id: [u8; 32],
    plan: &PlanExplanation,
    exposure_profile: ExposureProfile,
    key_id: u64,
) -> CursorContext {
    let repository_digest = domain_hash(b"rootlight.repo-list.repository.v1", &snapshot_id);
    let generation_digest = domain_hash(b"rootlight.repo-list.generation.v1", &snapshot_id);
    CursorContext {
        repository: RepositoryId::from_bytes(
            repository_digest[..16]
                .try_into()
                .expect("digest contains a repository identity"),
        ),
        generation: GenerationId::from_bytes(
            generation_digest[..20]
                .try_into()
                .expect("digest contains a generation identity"),
        ),
        tool: McpTool::RepoList,
        tool_major_version: 2,
        query_fingerprint: repo_list_fingerprint(query, states, page_size),
        plan_fingerprint: repo_list_plan_fingerprint(plan, &snapshot_id),
        response_profile: ResponseProfile::Compact,
        exposure_profile,
        snapshot_id,
        page_size,
        key_id,
    }
}

fn repo_list_fingerprint(
    query: Option<&str>,
    states: Option<&[client::RepositoryCatalogState]>,
    page_size: u16,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"rootlight.repo-list.request.v2");
    match query {
        Some(query) => {
            hasher.update(&[1]);
            hash_length_prefixed(&mut hasher, query.as_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
    match states {
        Some(states) => {
            hasher.update(&[1]);
            hasher.update(
                &u64::try_from(states.len())
                    .unwrap_or(u64::MAX)
                    .to_le_bytes(),
            );
            for state in states {
                hash_length_prefixed(&mut hasher, catalog_state_label(*state).as_bytes());
            }
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hasher.update(&page_size.to_le_bytes());
    hasher.update(&2_u16.to_le_bytes());
    hasher.update(&u32::from(rootlight_agent::explain::REPO_LIST_SORT_VERSION).to_le_bytes());
    hasher.update(&[0]);
    *hasher.finalize().as_bytes()
}

fn repo_list_plan_fingerprint(plan: &PlanExplanation, snapshot_id: &[u8; 32]) -> [u8; 32] {
    let catalog_identity = printable_catalog_snapshot_text(*snapshot_id);
    rootlight_agent::explain::physical_plan_fingerprint(plan, &catalog_identity)
}

fn printable_catalog_snapshot(
    snapshot_id: [u8; 32],
) -> Result<CatalogSnapshotId, ToolExecutionError> {
    CatalogSnapshotId::parse(&printable_catalog_snapshot_text(snapshot_id))
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

fn printable_catalog_snapshot_text(snapshot_id: [u8; 32]) -> String {
    format!(
        "catalog1_{}",
        blake3::Hash::from_bytes(snapshot_id).to_hex()
    )
}

fn hash_length_prefixed(hasher: &mut blake3::Hasher, value: &[u8]) {
    hasher.update(&u64::try_from(value.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(value);
}

fn domain_hash(domain: &[u8], value: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hash_length_prefixed(&mut hasher, value);
    *hasher.finalize().as_bytes()
}

fn parse_repository_cursor(
    cursor: Option<&ContinuationCursor>,
    invalid_cursor: &PublicError,
) -> Result<Option<AuthenticatedCursor>, ToolExecutionError> {
    cursor
        .map(|cursor| {
            AuthenticatedCursor::from_wire(cursor.as_str())
                .map_err(|_| ToolExecutionError::new(invalid_cursor.clone()))
        })
        .transpose()
}

fn pin_request_generation(
    generation: &mut client::GenerationSelector,
    cursor: &AuthenticatedCursor,
    invalid_cursor: &PublicError,
) -> Result<(), ToolExecutionError> {
    match *generation {
        client::GenerationSelector::Active => {
            *generation = client::GenerationSelector::Generation(cursor.generation());
            Ok(())
        }
        client::GenerationSelector::Generation(requested) if requested == cursor.generation() => {
            Ok(())
        }
        client::GenerationSelector::Generation(_) => {
            Err(ToolExecutionError::new(invalid_cursor.clone()))
        }
    }
}

fn decode_page_offset(
    bytes: &[u8],
    invalid_cursor: &PublicError,
) -> Result<u64, ToolExecutionError> {
    let offset = bytes
        .try_into()
        .map(u64::from_be_bytes)
        .map_err(|_| ToolExecutionError::new(invalid_cursor.clone()))?;
    if offset == 0 {
        return Err(ToolExecutionError::new(invalid_cursor.clone()));
    }
    Ok(offset)
}

fn validate_repository_cursor(
    cursor: &AuthenticatedCursor,
    context: &CursorContext,
    invalid_cursor: &PublicError,
    cursor_key: CursorSigningKey,
) -> Result<(), ToolExecutionError> {
    cursor
        .validate(context, now_unix_ms(), &cursor_key.secret)
        .map_err(|_| ToolExecutionError::new(invalid_cursor.clone()))
}

fn create_page_cursor(
    next_offset: Option<u64>,
    context: CursorContext,
    cursor_key: CursorSigningKey,
) -> Result<Option<ContinuationCursor>, ToolExecutionError> {
    next_offset
        .map(|offset| {
            let cursor = AuthenticatedCursor::create(
                context,
                offset.to_be_bytes().to_vec(),
                now_unix_ms(),
                &cursor_key.secret,
            )
            .map_err(|_| internal(ToolExecutionFailure::Executor))?;
            ContinuationCursor::parse(&cursor.to_wire())
                .map_err(|_| internal(ToolExecutionFailure::Executor))
        })
        .transpose()
}

fn repository_snapshot_id(repository: RepositoryId, generation: GenerationId) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"rootlight.repository-generation.snapshot.v1");
    hasher.update(repository.as_bytes());
    hasher.update(generation.as_bytes());
    *hasher.finalize().as_bytes()
}

fn context_pack_cursor_context(
    binding: ContextContinuationBinding,
    exposure_profile: ExposureProfile,
    key_id: u64,
) -> CursorContext {
    let mut request_hasher =
        blake3::Hasher::new_derive_key("rootlight.context-pack.cursor-request.v1");
    request_hasher.update(&binding.request_digest);
    hash_budget_limits(&mut request_hasher, BudgetLimits::server_ceiling());
    let query_fingerprint = *request_hasher.finalize().as_bytes();

    let mut plan_hasher = blake3::Hasher::new_derive_key("rootlight.context-pack.cursor-plan.v1");
    plan_hasher.update(&binding.planner_version.to_le_bytes());
    plan_hasher.update(&binding.role_policy_version.to_le_bytes());
    let plan_fingerprint = *plan_hasher.finalize().as_bytes();

    repository_cursor_context(
        McpTool::ContextPack,
        binding.repository,
        binding.generation,
        exposure_profile,
        binding.response_profile,
        binding.token_budget,
        query_fingerprint,
        plan_fingerprint,
        key_id,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "the cursor context must bind every independent public request dimension"
)]
fn repository_cursor_context(
    tool: McpTool,
    repository: RepositoryId,
    generation: GenerationId,
    exposure_profile: ExposureProfile,
    response_profile: ResponseProfile,
    page_size: u16,
    query_fingerprint: [u8; 32],
    plan_fingerprint: [u8; 32],
    key_id: u64,
) -> CursorContext {
    CursorContext {
        repository,
        generation,
        tool,
        tool_major_version: 1,
        query_fingerprint,
        plan_fingerprint,
        response_profile,
        exposure_profile,
        snapshot_id: repository_snapshot_id(repository, generation),
        page_size,
        key_id,
    }
}

fn code_locate_cursor_context(
    request: &CodeLocatePortRequest,
    generation: GenerationId,
    exposure_profile: ExposureProfile,
    response_profile: ResponseProfile,
    budget: BudgetLimits,
    key_id: u64,
) -> CursorContext {
    let mut request_hasher = blake3::Hasher::new();
    request_hasher.update(b"rootlight.code-locate.request.v1");
    request_hasher.update(request.repository.as_bytes());
    request_hasher.update(request.query.as_bytes());
    request_hasher.update(&[locate_mode_tag(request.mode)]);
    request_hasher.update(&request.maximum_results.to_le_bytes());
    if !request.languages.is_empty() {
        request_hasher.update(b"\0languages\0");
        for language in &request.languages {
            request_hasher.update(language.as_bytes());
            request_hasher.update(&[0]);
        }
    }
    if !request.path_prefixes.is_empty() {
        request_hasher.update(b"\0path-prefixes\0");
        for path in &request.path_prefixes {
            request_hasher.update(path.as_bytes());
            request_hasher.update(&[0]);
        }
    }
    if let Some(kinds) = &request.kinds {
        request_hasher.update(b"\0kinds\0");
        for kind in kinds {
            request_hasher.update(kind.as_bytes());
            request_hasher.update(&[0]);
        }
    }
    hash_budget_limits(&mut request_hasher, budget);
    let query_fingerprint = *request_hasher.finalize().as_bytes();
    let mut plan_material = Vec::from(query_fingerprint);
    plan_material.extend_from_slice(b"lexical-rank-desc-symbol-id-asc.v1");
    repository_cursor_context(
        McpTool::CodeLocate,
        request.repository,
        generation,
        exposure_profile,
        response_profile,
        u16::try_from(request.maximum_results).expect("public locate page size is at most 200"),
        query_fingerprint,
        domain_hash(b"rootlight.code-locate.plan.v1", &plan_material),
        key_id,
    )
}

fn locate_mode_tag(mode: LocateMode) -> u8 {
    match mode {
        LocateMode::Exact => 0,
        LocateMode::Prefix => 1,
        LocateMode::Text => 2,
        LocateMode::SafeRegex => 3,
        LocateMode::Glob => 4,
    }
}

fn symbol_relationships_cursor_context(
    request: &SymbolRelationshipsPortRequest,
    generation: GenerationId,
    exposure_profile: ExposureProfile,
    response_profile: ResponseProfile,
    budget: BudgetLimits,
    key_id: u64,
) -> CursorContext {
    let mut request_hasher = blake3::Hasher::new();
    request_hasher.update(b"rootlight.symbol-relationships.request.v1");
    request_hasher.update(request.repository.as_bytes());
    for seed in &request.seeds {
        request_hasher.update(seed.as_bytes());
    }
    for relation in &request.relations {
        request_hasher.update(relation.as_bytes());
        request_hasher.update(&[0]);
    }
    request_hasher.update(request.direction.as_deref().unwrap_or("natural").as_bytes());
    request_hasher.update(&request.min_confidence.unwrap_or(700).to_le_bytes());
    request_hasher.update(&request.max_results.unwrap_or(50).to_le_bytes());
    hash_budget_limits(&mut request_hasher, budget);
    let query_fingerprint = *request_hasher.finalize().as_bytes();
    let mut plan_material = Vec::from(query_fingerprint);
    plan_material.extend_from_slice(b"seed-family-direction-target-confidence.v1");
    repository_cursor_context(
        McpTool::SymbolRelationships,
        request.repository,
        generation,
        exposure_profile,
        response_profile,
        request.max_results.unwrap_or(50),
        query_fingerprint,
        domain_hash(b"rootlight.symbol-relationships.plan.v1", &plan_material),
        key_id,
    )
}

fn hash_budget_limits(hasher: &mut blake3::Hasher, budget: BudgetLimits) {
    let maximums = budget.maximums();
    for value in [
        maximums.rows,
        maximums.results,
        maximums.tokens,
        maximums.actual_tokens,
        maximums.source_bytes,
        maximums.traversal_facts,
        maximums.depth,
        maximums.paths,
        maximums.json_bytes,
        maximums.memory_bytes,
        maximums.time_ms,
    ] {
        hasher.update(&value.to_le_bytes());
    }
}

fn query_advanced_cursor_context(
    request: &QueryAdvancedPortRequest,
    generation: GenerationId,
    exposure_profile: ExposureProfile,
    key_id: u64,
) -> CursorContext {
    let mut request_hasher = blake3::Hasher::new();
    request_hasher.update(b"rootlight.query-advanced.request.v1");
    request_hasher.update(request.repository.as_bytes());
    request_hasher.update(request.query_ast.as_bytes());
    request_hasher.update(&[u8::from(request.explain.unwrap_or(false))]);
    request_hasher.update(
        &request
            .max_results
            .unwrap_or(DEFAULT_ADVANCED_RESULTS)
            .to_le_bytes(),
    );
    request_hasher.update(&request.max_depth.unwrap_or(3).to_le_bytes());
    request_hasher.update(&request.cost_limit.unwrap_or(u64::MAX).to_le_bytes());
    let query_fingerprint = *request_hasher.finalize().as_bytes();
    let mut plan_material = Vec::from(query_fingerprint);
    plan_material.extend_from_slice(b"typed-ast-explicit-sort-stable-input-order.v1");
    repository_cursor_context(
        McpTool::QueryAdvanced,
        request.repository,
        generation,
        exposure_profile,
        ResponseProfile::Compact,
        request.max_results.unwrap_or(DEFAULT_ADVANCED_RESULTS),
        query_fingerprint,
        domain_hash(b"rootlight.query-advanced.plan.v1", &plan_material),
        key_id,
    )
}

const fn client_catalog_state(state: RepositoryState) -> client::RepositoryCatalogState {
    match state {
        RepositoryState::Ready => client::RepositoryCatalogState::Ready,
        RepositoryState::Indexing => client::RepositoryCatalogState::Indexing,
        RepositoryState::Degraded => client::RepositoryCatalogState::Degraded,
        RepositoryState::Corrupt => client::RepositoryCatalogState::Corrupt,
        RepositoryState::MigrationRequired => client::RepositoryCatalogState::MigrationRequired,
        RepositoryState::RebuildRequired => client::RepositoryCatalogState::RebuildRequired,
    }
}

const fn catalog_repository_state(state: client::RepositoryCatalogState) -> RepositoryState {
    match state {
        client::RepositoryCatalogState::Ready => RepositoryState::Ready,
        client::RepositoryCatalogState::Indexing => RepositoryState::Indexing,
        client::RepositoryCatalogState::Degraded => RepositoryState::Degraded,
        client::RepositoryCatalogState::Corrupt => RepositoryState::Corrupt,
        client::RepositoryCatalogState::MigrationRequired => RepositoryState::MigrationRequired,
        client::RepositoryCatalogState::RebuildRequired => RepositoryState::RebuildRequired,
    }
}

const fn catalog_state_label(state: client::RepositoryCatalogState) -> &'static str {
    match state {
        client::RepositoryCatalogState::Ready => "ready",
        client::RepositoryCatalogState::Indexing => "indexing",
        client::RepositoryCatalogState::Degraded => "degraded",
        client::RepositoryCatalogState::Corrupt => "corrupt",
        client::RepositoryCatalogState::MigrationRequired => "migration_required",
        client::RepositoryCatalogState::RebuildRequired => "rebuild_required",
    }
}

const fn catalog_freshness(freshness: client::RepositoryCatalogFreshness) -> Freshness {
    match freshness {
        client::RepositoryCatalogFreshness::Current => Freshness::Current,
        client::RepositoryCatalogFreshness::Superseded => Freshness::Superseded,
        client::RepositoryCatalogFreshness::Stale => Freshness::Stale,
    }
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Reads one repository's active or exact generation status.
async fn execute_repo_status<P>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: RepoStatusInput = decode_input(arguments)?;
    let explain_only = input.explain == Some(true);
    let repository = repository_id(input.repository.clone(), unsupported)?;
    let coverage_detail = match input.coverage_detail.unwrap_or(CoverageDetail::Summary) {
        CoverageDetail::Summary => client::RepositoryStatusCoverageDetail::Summary,
        CoverageDetail::Language => client::RepositoryStatusCoverageDetail::Language,
        CoverageDetail::Project | CoverageDetail::File => {
            return Err(unsupported_field("coverage_detail"));
        }
    };
    let require_freshness = match input
        .require_freshness
        .unwrap_or(FreshnessRequirement::None)
    {
        FreshnessRequirement::None => client::RepositoryStatusFreshnessRequirement::None,
        FreshnessRequirement::Structural => {
            client::RepositoryStatusFreshnessRequirement::Structural
        }
        FreshnessRequirement::Semantic => client::RepositoryStatusFreshnessRequirement::Semantic,
    };
    if input.budget.is_some() {
        return Err(unsupported_field("budget"));
    }
    if !is_compact_profile(input.response_profile) {
        return Err(unsupported_field("response_profile"));
    }
    let requested_generation = match input.generation.as_ref() {
        Some(GenerationSelector::Explicit(generation)) => Some(*generation),
        Some(GenerationSelector::Active(_)) | None => None,
    };
    let request = RepositoryStatusPortRequest::new(repository, client_generation(input.generation))
        .with_controls(
            coverage_detail,
            input.include_operations.unwrap_or(false),
            require_freshness,
        );
    let started_at = prepare_port(&port, &cancellation).await?;
    let future = port.repository_status(request, cancellation.clone());
    let status = await_port(future, cancellation).await?;

    let generation_summary = GenerationSummary {
        generation_id: status.resolved_generation,
        parent_generation: RequiredNullable(status.parent_generation),
        structural_freshness: freshness_from_label(&status.structural_freshness),
        semantic_freshness: freshness_from_label(&status.semantic_freshness),
    };
    let active_generation_summary = if status.active_generation == status.resolved_generation {
        generation_summary.clone()
    } else {
        GenerationSummary {
            generation_id: status.active_generation,
            parent_generation: RequiredNullable(status.active_parent_generation),
            structural_freshness: freshness_from_label(&status.active_structural_freshness),
            semantic_freshness: freshness_from_label(&status.active_semantic_freshness),
        }
    };
    let summary_languages: Vec<LanguageCoverage> = status
        .coverage
        .iter()
        .map(|entry| LanguageCoverage {
            language: entry.language.clone(),
            tier: analysis_tier(&entry.tier),
            status: coverage_status_from_label(&entry.status),
        })
        .collect();
    let detailed_coverage = status_coverage_report(&status.coverage);
    let operations = status
        .operations
        .iter()
        .map(|operation| {
            Ok(OperationSummary {
                operation_id: operation.operation,
                kind: repository_operation_kind(operation.kind)?.to_owned(),
                state: operation_state(operation.state),
                progress_permille: operation_progress_permille(
                    operation.state,
                    operation.completed_units,
                    operation.total_units,
                ),
                owned_by_session: operation.owned_by_client,
            })
        })
        .collect::<Result<Vec<_>, ToolExecutionError>>()?;
    let publication_state = match status.publication_state.as_str() {
        "published" => GenerationPublicationState::Published,
        "retained" => GenerationPublicationState::Retained,
        _ => return Err(internal(ToolExecutionFailure::InvalidResponse)),
    };
    let mut recommended_actions = Vec::new();
    let mut warnings = Vec::new();
    if !matches!(
        freshness_from_label(&status.structural_freshness),
        Freshness::Current
    ) || !matches!(
        freshness_from_label(&status.semantic_freshness),
        Freshness::Current
    ) {
        recommended_actions.push(source_free_message("index repository")?);
        warnings.push(ResponseWarning {
            code: SafeLabel::parse("stale_generation")
                .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?,
            message: source_free_message("selected generation is not current")?,
        });
    }
    if operations.iter().any(|operation| {
        matches!(
            operation.state,
            OperationState::Queued | OperationState::Running | OperationState::Failed
        )
    }) {
        recommended_actions.push(source_free_message("inspect operation")?);
    }
    let repository_state = repository_state(&status.state)
        .ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
    if matches!(
        repository_state,
        RepositoryState::Corrupt
            | RepositoryState::MigrationRequired
            | RepositoryState::RebuildRequired
    ) {
        recommended_actions.push(source_free_message("rebuild repository")?);
    }
    let data = RepoStatusData {
        repository_state,
        requested_generation: RequiredNullable(requested_generation),
        resolved_generation: status.resolved_generation,
        active_generation: RequiredNullable(Some(active_generation_summary)),
        publication_state,
        retained_durable_bytes: status.retained_durable_bytes,
        logical_snapshot: RequiredNullable(
            status
                .logical_snapshot
                .as_ref()
                .map(|identity| {
                    let schema_version = match identity.schema_version.as_str() {
                        "1.0" => LogicalSnapshotSchemaVersion::V1_0,
                        _ => return Err(internal(ToolExecutionFailure::InvalidResponse)),
                    };
                    Ok(LogicalSnapshotIdentity {
                        schema_version,
                        hash: identity.hash,
                    })
                })
                .transpose()?,
        ),
        alias: RequiredNullable(status.alias.clone()),
        coverage: CoverageReport {
            languages: if matches!(
                coverage_detail,
                client::RepositoryStatusCoverageDetail::Language
            ) {
                detailed_coverage.languages
            } else {
                Vec::new()
            },
            ..detailed_coverage
        },
        operations,
        recommended_actions,
        explanation: explain_only.then(|| {
            rootlight_agent::explain::finalize_plan(
                rootlight_agent::explain::repo_status_plan(),
                &status.resolved_generation.to_string(),
            )
        }),
    };
    let envelope = RepoStatusReadEnvelope {
        schema_version: RepoStatusSchemaVersion::V1_2,
        repository: ResolvedRepository {
            repository_id: status.repository_id,
            display_name: status.display_name,
        },
        generation: generation_summary,
        coverage: CoverageSummary {
            status: aggregate_coverage_status(&status.coverage),
            languages: summary_languages,
            skipped_inputs: 0,
        },
        data,
        truncated: false,
        completeness: ResultCompleteness::complete(),
        next_cursor: RequiredNullable(None),
        usage: UsageSummary {
            rows: 1_u64
                .saturating_add(u64::try_from(status.coverage.len()).unwrap_or(u64::MAX))
                .saturating_add(u64::try_from(status.operations.len()).unwrap_or(u64::MAX)),
            edges: 0,
            source_bytes: 0,
            json_bytes: 0,
            estimated_tokens: 0,
            wall_time_ms: 0,
            cache_status: CacheStatus::Miss,
            trace_id: "repo-status".to_owned(),
        },
        warnings,
        trust: TrustClassification::UntrustedRepositoryData,
    };
    serialize_measured_repo_status_success(envelope, started_at, BudgetLimits::server_ceiling())
}

fn status_coverage_report(entries: &[client::RepositoryCoverageEntry]) -> CoverageReport {
    let languages: Vec<LanguageCoverageReport> = entries
        .iter()
        .map(|entry| LanguageCoverageReport {
            language: entry.language.clone(),
            tier: tier_label(&entry.tier),
            files_indexed: entry.indexed_files,
            files_skipped: entry.discovered_files.saturating_sub(entry.indexed_files),
            missing_build_context: 0,
        })
        .collect();
    let total_files: u64 = entries.iter().map(|entry| entry.discovered_files).sum();
    let indexed_files: u64 = entries.iter().map(|entry| entry.indexed_files).sum();
    CoverageReport {
        status: aggregate_coverage_status(entries),
        languages,
        total_files,
        indexed_files,
        skipped_files: total_files.saturating_sub(indexed_files),
    }
}

fn aggregate_coverage_status(
    entries: &[client::RepositoryCoverageEntry],
) -> rootlight_ir::CoverageStatus {
    if entries.iter().any(|entry| entry.status == "unknown") {
        rootlight_ir::CoverageStatus::Unknown
    } else if entries.iter().any(|entry| entry.status == "sampled") {
        rootlight_ir::CoverageStatus::Sampled
    } else if entries.iter().any(|entry| entry.status == "bounded") {
        rootlight_ir::CoverageStatus::Bounded
    } else if entries.is_empty() {
        rootlight_ir::CoverageStatus::Unknown
    } else {
        rootlight_ir::CoverageStatus::Complete
    }
}

fn repository_state(label: &str) -> Option<RepositoryState> {
    match label {
        "ready" => Some(RepositoryState::Ready),
        "indexing" => Some(RepositoryState::Indexing),
        "degraded" => Some(RepositoryState::Degraded),
        "corrupt" => Some(RepositoryState::Corrupt),
        "migration_required" => Some(RepositoryState::MigrationRequired),
        "rebuild_required" => Some(RepositoryState::RebuildRequired),
        _ => None,
    }
}

fn operation_progress_permille(state: client::OperationState, completed: u32, total: u32) -> u16 {
    if total == 0 {
        return if state == client::OperationState::Succeeded {
            1_000
        } else {
            0
        };
    }
    let scaled = u64::from(completed)
        .saturating_mul(1_000)
        .checked_div(u64::from(total))
        .unwrap_or(0)
        .min(1_000);
    u16::try_from(scaled).unwrap_or(1_000)
}

fn source_free_message(value: &str) -> Result<SourceFreeMessage, ToolExecutionError> {
    SourceFreeMessage::parse(value).map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

fn freshness_from_label(label: &str) -> Freshness {
    match label {
        "current" => Freshness::Current,
        "superseded" => Freshness::Superseded,
        _ => Freshness::Stale,
    }
}

fn client_freshness_from_label(label: &str) -> client::QueryFreshness {
    match label {
        "current" => client::QueryFreshness::Current,
        "superseded" => client::QueryFreshness::Superseded,
        _ => client::QueryFreshness::Stale,
    }
}

fn coverage_status_from_label(label: &str) -> rootlight_ir::CoverageStatus {
    match label {
        "complete" => rootlight_ir::CoverageStatus::Complete,
        "bounded" => rootlight_ir::CoverageStatus::Bounded,
        "sampled" => rootlight_ir::CoverageStatus::Sampled,
        _ => rootlight_ir::CoverageStatus::Unknown,
    }
}

fn tier_label(label: &str) -> String {
    match label {
        "tier_a" => "A",
        "tier_b" => "B",
        "tier_d" => "D",
        _ => "C",
    }
    .to_owned()
}

fn analysis_tier(label: &str) -> AnalysisTier {
    match label {
        "tier_a" => AnalysisTier::A,
        "tier_b" => AnalysisTier::B,
        "tier_d" => AnalysisTier::D,
        _ => AnalysisTier::C,
    }
}

async fn execute_repository_index<P>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
    invalid_arguments: &PublicError,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: RepoIndexInput = decode_input(arguments)?;
    let request = normalize_repository_index(input, unsupported, invalid_arguments)?;
    let expected_mode = request.mode;
    let future = port.repository_index(request, cancellation.clone());
    let response = await_port(future, cancellation).await?;
    let output = map_repository_index(response, expected_mode)?;
    serialize_success(output)
}

async fn execute_operation_status<P>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    cancellation: RequestCancellation,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: OperationStatusInput = decode_input(arguments)?;
    let request = OperationStatusPortRequest {
        operation: input.operation_id,
        action: match input.action.unwrap_or(OperationAction::Get) {
            OperationAction::Get => RepositoryOperationAction::Get,
            OperationAction::Cancel => RepositoryOperationAction::Cancel,
        },
        wait_ms: input.wait_ms,
        after_revision: input.after_revision,
    };
    let expected_operation = request.operation;
    let future = port.operation_status(request, cancellation.clone());
    let response = await_port(future, cancellation).await?;
    let output = map_operation_status(response, expected_operation)?;
    serialize_success(output)
}

#[expect(
    clippy::too_many_arguments,
    reason = "the executor keeps independent capability, argument, cursor, and signing policies explicit"
)]
async fn execute_code_locate<P>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    presentation: CursorPresentation,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
    invalid_arguments: &PublicError,
    invalid_cursor: &PublicError,
    cursor_key: CursorSigningKey,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: CodeLocateInput = decode_input(arguments)?;
    let budget = AnalyticalBudget::new(input.budget.as_ref())?;
    let explain_only = input.explain == Some(true);
    let response_profile = input.response_profile.unwrap_or(ResponseProfile::Compact);
    if explain_only && input.cursor.is_some() {
        return Err(ToolExecutionError::new(invalid_cursor.clone()));
    }
    let cursor = input.cursor.clone();
    let mut request = normalize_code_locate(input, unsupported, invalid_arguments)?;
    if let Some(parsed) = parse_repository_cursor(cursor.as_ref(), invalid_cursor)? {
        pin_request_generation(&mut request.generation, &parsed, invalid_cursor)?;
        request.page_offset = decode_page_offset(parsed.last_sort_key(), invalid_cursor)?;
        let context = code_locate_cursor_context(
            &request,
            parsed.generation(),
            presentation.exposure_profile,
            response_profile,
            budget.limits,
            cursor_key.key_id,
        );
        validate_repository_cursor(&parsed, &context, invalid_cursor, cursor_key)?;
    }
    let started_at = prepare_port(&port, &cancellation).await?;
    if explain_only {
        let output = explain_code_locate(port, request, cancellation).await?;
        return serialize_profiled_read_success(
            output,
            response_profile,
            started_at,
            presentation.shaping,
            budget.limits,
        );
    }
    let expected = request.clone();
    let future = port.code_locate(
        request,
        budget.projected_response_options()?,
        cancellation.clone(),
    );
    let response = await_port(future, cancellation).await?;
    let generation = response.result.context.generation;
    let next_cursor = create_page_cursor(
        response.result.next_page_offset,
        code_locate_cursor_context(
            &expected,
            generation,
            presentation.exposure_profile,
            response_profile,
            budget.limits,
            cursor_key.key_id,
        ),
        cursor_key,
    )?;
    let output = map_code_locate(response, &expected, next_cursor)?;
    serialize_profiled_read_success(
        output,
        response_profile,
        started_at,
        presentation.shaping,
        budget.limits,
    )
}

/// Builds the source-free `code.locate` plan without executing retrieval.
///
/// Only repository metadata is read (to pin the generation); no source bodies
/// are fetched and no locate traversal runs, so explain is safe before work is
/// spent. The plan is deterministic for the normalized request.
async fn explain_code_locate<P>(
    port: Arc<P>,
    request: CodeLocatePortRequest,
    cancellation: RequestCancellation,
) -> Result<ReadEnvelope<CodeLocateData>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let status_request = RepositoryStatusPortRequest::new(request.repository, request.generation);
    let status = await_port(
        port.repository_status(status_request, cancellation.clone()),
        cancellation,
    )
    .await?;
    let mode = match request.mode {
        LocateMode::Exact => SearchMode::Exact,
        LocateMode::Text => SearchMode::Lexical,
        LocateMode::Prefix => SearchMode::Path,
        LocateMode::SafeRegex | LocateMode::Glob => {
            return Err(internal(ToolExecutionFailure::InvalidResponse));
        }
    };
    let explanation = rootlight_agent::explain::finalize_plan(
        rootlight_agent::explain::code_locate_plan(
            matches!(request.mode, LocateMode::Exact),
            request.maximum_results,
        ),
        &status.resolved_generation.to_string(),
    );
    let data = CodeLocateData {
        matches: Vec::new(),
        conditional_activity: Vec::new(),
        query_interpretation: QueryInterpretation {
            tokens: Vec::new(),
            modes: BTreeSet::from([mode]),
            semantic_available: false,
        },
        suggested_next: Vec::new(),
        explanation: Some(explanation),
    };
    explain_envelope_from_status(status, data)
}

/// Builds a source-free explain envelope from repository metadata.
///
/// Shared by the read tools' explain mode: the envelope identity is pinned to
/// the resolved generation and no source is read.
fn explain_envelope_from_status<T>(
    status: client::RepositoryStatus,
    data: T,
) -> Result<ReadEnvelope<T>, ToolExecutionError> {
    let languages: Vec<LanguageCoverage> = status
        .coverage
        .iter()
        .map(|entry| LanguageCoverage {
            language: entry.language.clone(),
            tier: analysis_tier(&entry.tier),
            status: coverage_status_from_label(&entry.status),
        })
        .collect();
    let context = client::QueryContext {
        repository: status.repository_id,
        generation: status.resolved_generation,
        parent_generation: status.parent_generation,
        active_generation: status.active_generation == status.resolved_generation,
        structural_freshness: client_freshness_from_label(&status.structural_freshness),
        semantic_freshness: client_freshness_from_label(&status.semantic_freshness),
        tier: client::AnalysisTier::TierC,
        coverage_status: client::CoverageStatus::Bounded,
        skipped_inputs: 0,
        coverage_gaps: Vec::new(),
        omitted_coverage_gap_groups: 0,
        language_coverage: None,
        usage: client::QueryUsage {
            rows: 0,
            edges: 0,
            results: 0,
            source_bytes: 0,
            json_bytes: 0,
            estimated_tokens: 0,
            token_accounting: None,
            memory_bytes: None,
            elapsed_micros: 0,
        },
    };
    let metadata = ReadResponseMetadata::new(
        status.repository_id.to_string(),
        freshness_from_label(&status.structural_freshness),
        freshness_from_label(&status.semantic_freshness),
        languages,
        CacheStatus::NotApplicable,
        "explain".to_owned(),
        Vec::new(),
    );
    map_read_envelope(context, metadata, data, complete_client_result(), None)
}

fn agent_identity_from_status(status: client::RepositoryStatus) -> AgentResolvedIdentity {
    let coverage = status
        .coverage
        .iter()
        .map(|entry| LanguageCoverage {
            language: entry.language.clone(),
            tier: analysis_tier(&entry.tier),
            status: coverage_status_from_label(&entry.status),
        })
        .collect();
    AgentResolvedIdentity {
        repository: ResolvedRepository {
            repository_id: status.repository_id,
            display_name: status.display_name,
        },
        generation: GenerationSummary {
            generation_id: status.resolved_generation,
            parent_generation: RequiredNullable(status.parent_generation),
            structural_freshness: freshness_from_label(&status.structural_freshness),
            semantic_freshness: freshness_from_label(&status.semantic_freshness),
        },
        coverage: CoverageSummary {
            status: rootlight_ir::CoverageStatus::Bounded,
            languages: coverage,
            skipped_inputs: 0,
        },
        warnings: Vec::new(),
    }
}

/// Builds the source-free `symbol.explain` plan without executing retrieval.
///
/// Only repository metadata is read (to pin the generation); no symbol evidence
/// is fetched. The plan is deterministic for the normalized request.
async fn explain_symbol_explain<P>(
    port: Arc<P>,
    request: SymbolExplainPortRequest,
    cancellation: RequestCancellation,
) -> Result<ReadEnvelope<SymbolExplainData>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let status_request = RepositoryStatusPortRequest::new(request.repository, request.generation);
    let status = await_port(
        port.repository_status(status_request, cancellation.clone()),
        cancellation,
    )
    .await?;
    let explanation = rootlight_agent::explain::finalize_plan(
        rootlight_agent::explain::symbol_explain_plan(request.symbols.len()),
        &status.resolved_generation.to_string(),
    );
    let data = SymbolExplainData {
        symbols: Vec::new(),
        unresolved_ids: Vec::new(),
        detail_handles: Vec::new(),
        explanation: Some(explanation),
    };
    explain_envelope_from_status(status, data)
}

/// Builds the source-free `source.read` plan without executing retrieval.
///
/// Only repository metadata is read (to pin the generation); no source bytes
/// are read. The plan is deterministic for the normalized request.
async fn explain_source_read<P>(
    port: Arc<P>,
    request: SourceReadPortRequest,
    cancellation: RequestCancellation,
) -> Result<ReadEnvelope<SourceReadData>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let status_request = RepositoryStatusPortRequest::new(request.repository, request.generation);
    let status = await_port(
        port.repository_status(status_request, cancellation.clone()),
        cancellation,
    )
    .await?;
    let explanation = rootlight_agent::explain::finalize_plan(
        rootlight_agent::explain::source_read_plan(request.selector_count),
        &status.resolved_generation.to_string(),
    );
    let data = SourceReadData {
        chunks: Vec::new(),
        conditional_activity: Vec::new(),
        stale_references: Vec::new(),
        elisions: Vec::new(),
        total_source_bytes: 0,
        explanation: Some(explanation),
    };
    explain_envelope_from_status(status, data)
}

/// Builds the source-free `symbol.relationships` plan without executing
/// retrieval.
///
/// Only repository metadata is read (to pin the generation); no neighborhood
/// expansion runs. The plan is deterministic for the normalized request.
async fn explain_symbol_relationships<P>(
    port: Arc<P>,
    request: SymbolRelationshipsPortRequest,
    cancellation: RequestCancellation,
) -> Result<ReadEnvelope<SymbolRelationshipsData>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let status_request = RepositoryStatusPortRequest::new(request.repository, request.generation);
    let status = await_port(
        port.repository_status(status_request, cancellation.clone()),
        cancellation,
    )
    .await?;
    let explanation = rootlight_agent::explain::finalize_plan(
        rootlight_agent::explain::symbol_relationships_plan(
            request.seeds.len(),
            request.max_results.map(u32::from),
        ),
        &status.resolved_generation.to_string(),
    );
    let data = SymbolRelationshipsData {
        groups: Vec::new(),
        unresolved: Vec::new(),
        totals: RelationshipTotals {
            returned_edges: 0,
            total_edges: 0,
            exact: true,
        },
        explanation: Some(explanation),
    };
    explain_envelope_from_status(status, data)
}

async fn execute_symbol_explain<P>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    shaping: ResponseShaping,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let mut input: SymbolExplainInput = decode_input(arguments)?;
    let requested_evidence = input
        .budget
        .as_ref()
        .and_then(|budget| budget.evidence_level);
    if let Some(ceiling) = requested_evidence {
        input.include_provenance = Some(provenance_ceiling(
            input.include_provenance.unwrap_or(ProvenanceLevel::Compact),
            ceiling,
        ));
    }
    let mut execution_budget = input.budget.clone();
    if let Some(budget) = &mut execution_budget {
        budget.evidence_level = None;
    }
    let budget = AnalyticalBudget::new(execution_budget.as_ref())?;
    let explain_only = input.explain == Some(true);
    let response_profile = input.response_profile.unwrap_or(ResponseProfile::Compact);
    let request = normalize_symbol_explain(input, unsupported)?;
    let started_at = prepare_port(&port, &cancellation).await?;
    if explain_only {
        let output = explain_symbol_explain(port, request, cancellation).await?;
        return serialize_profiled_read_success(
            output,
            response_profile,
            started_at,
            shaping,
            budget.limits,
        );
    }
    let expected = request.clone();
    let future = port.symbol_explain(
        request,
        budget.projected_response_options()?,
        cancellation.clone(),
    );
    let response = await_port(future, cancellation).await?;
    let output = map_symbol_explain(response, &expected)?;
    serialize_profiled_read_success(output, response_profile, started_at, shaping, budget.limits)
}

async fn execute_symbol_relationships<P>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    presentation: CursorPresentation,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
    invalid_cursor: &PublicError,
    cursor_key: CursorSigningKey,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: SymbolRelationshipsInput = decode_input(arguments)?;
    let budget = AnalyticalBudget::new(input.budget.as_ref())?;
    let explain_only = input.explain == Some(true);
    let response_profile = input.response_profile.unwrap_or(ResponseProfile::Compact);
    if explain_only && input.cursor.is_some() {
        return Err(ToolExecutionError::new(invalid_cursor.clone()));
    }
    let cursor = input.cursor.clone();
    let mut request = normalize_symbol_relationships(input, unsupported)?;
    if let Some(parsed) = parse_repository_cursor(cursor.as_ref(), invalid_cursor)? {
        pin_request_generation(&mut request.generation, &parsed, invalid_cursor)?;
        request.page_offset = decode_page_offset(parsed.last_sort_key(), invalid_cursor)?;
        let context = symbol_relationships_cursor_context(
            &request,
            parsed.generation(),
            presentation.exposure_profile,
            response_profile,
            budget.limits,
            cursor_key.key_id,
        );
        validate_repository_cursor(&parsed, &context, invalid_cursor, cursor_key)?;
    }
    let started_at = prepare_port(&port, &cancellation).await?;
    if explain_only {
        let output = explain_symbol_relationships(port, request, cancellation).await?;
        return serialize_profiled_read_success(
            output,
            response_profile,
            started_at,
            presentation.shaping,
            budget.limits,
        );
    }
    let expected = request.clone();
    let future = port.symbol_relationships(request, budget.options, cancellation.clone());
    let response = await_port(future, cancellation).await?;
    let generation = response.result.context.generation;
    let next_cursor = create_page_cursor(
        response.result.next_page_offset,
        symbol_relationships_cursor_context(
            &expected,
            generation,
            presentation.exposure_profile,
            response_profile,
            budget.limits,
            cursor_key.key_id,
        ),
        cursor_key,
    )?;
    let output = map_symbol_relationships(response, &expected, next_cursor)?;
    serialize_profiled_read_success(
        output,
        response_profile,
        started_at,
        presentation.shaping,
        budget.limits,
    )
}

fn normalize_symbol_relationships(
    input: SymbolRelationshipsInput,
    unsupported: &PublicError,
) -> Result<SymbolRelationshipsPortRequest, ToolExecutionError> {
    let repository = repository_id(input.repository, unsupported)?;
    // Structural scope and ambiguous candidates are not served by this slice.
    if input.scope.is_some()
        || input.include_candidates == Some(true)
        || input
            .relations
            .iter()
            .any(|kind| !symbol_relationship_kind_is_supported(*kind))
    {
        return Err(ToolExecutionError::new(unsupported.clone()));
    }
    let mut relations = Vec::new();
    relations
        .try_reserve_exact(input.relations.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for kind in &input.relations {
        relations.push(relation_kind_label(*kind)?);
    }
    let direction = match input.direction {
        Some(direction) => Some(direction_label(direction)?),
        None => None,
    };
    Ok(SymbolRelationshipsPortRequest {
        repository,
        generation: client_generation(input.generation),
        seeds: input.symbol_ids.into_iter().collect(),
        relations,
        direction,
        min_confidence: input.min_confidence,
        max_results: input.max_results,
        page_offset: 0,
    })
}

fn map_symbol_relationships(
    response: SymbolRelationshipsPortResponse,
    request: &SymbolRelationshipsPortRequest,
    next_cursor: Option<ContinuationCursor>,
) -> Result<ReadEnvelope<SymbolRelationshipsData>, ToolExecutionError> {
    validate_query_context(
        &response.result.context,
        request.repository,
        request.generation,
    )?;
    let next_page_offset = response.result.next_page_offset;
    let mut groups = Vec::new();
    groups
        .try_reserve_exact(response.result.groups.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for group in response.result.groups {
        let relation = relation_kind_from_label(&group.relation)?;
        let direction = direction_from_label(&group.direction)?;
        let mut items = Vec::new();
        items
            .try_reserve_exact(group.items.len())
            .map_err(|_| internal(ToolExecutionFailure::Executor))?;
        for item in group.items {
            let mut source_refs = Vec::new();
            source_refs
                .try_reserve_exact(item.source_refs.len())
                .map_err(|_| internal(ToolExecutionFailure::Executor))?;
            for source in &item.source_refs {
                source_refs.push(client_source_ref(source)?);
            }
            items.push(RelationshipTarget {
                symbol_id: item.symbol,
                confidence: item.confidence,
                source_refs,
                provenance: Vec::new(),
                trust: TrustClassification::UntrustedRepositoryData,
            });
        }
        let total_count = u32::try_from(group.total_count)
            .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
        groups.push(RelationshipGroup {
            seed: group.seed,
            relation,
            direction,
            items,
            total_count,
        });
    }
    let mapped_returned_edges = groups.iter().try_fold(0_u64, |total, group| {
        total
            .checked_add(
                u64::try_from(group.items.len())
                    .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?,
            )
            .ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))
    })?;
    let returned_edges = u32::try_from(response.result.returned_edges)
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
    let total_edges = u32::try_from(response.result.total_edges)
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
    let returned_end = request
        .page_offset
        .checked_add(u64::from(returned_edges))
        .ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
    if response.result.returned_edges != mapped_returned_edges
        || response.result.returned_edges > response.result.total_edges
        || (!response.result.truncated
            && (next_page_offset.is_some() || returned_end != response.result.total_edges))
        || next_page_offset.is_some_and(|next| {
            !response.result.truncated
                || next != returned_end
                || next >= response.result.total_edges
        })
        || next_cursor.is_some() != next_page_offset.is_some()
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    let data = SymbolRelationshipsData {
        groups,
        unresolved: Vec::new(),
        totals: RelationshipTotals {
            returned_edges,
            total_edges,
            exact: response.result.exact,
        },
        explanation: None,
    };
    map_read_envelope(
        response.result.context,
        response.metadata,
        data,
        response.result.execution_completeness,
        next_cursor,
    )
}

fn relation_kind_label(kind: RelationKind) -> Result<String, ToolExecutionError> {
    match serde_json::to_value(kind).map_err(|_| internal(ToolExecutionFailure::InvalidResponse))? {
        Value::String(label) => Ok(label),
        _ => Err(internal(ToolExecutionFailure::InvalidResponse)),
    }
}

fn relation_kind_from_label(label: &str) -> Result<RelationKind, ToolExecutionError> {
    serde_json::from_value(Value::String(label.to_owned()))
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

fn client_analysis_scope(scope: Option<ScopeSelector>) -> Option<client::AnalysisScope> {
    scope.map(|scope| match scope {
        ScopeSelector::Paths(scope) => {
            client::AnalysisScope::Paths(scope.paths.into_iter().collect())
        }
        ScopeSelector::Packages(scope) => {
            client::AnalysisScope::Packages(scope.packages.into_iter().collect())
        }
        ScopeSelector::BuildTargets(scope) => {
            client::AnalysisScope::BuildTargets(scope.build_targets.into_iter().collect())
        }
        ScopeSelector::Symbols(scope) => {
            client::AnalysisScope::Symbols(scope.symbols.into_iter().collect())
        }
    })
}

const fn cycle_level_label(level: CycleLevel) -> &'static str {
    match level {
        CycleLevel::Symbol => "symbol",
        CycleLevel::Module => "module",
        CycleLevel::Package => "package",
        CycleLevel::BuildTarget => "build_target",
        CycleLevel::Service => "service",
    }
}

fn cycle_level_from_label(label: &str) -> Result<CycleLevel, ToolExecutionError> {
    serde_json::from_value(Value::String(label.to_owned()))
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

const fn cycle_rank_label(rank: CycleRankBy) -> &'static str {
    match rank {
        CycleRankBy::Size => "size",
        CycleRankBy::EdgeWeight => "edge_weight",
        CycleRankBy::ChangeRisk => "change_risk",
        CycleRankBy::BreakCost => "break_cost",
    }
}

fn cycle_rank_from_label(label: &str) -> Result<CycleRankBy, ToolExecutionError> {
    serde_json::from_value(Value::String(label.to_owned()))
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

const fn architecture_detail_label(detail: ArchitectureDetail) -> &'static str {
    match detail {
        ArchitectureDetail::Summary => "summary",
        ArchitectureDetail::Standard => "standard",
        ArchitectureDetail::Detailed => "detailed",
    }
}

const fn symbol_relationship_kind_is_supported(kind: RelationKind) -> bool {
    matches!(
        kind,
        RelationKind::Calls
            | RelationKind::CalledBy
            | RelationKind::References
            | RelationKind::Types
            | RelationKind::Implements
            | RelationKind::Imports
            | RelationKind::Tests
            | RelationKind::CallsRoute
    )
}

const fn directed_graph_kind_is_supported(kind: RelationKind) -> bool {
    matches!(
        kind,
        RelationKind::Calls
            | RelationKind::References
            | RelationKind::Types
            | RelationKind::Implements
            | RelationKind::Imports
            | RelationKind::Tests
            | RelationKind::CallsRoute
    )
}

fn direction_label(direction: Direction) -> Result<String, ToolExecutionError> {
    match serde_json::to_value(direction)
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?
    {
        Value::String(label) => Ok(label),
        _ => Err(internal(ToolExecutionFailure::InvalidResponse)),
    }
}

fn direction_from_label(label: &str) -> Result<Direction, ToolExecutionError> {
    serde_json::from_value(Value::String(label.to_owned()))
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

/// Builds the source-free `flow.trace` plan without executing retrieval.
///
/// Only repository metadata is read (to pin the generation); no traversal runs.
/// The plan is deterministic for the normalized request.
async fn explain_flow_trace<P>(
    port: Arc<P>,
    request: FlowTracePortRequest,
    relations: BTreeSet<RelationKind>,
    min_confidence: Option<u16>,
    cancellation: RequestCancellation,
) -> Result<ReadEnvelope<FlowTraceData>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let status_request = RepositoryStatusPortRequest::new(request.repository, request.generation);
    let status = await_port(
        port.repository_status(status_request, cancellation.clone()),
        cancellation,
    )
    .await?;
    let explanation = rootlight_agent::explain::finalize_plan(
        rootlight_agent::explain::flow_trace_plan(request.max_depth, request.max_paths),
        &status.resolved_generation.to_string(),
    );
    let data = FlowTraceData {
        paths: Vec::new(),
        frontier: FrontierSummary {
            reached_nodes: 0,
            examined_edges: 0,
            truncated: false,
            unresolved_boundaries: 0,
        },
        projection: RelationProjection {
            relations,
            min_confidence: min_confidence.unwrap_or(0),
        },
        explanation: Some(explanation),
    };
    explain_envelope_from_status(status, data)
}

async fn execute_flow_trace<P>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    shaping: ResponseShaping,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: FlowTraceInput = decode_input(arguments)?;
    let budget = AnalyticalBudget::new(input.budget.as_ref())?;
    let explain_only = input.explain == Some(true);
    let response_profile = input.response_profile.unwrap_or(ResponseProfile::Compact);
    let trace_relations = input.relations.clone();
    let trace_min_confidence = input.min_confidence;
    let request = normalize_flow_trace(input, unsupported)?;
    let started_at = prepare_port(&port, &cancellation).await?;
    if explain_only {
        let output = explain_flow_trace(
            port,
            request,
            trace_relations,
            trace_min_confidence,
            cancellation,
        )
        .await?;
        return serialize_profiled_read_success(
            output,
            response_profile,
            started_at,
            shaping,
            budget.limits,
        );
    }
    let expected = request.clone();
    let future = port.flow_trace(request, budget.options, cancellation.clone());
    let response = await_port(future, cancellation).await?;
    let output = map_flow_trace(response, &expected)?;
    serialize_profiled_read_success(output, response_profile, started_at, shaping, budget.limits)
}

fn normalize_flow_trace(
    input: FlowTraceInput,
    unsupported: &PublicError,
) -> Result<FlowTracePortRequest, ToolExecutionError> {
    let repository = repository_id(input.repository, unsupported)?;
    if input.path_policy.is_some()
        || input
            .relations
            .iter()
            .any(|kind| !directed_graph_kind_is_supported(*kind))
    {
        return Err(ToolExecutionError::new(unsupported.clone()));
    }
    // The first slice resolves only stable symbol endpoints; route, service,
    // and database selectors have no oracle data yet.
    let from = normalize_flow_endpoint(input.from, unsupported)?;
    let to = match input.to {
        Some(selector) => Some(normalize_flow_endpoint(selector, unsupported)?),
        None => None,
    };
    let mut relations = Vec::new();
    relations
        .try_reserve_exact(input.relations.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for kind in &input.relations {
        relations.push(relation_kind_label(*kind)?);
    }
    let direction = match input.direction {
        Some(direction) => Some(direction_label(direction)?),
        None => None,
    };
    Ok(FlowTracePortRequest {
        repository,
        generation: client_generation(input.generation),
        from,
        to,
        relations,
        direction,
        max_depth: input.max_depth,
        max_paths: input.max_paths,
        min_confidence: input.min_confidence,
        cross_repository: input.cross_repository.unwrap_or(false),
    })
}

fn normalize_flow_endpoint(
    selector: NodeSelector,
    unsupported: &PublicError,
) -> Result<SymbolId, ToolExecutionError> {
    if selector.route_id.is_some()
        || selector.service_id.is_some()
        || selector.database_object_id.is_some()
    {
        return Err(ToolExecutionError::new(unsupported.clone()));
    }
    selector
        .symbol_id
        .ok_or_else(|| ToolExecutionError::new(unsupported.clone()))
}

fn map_flow_trace(
    response: FlowTracePortResponse,
    request: &FlowTracePortRequest,
) -> Result<ReadEnvelope<FlowTraceData>, ToolExecutionError> {
    validate_query_context(
        &response.result.context,
        request.repository,
        request.generation,
    )?;
    let frontier = response.result.frontier;
    let projection = response.result.projection;
    let mut paths = Vec::new();
    paths
        .try_reserve_exact(response.result.paths.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for path in response.result.paths {
        let mut edges = Vec::new();
        edges
            .try_reserve_exact(path.edges.len())
            .map_err(|_| internal(ToolExecutionFailure::Executor))?;
        for edge in path.edges {
            let kind = relation_kind_from_label(&edge.kind)?;
            let mut source_refs = Vec::new();
            source_refs
                .try_reserve_exact(edge.source_refs.len())
                .map_err(|_| internal(ToolExecutionFailure::Executor))?;
            for source in &edge.source_refs {
                source_refs.push(client_source_ref(source)?);
            }
            edges.push(TraceEdge {
                kind,
                confidence: edge.confidence,
                source_refs,
                trust: TrustClassification::UntrustedRepositoryData,
            });
        }
        paths.push(TracePath {
            confidence: path.confidence,
            nodes: path.nodes,
            edges,
            cyclic: path.cyclic,
        });
    }
    let mut relations = BTreeSet::new();
    for relation in &projection.relations {
        relations.insert(relation_kind_from_label(relation)?);
    }
    let data = FlowTraceData {
        paths,
        frontier: FrontierSummary {
            reached_nodes: frontier.reached_nodes,
            examined_edges: frontier.examined_edges,
            truncated: frontier.truncated,
            unresolved_boundaries: frontier.unresolved_boundaries,
        },
        projection: RelationProjection {
            relations,
            min_confidence: projection.min_confidence,
        },
        explanation: None,
    };
    map_read_envelope(
        response.result.context,
        response.metadata,
        data,
        response.result.execution_completeness,
        None,
    )
}

/// Builds the source-free `architecture.cycles` plan without executing retrieval.
///
/// Only repository metadata is read (to pin the generation); no cycle detection
/// runs. The plan is deterministic for the normalized request.
async fn explain_architecture_cycles<P>(
    port: Arc<P>,
    request: ArchitectureCyclesPortRequest,
    cancellation: RequestCancellation,
) -> Result<ReadEnvelope<ArchitectureCyclesData>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let status_request = RepositoryStatusPortRequest::new(request.repository, request.generation);
    let status = await_port(
        port.repository_status(status_request, cancellation.clone()),
        cancellation,
    )
    .await?;
    let explanation = rootlight_agent::explain::finalize_plan(
        rootlight_agent::explain::architecture_cycles_plan(request.max_cycles),
        &status.resolved_generation.to_string(),
    );
    let data = ArchitectureCyclesData {
        components: Vec::new(),
        cycles: Vec::new(),
        break_candidates: Vec::new(),
        projection: ServedCycleProjection {
            relations: request
                .relations
                .iter()
                .map(|relation| relation_kind_from_label(relation))
                .collect::<Result<_, _>>()?,
            min_confidence: 0,
            level: cycle_level_from_label(&request.contract.level)?,
            rank_by: cycle_rank_from_label(&request.contract.rank_by)?,
            omitted_nodes: 0,
        },
        explanation: Some(explanation),
    };
    explain_envelope_from_status(status, data)
}

async fn execute_architecture_cycles<P>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    shaping: ResponseShaping,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: ArchitectureCyclesInput = decode_input(arguments)?;
    let mut execution_budget = input.budget.clone();
    if let Some(budget) = &mut execution_budget {
        budget.evidence_level = None;
    }
    let budget = AnalyticalBudget::new(execution_budget.as_ref())?;
    let explain_only = input.explain == Some(true);
    let response_profile = input.response_profile.unwrap_or(ResponseProfile::Compact);
    let request = normalize_architecture_cycles(input, unsupported)?;
    let started_at = prepare_port(&port, &cancellation).await?;
    if explain_only {
        let output = explain_architecture_cycles(port, request, cancellation).await?;
        return serialize_profiled_read_success(
            output,
            response_profile,
            started_at,
            shaping,
            budget.limits,
        );
    }
    let expected = request.clone();
    let future = port.architecture_cycles(request, budget.options, cancellation.clone());
    let response = await_port(future, cancellation).await?;
    let output = map_architecture_cycles(response, &expected)?;
    serialize_profiled_read_success(output, response_profile, started_at, shaping, budget.limits)
}

fn normalize_architecture_cycles(
    input: ArchitectureCyclesInput,
    unsupported: &PublicError,
) -> Result<ArchitectureCyclesPortRequest, ToolExecutionError> {
    let repository = repository_id(input.repository, unsupported)?;
    let mut relations = Vec::new();
    relations
        .try_reserve_exact(input.projection.relations.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for kind in &input.projection.relations {
        relations.push(relation_kind_label(*kind)?);
    }
    Ok(ArchitectureCyclesPortRequest {
        repository,
        generation: client_generation(input.generation),
        relations,
        min_size: input.min_size,
        max_cycles: input.max_cycles,
        include_self_cycles: input.include_self_cycles,
        contract: client::ArchitectureCyclesOptions {
            scope: client_analysis_scope(input.scope),
            level: cycle_level_label(input.projection.level).to_owned(),
            rank_by: cycle_rank_label(input.rank_by.unwrap_or(CycleRankBy::Size)).to_owned(),
        },
    })
}

fn map_architecture_cycles(
    mut response: ArchitectureCyclesPortResponse,
    request: &ArchitectureCyclesPortRequest,
) -> Result<ReadEnvelope<ArchitectureCyclesData>, ToolExecutionError> {
    validate_query_context(
        &response.result.context,
        request.repository,
        request.generation,
    )?;
    let mut components = Vec::new();
    components
        .try_reserve_exact(response.result.components.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for component in response.result.components {
        let mut members = Vec::new();
        members
            .try_reserve_exact(component.members.len())
            .map_err(|_| internal(ToolExecutionFailure::Executor))?;
        for member in component.members {
            members.push(member.to_string());
        }
        components.push(StronglyConnectedComponent {
            size: component.size,
            members,
            internal_edges: component.internal_edges,
            edge_weight: component.edge_weight,
            change_risk: component.change_risk,
            break_cost: component.break_cost,
        });
    }
    let mut cycles = Vec::new();
    cycles
        .try_reserve_exact(response.result.cycles.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for cycle in response.result.cycles {
        let mut nodes = Vec::new();
        nodes
            .try_reserve_exact(cycle.nodes.len())
            .map_err(|_| internal(ToolExecutionFailure::Executor))?;
        for node in cycle.nodes {
            nodes.push(node.to_string());
        }
        let mut edge_evidence = Vec::new();
        edge_evidence
            .try_reserve_exact(cycle.edge_evidence.len())
            .map_err(|_| internal(ToolExecutionFailure::Executor))?;
        for source in &cycle.edge_evidence {
            edge_evidence.push(client_source_ref(source)?);
        }
        cycles.push(MinimalCycle {
            nodes,
            edge_evidence,
            confidence: cycle.confidence,
        });
    }
    let mut break_candidates = Vec::new();
    break_candidates
        .try_reserve_exact(response.result.break_candidates.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for candidate in response.result.break_candidates {
        let kind = relation_kind_from_label(&candidate.kind)?;
        let mut source_refs = Vec::new();
        source_refs
            .try_reserve_exact(candidate.source_refs.len())
            .map_err(|_| internal(ToolExecutionFailure::Executor))?;
        for source in &candidate.source_refs {
            source_refs.push(client_source_ref(source)?);
        }
        break_candidates.push(CycleBreakCandidate {
            from: candidate.from.to_string(),
            to: candidate.to.to_string(),
            kind,
            break_cost: candidate.break_cost,
            source_refs,
        });
    }
    let data = ArchitectureCyclesData {
        components,
        cycles,
        break_candidates,
        projection: ServedCycleProjection {
            relations: response
                .result
                .projection
                .relations
                .iter()
                .map(|relation| relation_kind_from_label(relation))
                .collect::<Result<_, _>>()?,
            min_confidence: response.result.projection.min_confidence,
            level: cycle_level_from_label(&response.result.projection.level)?,
            rank_by: cycle_rank_from_label(&response.result.projection.rank_by)?,
            omitted_nodes: response.result.projection.omitted_nodes,
        },
        explanation: None,
    };
    push_completeness_warning(
        &mut response.metadata.warnings,
        "static_projection_only",
        "cycle claims cover only the served static relation projection",
    )?;
    push_completeness_warning(
        &mut response.metadata.warnings,
        "dynamic_edges_unobserved",
        "dynamic runtime edges may be unobserved",
    )?;
    if data.projection.omitted_nodes > 0 {
        push_completeness_warning(
            &mut response.metadata.warnings,
            "projection_containers_unavailable",
            "some scoped endpoints had no requested projection container",
        )?;
    }
    // The requested cycle cap is an explicit bound honored by the daemon; this
    // slice does not surface separate budget-truncation through the wire.
    map_read_envelope(
        response.result.context,
        response.metadata,
        data,
        response.result.execution_completeness,
        None,
    )
}

/// Builds the source-free `code.dead` plan without executing retrieval.
///
/// Only repository metadata is read (to pin the generation); no reachability
/// analysis runs. The plan is deterministic for the normalized request.
async fn explain_code_dead<P>(
    port: Arc<P>,
    request: CodeDeadPortRequest,
    cancellation: RequestCancellation,
) -> Result<ReadEnvelope<CodeDeadData>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let status_request = RepositoryStatusPortRequest::new(request.repository, request.generation);
    let status = await_port(
        port.repository_status(status_request, cancellation.clone()),
        cancellation,
    )
    .await?;
    let explanation = rootlight_agent::explain::finalize_plan(
        rootlight_agent::explain::code_dead_plan(request.max_candidates),
        &status.resolved_generation.to_string(),
    );
    let data = CodeDeadData {
        candidates: Vec::new(),
        entry_points: EntryPointSummary {
            policy: entry_point_policy_kind_from_label(
                request.entry_point_policy.as_deref().unwrap_or("standard"),
            )?,
            entry_point_count: 0,
            entry_symbols: request.contract.explicit_entry_points.clone(),
            complete: false,
        },
        blind_spots: Vec::new(),
        false_positive_controls: Vec::new(),
        coverage_caveats: vec!["analysis_not_executed".to_owned()],
        explanation: Some(explanation),
    };
    explain_envelope_from_status(status, data)
}

async fn execute_code_dead<P>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    shaping: ResponseShaping,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: CodeDeadInput = decode_input(arguments)?;
    let mut execution_budget = input.budget.clone();
    if let Some(budget) = &mut execution_budget {
        budget.evidence_level = None;
    }
    let budget = AnalyticalBudget::new(execution_budget.as_ref())?;
    let explain_only = input.explain == Some(true);
    let response_profile = input.response_profile.unwrap_or(ResponseProfile::Compact);
    let request = normalize_code_dead(input, unsupported)?;
    let started_at = prepare_port(&port, &cancellation).await?;
    if explain_only {
        let output = explain_code_dead(port, request, cancellation).await?;
        return serialize_profiled_read_success(
            output,
            response_profile,
            started_at,
            shaping,
            budget.limits,
        );
    }
    let expected = request.clone();
    let future = port.code_dead(request, budget.options, cancellation.clone());
    let response = await_port(future, cancellation).await?;
    let output = map_code_dead(response, &expected)?;
    serialize_profiled_read_success(output, response_profile, started_at, shaping, budget.limits)
}

fn normalize_code_dead(
    input: CodeDeadInput,
    unsupported: &PublicError,
) -> Result<CodeDeadPortRequest, ToolExecutionError> {
    let repository = repository_id(input.repository, unsupported)?;
    let (entry_point_policy, explicit_entry_points) = match input.entry_point_policy {
        None | Some(EntryPointPolicy::Named(NamedEntryPointPolicy::Standard)) => {
            (Some("standard".to_owned()), Vec::new())
        }
        Some(EntryPointPolicy::Named(NamedEntryPointPolicy::Library)) => {
            (Some("library".to_owned()), Vec::new())
        }
        Some(EntryPointPolicy::Named(NamedEntryPointPolicy::Application)) => {
            (Some("application".to_owned()), Vec::new())
        }
        Some(EntryPointPolicy::Named(NamedEntryPointPolicy::FrameworkSpecific)) => {
            (Some("framework_specific".to_owned()), Vec::new())
        }
        Some(EntryPointPolicy::Explicit(explicit)) => (
            Some("explicit".to_owned()),
            explicit.entry_symbols.into_iter().collect(),
        ),
    };
    Ok(CodeDeadPortRequest {
        repository,
        generation: client_generation(input.generation),
        entry_point_policy,
        include_exported: input.include_exported,
        include_tests: input.include_tests,
        min_confidence: input.min_confidence,
        max_candidates: input.max_candidates,
        contract: client::CodeDeadOptions {
            scope: client_analysis_scope(input.scope),
            explicit_entry_points,
        },
    })
}

fn map_code_dead(
    response: CodeDeadPortResponse,
    request: &CodeDeadPortRequest,
) -> Result<ReadEnvelope<CodeDeadData>, ToolExecutionError> {
    validate_query_context(
        &response.result.context,
        request.repository,
        request.generation,
    )?;
    let mut candidates = Vec::new();
    candidates
        .try_reserve_exact(response.result.candidates.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for candidate in response.result.candidates {
        let classification = dead_classification_from_label(&candidate.classification)?;
        let mut source_refs = Vec::new();
        source_refs
            .try_reserve_exact(candidate.source_refs.len())
            .map_err(|_| internal(ToolExecutionFailure::Executor))?;
        for source in &candidate.source_refs {
            source_refs.push(client_source_ref(source)?);
        }
        candidates.push(DeadCandidate {
            symbol_id: candidate.symbol_id,
            classification,
            confidence: candidate.confidence,
            why: candidate.why,
            suppressions_checked: candidate.suppressions_checked,
            reachability: DeadReachabilitySummary {
                reached_from_entry_points: candidate.reachability.reached_from_entry_points,
                incoming_edges: candidate.reachability.incoming_edges,
                strongest_incoming_confidence: candidate.reachability.strongest_incoming_confidence,
            },
            uncertainty: candidate.uncertainty,
            source_refs,
            trust: TrustClassification::UntrustedRepositoryData,
        });
    }
    let entry_points = response.result.entry_points;
    let policy = entry_point_policy_kind_from_label(&entry_points.policy)?;
    let mut blind_spots = Vec::new();
    blind_spots
        .try_reserve_exact(response.result.blind_spots.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for spot in response.result.blind_spots {
        blind_spots.push(BlindSpot {
            category: spot.category,
            affected_count: spot.affected_count,
        });
    }
    let mut false_positive_controls = Vec::new();
    false_positive_controls
        .try_reserve_exact(response.result.false_positive_controls.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for rule in response.result.false_positive_controls {
        false_positive_controls.push(RuleSummary {
            rule: rule.rule,
            suppressed_count: rule.suppressed_count,
        });
    }
    let data = CodeDeadData {
        candidates,
        entry_points: EntryPointSummary {
            policy,
            entry_point_count: entry_points.entry_point_count,
            entry_symbols: entry_points.entry_symbols,
            complete: entry_points.complete,
        },
        blind_spots,
        false_positive_controls,
        coverage_caveats: response.result.coverage_caveats,
        explanation: None,
    };
    // The requested candidate cap is an explicit bound honored by the daemon;
    // this slice does not surface separate budget-truncation through the wire.
    map_read_envelope(
        response.result.context,
        response.metadata,
        data,
        response.result.execution_completeness,
        None,
    )
}

fn entry_point_policy_kind_from_label(
    label: &str,
) -> Result<EntryPointPolicyKind, ToolExecutionError> {
    serde_json::from_value(Value::String(label.to_owned()))
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

fn dead_classification_from_label(label: &str) -> Result<DeadClassification, ToolExecutionError> {
    serde_json::from_value(Value::String(label.to_owned()))
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

/// Builds the source-free `architecture.overview` plan without executing retrieval.
///
/// Only repository metadata is read (to pin the generation); no component
/// aggregation runs. The plan is deterministic for the normalized request.
async fn explain_architecture_overview<P>(
    port: Arc<P>,
    request: ArchitectureOverviewPortRequest,
    cancellation: RequestCancellation,
) -> Result<ReadEnvelope<ArchitectureOverviewData>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let status_request = RepositoryStatusPortRequest::new(request.repository, request.generation);
    let status = await_port(
        port.repository_status(status_request, cancellation.clone()),
        cancellation,
    )
    .await?;
    let explanation = rootlight_agent::explain::finalize_plan(
        rootlight_agent::explain::architecture_overview_plan(request.max_components),
        &status.resolved_generation.to_string(),
    );
    let data = ArchitectureOverviewData {
        components: Vec::new(),
        connections: Vec::new(),
        hotspots: Vec::new(),
        communities: Vec::new(),
        views: Vec::new(),
        explanation: Some(explanation),
    };
    explain_envelope_from_status(status, data)
}

async fn execute_architecture_overview<P>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    shaping: ResponseShaping,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: ArchitectureOverviewInput = decode_input(arguments)?;
    let mut execution_budget = input.budget.clone();
    if let Some(budget) = &mut execution_budget {
        budget.evidence_level = None;
    }
    let budget = AnalyticalBudget::new(execution_budget.as_ref())?;
    let explain_only = input.explain == Some(true);
    let response_profile = input.response_profile.unwrap_or(ResponseProfile::Compact);
    let request = normalize_architecture_overview(input, unsupported)?;
    let started_at = prepare_port(&port, &cancellation).await?;
    if explain_only {
        let output = explain_architecture_overview(port, request, cancellation).await?;
        return serialize_profiled_read_success(
            output,
            response_profile,
            started_at,
            shaping,
            budget.limits,
        );
    }
    let expected = request.clone();
    let future = port.architecture_overview(request, budget.options, cancellation.clone());
    let response = await_port(future, cancellation).await?;
    let output = map_architecture_overview(response, &expected)?;
    serialize_profiled_read_success(output, response_profile, started_at, shaping, budget.limits)
}

fn normalize_architecture_overview(
    input: ArchitectureOverviewInput,
    unsupported: &PublicError,
) -> Result<ArchitectureOverviewPortRequest, ToolExecutionError> {
    let repository = repository_id(input.repository, unsupported)?;
    let mut views = Vec::new();
    if let Some(requested) = input.views {
        for view in requested {
            views.push(architecture_view_label(view)?);
        }
    }
    Ok(ArchitectureOverviewPortRequest {
        repository,
        generation: client_generation(input.generation),
        views,
        max_components: input.max_components,
        include_edges: input.include_edges,
        min_confidence: input.min_confidence,
        contract: client::ArchitectureOverviewOptions {
            scope: client_analysis_scope(input.scope),
            detail: architecture_detail_label(input.detail.unwrap_or(ArchitectureDetail::Standard))
                .to_owned(),
        },
    })
}

fn map_architecture_overview(
    response: ArchitectureOverviewPortResponse,
    request: &ArchitectureOverviewPortRequest,
) -> Result<ReadEnvelope<ArchitectureOverviewData>, ToolExecutionError> {
    validate_query_context(
        &response.result.context,
        request.repository,
        request.generation,
    )?;
    let mut metadata = response.metadata;
    if response.result.execution_completeness.state == client::ResultCompletenessState::Truncated
        && response
            .result
            .execution_completeness
            .guidance
            .contains(&client::ContinuationGuidance::NarrowScope)
    {
        push_completeness_warning(
            &mut metadata.warnings,
            "narrow_architecture_scope",
            "retry architecture overview with scope paths limited to one repository subtree no derived views and include edges false",
        )?;
    }
    let mut components = Vec::new();
    components
        .try_reserve_exact(response.result.components.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for component in response.result.components {
        components.push(ArchitectureComponent {
            id: component.id,
            kind: component.kind,
            name: component.name,
            symbol_count: component.symbol_count,
            file_count: component.file_count,
            responsibility_evidence: component.responsibility_evidence,
            source_refs: component
                .source_refs
                .iter()
                .map(client_source_ref)
                .collect::<Result<_, _>>()?,
            confidence: component.confidence,
            trust: TrustClassification::UntrustedRepositoryData,
        });
    }
    let mut connections = Vec::new();
    connections
        .try_reserve_exact(response.result.connections.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for connection in response.result.connections {
        let kind = relation_kind_from_label(&connection.kind)?;
        connections.push(ArchitectureConnection {
            from: connection.from,
            to: connection.to,
            kind,
            weight: connection.weight,
            confidence: connection.confidence,
        });
    }
    let mut hotspots = Vec::new();
    hotspots
        .try_reserve_exact(response.result.hotspots.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for hotspot in response.result.hotspots {
        hotspots.push(Hotspot {
            component_id: hotspot.component_id,
            fan_in: hotspot.fan_in,
            fan_out: hotspot.fan_out,
            change_frequency: hotspot.change_frequency,
            complexity: hotspot.complexity,
            ownership_signal: hotspot.ownership_signal,
            test_signal: hotspot.test_signal,
            score: hotspot.score,
        });
    }
    let mut communities = Vec::new();
    communities
        .try_reserve_exact(response.result.communities.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for community in response.result.communities {
        communities.push(ArchitectureCommunity {
            id: community.id,
            members: community.members,
            internal_connection_weight: community.internal_connection_weight,
            ownership_truth: community.ownership_truth,
        });
    }
    let mut views = Vec::new();
    views
        .try_reserve_exact(response.result.views.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for view in response.result.views {
        let category = architecture_view_from_label(&view.view)?;
        views.push(DerivedViewInfo {
            view: category,
            algorithm_version: view.algorithm_version,
            parameters: view.parameters,
        });
    }
    let data = ArchitectureOverviewData {
        components,
        connections,
        hotspots,
        communities,
        views,
        explanation: None,
    };
    map_read_envelope(
        response.result.context,
        metadata,
        data,
        response.result.execution_completeness,
        None,
    )
}

fn architecture_view_label(view: ArchitectureView) -> Result<String, ToolExecutionError> {
    match serde_json::to_value(view).map_err(|_| internal(ToolExecutionFailure::InvalidResponse))? {
        Value::String(label) => Ok(label),
        _ => Err(internal(ToolExecutionFailure::InvalidResponse)),
    }
}

fn architecture_view_from_label(label: &str) -> Result<ArchitectureView, ToolExecutionError> {
    serde_json::from_value(Value::String(label.to_owned()))
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

/// Builds the source-free `tests.select` plan without executing retrieval.
///
/// Only repository metadata is read (to pin the generation); no test selection
/// runs. The plan is deterministic for the normalized request.
async fn explain_tests_select<P>(
    port: Arc<P>,
    request: TestsSelectPortRequest,
    cancellation: RequestCancellation,
) -> Result<ReadEnvelope<TestsSelectData>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let status_request = RepositoryStatusPortRequest::new(request.repository, request.generation);
    let status = await_port(
        port.repository_status(status_request, cancellation.clone()),
        cancellation,
    )
    .await?;
    let explanation = rootlight_agent::explain::finalize_plan(
        rootlight_agent::explain::tests_select_plan(request.max_tests),
        &status.resolved_generation.to_string(),
    );
    let data = TestsSelectData {
        tests: Vec::new(),
        coverage_strategy: TestCoverageStrategy {
            direct_edges: false,
            transitive_signals: false,
            history_signals: false,
            build_target_signals: false,
            file_colocation_signals: false,
        },
        gaps: Vec::new(),
        explanation: Some(explanation),
    };
    explain_envelope_from_status(status, data)
}

async fn execute_tests_select<P>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    shaping: ResponseShaping,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: TestsSelectInput = decode_input(arguments)?;
    let mut execution_budget = input.budget.clone();
    if let Some(budget) = &mut execution_budget {
        budget.evidence_level = None;
    }
    let budget = AnalyticalBudget::new(execution_budget.as_ref())?;
    let explain_only = input.explain == Some(true);
    let response_profile = input.profile.unwrap_or(ResponseProfile::Compact);
    let request = normalize_tests_select(input, unsupported)?;
    let started_at = prepare_port(&port, &cancellation).await?;
    if explain_only {
        let output = explain_tests_select(port, request, cancellation).await?;
        return serialize_profiled_read_success(
            output,
            response_profile,
            started_at,
            shaping,
            budget.limits,
        );
    }
    let expected = request.clone();
    let future = port.tests_select(request, budget.options, cancellation.clone());
    let response = await_port(future, cancellation).await?;
    let output = map_tests_select(response, &expected)?;
    serialize_profiled_read_success(output, response_profile, started_at, shaping, budget.limits)
}

fn normalize_tests_select(
    input: TestsSelectInput,
    unsupported: &PublicError,
) -> Result<TestsSelectPortRequest, ToolExecutionError> {
    let repository = repository_id(input.repository, unsupported)?;
    let mut seeds = input.seeds.symbols.unwrap_or_default();
    let mut seed_paths = input.seeds.paths.unwrap_or_default();
    let mut change_working_tree = None;
    let mut change_revision_range = None;
    if let Some(change) = input.seeds.change {
        seeds.extend(change.symbol_ids.unwrap_or_default());
        seed_paths.extend(change.paths.unwrap_or_default());
        change_working_tree = change.working_tree.map(contract_enum_label).transpose()?;
        change_revision_range = change.revision_range;
    }
    if seed_paths
        .iter()
        .any(|path| !safe_repository_relative_path(path))
    {
        return Err(invalid_input());
    }
    seeds.sort_unstable();
    seeds.dedup();
    seed_paths.sort_unstable();
    seed_paths.dedup();
    let mut seed_build_targets = input.seeds.build_targets.unwrap_or_default();
    seed_build_targets.sort_unstable();
    seed_build_targets.dedup();
    let mut frameworks = input
        .frameworks
        .unwrap_or_default()
        .into_iter()
        .map(|framework| framework.to_ascii_lowercase())
        .collect::<Vec<_>>();
    frameworks.sort_unstable();
    frameworks.dedup();
    if seeds.is_empty()
        && seed_paths.is_empty()
        && seed_build_targets.is_empty()
        && change_working_tree.is_none()
        && change_revision_range.is_none()
    {
        return Err(invalid_input());
    }
    let mut test_kinds = Vec::new();
    if let Some(requested) = input.test_kinds {
        for kind in requested {
            test_kinds.push(test_kind_label(kind)?);
        }
    }
    test_kinds.sort_unstable();
    test_kinds.dedup();
    let execution_budget = input.execution_budget;
    Ok(TestsSelectPortRequest {
        repository,
        generation: client_generation(input.generation),
        seeds,
        seed_paths,
        seed_build_targets,
        frameworks,
        max_total_ms: execution_budget
            .as_ref()
            .and_then(|budget| budget.max_total_ms),
        max_slow_tests: execution_budget.and_then(|budget| budget.max_slow_tests),
        change_working_tree,
        change_revision_range,
        test_kinds,
        max_tests: input.max_tests,
        include_commands: input.include_commands,
    })
}

fn map_tests_select(
    response: TestsSelectPortResponse,
    request: &TestsSelectPortRequest,
) -> Result<ReadEnvelope<TestsSelectData>, ToolExecutionError> {
    validate_query_context(
        &response.result.context,
        request.repository,
        request.generation,
    )?;
    let mut tests = Vec::new();
    tests
        .try_reserve_exact(response.result.tests.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for test in response.result.tests {
        let kind = test_kind_from_label(&test.kind)?;
        tests.push(RankedTest {
            test_id: test.test_id,
            kind,
            framework: Some(test.framework),
            path: test.path,
            score: test.score,
            why: test.why,
            estimated_cost_ms: test.estimated_cost_ms,
            command_hint: test.command_hint,
        });
    }
    let strategy = response.result.coverage_strategy;
    let mut gaps = Vec::new();
    gaps.try_reserve_exact(response.result.gaps.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for gap in response.result.gaps {
        let reason = SafeLabel::parse(&gap.reason)
            .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
        gaps.push(TestGap {
            scope: gap.scope,
            reason,
        });
    }
    let data = TestsSelectData {
        tests,
        coverage_strategy: TestCoverageStrategy {
            direct_edges: strategy.direct_edges,
            transitive_signals: strategy.transitive_signals,
            history_signals: strategy.history_signals,
            build_target_signals: strategy.build_target_signals,
            file_colocation_signals: strategy.file_colocation_signals,
        },
        gaps,
        explanation: None,
    };
    // The requested test cap is an explicit bound honored by the daemon; this
    // slice does not surface separate budget-truncation through the wire.
    map_read_envelope(
        response.result.context,
        response.metadata,
        data,
        response.result.execution_completeness,
        None,
    )
}

fn test_kind_label(kind: TestKind) -> Result<String, ToolExecutionError> {
    contract_enum_label(kind)
}

fn contract_enum_label<T: Serialize>(value: T) -> Result<String, ToolExecutionError> {
    match serde_json::to_value(value)
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?
    {
        Value::String(label) => Ok(label),
        _ => Err(internal(ToolExecutionFailure::InvalidResponse)),
    }
}

fn test_kind_from_label(label: &str) -> Result<TestKind, ToolExecutionError> {
    serde_json::from_value(Value::String(label.to_owned()))
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

/// Builds the source-free `change.impact` plan without executing retrieval.
///
/// Only repository metadata is read (to pin the generation); no impact analysis
/// runs. The plan is deterministic for the normalized request.
async fn explain_change_impact<P>(
    port: Arc<P>,
    request: ChangeImpactPortRequest,
    cancellation: RequestCancellation,
) -> Result<ReadEnvelope<ChangeImpactData>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let status_request = RepositoryStatusPortRequest::new(request.repository, request.generation);
    let status = await_port(
        port.repository_status(status_request, cancellation.clone()),
        cancellation,
    )
    .await?;
    let changed_count = request
        .changed_symbols
        .len()
        .saturating_add(request.changed_paths.len());
    let explanation = rootlight_agent::explain::finalize_plan(
        rootlight_agent::explain::change_impact_plan(changed_count),
        &status.resolved_generation.to_string(),
    );
    let data = ChangeImpactData {
        resolved_changes: Vec::new(),
        impacted: Vec::new(),
        service_impacts: Vec::new(),
        tests: Vec::new(),
        risk_summary: ImpactRiskSummary {
            level: RiskLevel::None,
            reasons: Vec::new(),
            coverage: rootlight_ir::CoverageStatus::Unknown,
            breaking_surface: false,
            fanout: 0,
            dynamic_blind_spots: false,
        },
        explanation: Some(explanation),
    };
    explain_envelope_from_status(status, data)
}

async fn execute_change_impact<P>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    shaping: ResponseShaping,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: ChangeImpactInput = decode_input(arguments)?;
    let mut execution_budget = input.budget.clone();
    if let Some(budget) = &mut execution_budget {
        budget.evidence_level = None;
    }
    let budget = AnalyticalBudget::new(execution_budget.as_ref())?;
    let explain_only = input.explain == Some(true);
    let response_profile = input.profile.unwrap_or(ResponseProfile::Compact);
    let request = normalize_change_impact(input, unsupported)?;
    let started_at = prepare_port(&port, &cancellation).await?;
    if explain_only {
        let output = explain_change_impact(port, request, cancellation).await?;
        return serialize_profiled_read_success(
            output,
            response_profile,
            started_at,
            shaping,
            budget.limits,
        );
    }
    let expected = request.clone();
    let future = port.change_impact(request, budget.options, cancellation.clone());
    let response = await_port(future, cancellation).await?;
    let output = map_change_impact(response, &expected)?;
    serialize_profiled_read_success(output, response_profile, started_at, shaping, budget.limits)
}

fn normalize_change_impact(
    input: ChangeImpactInput,
    unsupported: &PublicError,
) -> Result<ChangeImpactPortRequest, ToolExecutionError> {
    let repository = repository_id(input.repository, unsupported)?;
    let mut max_depth = input.max_depth;
    let relation_policy = input.relation_policy.unwrap_or(RelationPolicy::Standard);
    if relation_policy == RelationPolicy::DirectOnly {
        max_depth = Some(1);
    }
    let mut changed_symbols = input.change.symbol_ids.unwrap_or_default();
    changed_symbols.sort_unstable();
    changed_symbols.dedup();
    let mut changed_paths = input.change.paths.unwrap_or_default();
    if changed_paths
        .iter()
        .any(|path| !safe_repository_relative_path(path))
    {
        return Err(invalid_input());
    }
    changed_paths.sort_unstable();
    changed_paths.dedup();
    let working_tree = input
        .change
        .working_tree
        .map(contract_enum_label)
        .transpose()?;
    let revision_range = input.change.revision_range;
    if changed_symbols.is_empty()
        && changed_paths.is_empty()
        && working_tree.is_none()
        && revision_range.is_none()
    {
        return Err(invalid_input());
    }
    let scope = input.scope;
    let mut scope_paths = scope
        .as_ref()
        .and_then(|scope| scope.paths.clone())
        .unwrap_or_default();
    if scope_paths
        .iter()
        .any(|path| !safe_repository_relative_path(path))
    {
        return Err(invalid_input());
    }
    scope_paths.sort_unstable();
    scope_paths.dedup();
    let mut scope_packages = scope
        .as_ref()
        .and_then(|scope| scope.packages.clone())
        .unwrap_or_default();
    scope_packages.sort_unstable();
    scope_packages.dedup();
    let mut scope_services = scope.and_then(|scope| scope.services).unwrap_or_default();
    scope_services.sort_unstable();
    scope_services.dedup();
    Ok(ChangeImpactPortRequest {
        repository,
        generation: client_generation(input.generation),
        changed_symbols,
        changed_paths,
        working_tree,
        revision_range,
        scope_paths,
        scope_packages,
        scope_services,
        relation_policy: contract_enum_label(relation_policy)?,
        include_history: input.include_history.unwrap_or(true),
        max_depth,
        min_confidence: input.min_confidence,
        include_tests: input.include_tests,
        // The MCP contract exposes no dependent cap; the daemon applies its
        // bounded default.
        max_dependents: None,
    })
}

fn map_change_impact(
    response: ChangeImpactPortResponse,
    request: &ChangeImpactPortRequest,
) -> Result<ReadEnvelope<ChangeImpactData>, ToolExecutionError> {
    validate_query_context(
        &response.result.context,
        request.repository,
        request.generation,
    )?;
    let mut resolved_changes = Vec::new();
    resolved_changes
        .try_reserve_exact(response.result.resolved_changes.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for change in response.result.resolved_changes {
        let classification = change_classification_from_label(&change.classification)?;
        let kind = match change.kind {
            Some(label) => Some(ir_entity_kind_from_label(&label)?),
            None => None,
        };
        resolved_changes.push(ResolvedChange {
            symbol_id: RequiredNullable(change.symbol_id),
            file_id: RequiredNullable(change.file_id),
            classification,
            kind,
        });
    }
    let mut impacted = Vec::new();
    impacted
        .try_reserve_exact(response.result.impacted.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for group in response.result.impacted {
        let mut dependents = Vec::new();
        dependents
            .try_reserve_exact(group.dependents.len())
            .map_err(|_| internal(ToolExecutionFailure::Executor))?;
        for entry in group.dependents {
            dependents.push(ImpactEntry {
                symbol_id: entry.symbol_id,
                kind: ir_entity_kind_from_label(&entry.kind)?,
                distance: entry.distance,
                confidence: entry.confidence,
                via: entry.via,
                is_public: entry.is_public,
            });
        }
        impacted.push(ImpactGroup {
            source_index: group.source_index,
            dependents,
        });
    }
    let mut tests = Vec::new();
    tests
        .try_reserve_exact(response.result.tests.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for test in response.result.tests {
        tests.push(TestCandidate {
            test_id: test.test_id,
            relevance: test.relevance,
            why: test.why,
            estimated_cost_ms: test.estimated_cost_ms,
        });
    }
    let risk = response.result.risk_summary;
    let data = ChangeImpactData {
        resolved_changes,
        impacted,
        service_impacts: response
            .result
            .service_impacts
            .into_iter()
            .map(|impact| {
                Ok(ServiceImpact {
                    target: impact.target,
                    kind: service_impact_kind_from_label(&impact.kind)?,
                    confidence: impact.confidence,
                    reason: SafeLabel::parse(&impact.reason)
                        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?,
                })
            })
            .collect::<Result<Vec<_>, ToolExecutionError>>()?,
        tests,
        risk_summary: ImpactRiskSummary {
            level: risk_level_from_label(&risk.level)?,
            reasons: risk.reasons,
            coverage: coverage_status_from_label(&risk.coverage),
            breaking_surface: risk.breaking_surface,
            fanout: risk.fanout,
            dynamic_blind_spots: risk.dynamic_blind_spots,
        },
        explanation: None,
    };
    map_read_envelope(
        response.result.context,
        response.metadata,
        data,
        response.result.execution_completeness,
        None,
    )
}

fn change_classification_from_label(
    label: &str,
) -> Result<ChangeClassification, ToolExecutionError> {
    serde_json::from_value(Value::String(label.to_owned()))
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

fn risk_level_from_label(label: &str) -> Result<RiskLevel, ToolExecutionError> {
    serde_json::from_value(Value::String(label.to_owned()))
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

fn service_impact_kind_from_label(label: &str) -> Result<ServiceImpactKind, ToolExecutionError> {
    serde_json::from_value(Value::String(label.to_owned()))
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

fn ir_entity_kind_from_label(label: &str) -> Result<IrEntityKind, ToolExecutionError> {
    serde_json::from_value(Value::String(label.to_owned()))
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

#[expect(
    clippy::too_many_arguments,
    reason = "change planning carries checked validators, public errors, and cursor state explicitly"
)]
async fn execute_plan_change<P>(
    port: Arc<P>,
    validator: Arc<MaterializedToolValidator>,
    arguments: Map<String, Value>,
    exposure_profile: ExposureProfile,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
    invalid_arguments: &PublicError,
    invalid_cursor: &PublicError,
    cursor_key: CursorSigningKey,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: PlanChangeInput = decode_input(arguments)?;
    let budget = AnalyticalBudget::new(input.budget.as_ref())?;
    let response_profile = input.profile.unwrap_or(ResponseProfile::Compact);
    normalize_plan_change(input.clone()).map_err(|error| {
        map_plan_change_service_error(PlanChangeServiceError::Admission(error), unsupported)
    })?;
    let started_at = prepare_port(&port, &cancellation).await?;
    let deadline = started_at
        .checked_add(Duration::from_millis(budget.limits.maximums().time_ms))
        .ok_or_else(|| internal(ToolExecutionFailure::Executor))?;
    let adapter = Arc::new(McpAgentToolPort {
        port,
        validator,
        unsupported: unsupported.clone(),
        invalid_arguments: invalid_arguments.clone(),
        invalid_cursor: invalid_cursor.clone(),
        exposure_profile,
        cursor_key,
    });
    let output = PlanChangeService
        .execute(adapter, input, cancellation, deadline)
        .await
        .map_err(|error| map_plan_change_service_error(error, unsupported))?;
    serialize_profiled_read_success(
        output,
        response_profile,
        started_at,
        ResponseShaping::Public,
        budget.limits,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "the batch adapter carries its checked validator, pinned identity, public errors, and cursor state"
)]
async fn execute_plan_change_with_identity<P>(
    port: Arc<P>,
    validator: Arc<MaterializedToolValidator>,
    arguments: Map<String, Value>,
    exposure_profile: ExposureProfile,
    cancellation: RequestCancellation,
    identity: AgentResolvedIdentity,
    deadline: Instant,
    unsupported: &PublicError,
    invalid_arguments: &PublicError,
    invalid_cursor: &PublicError,
    cursor_key: CursorSigningKey,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let started_at = Instant::now();
    let input: PlanChangeInput = decode_input(arguments)?;
    let budget = AnalyticalBudget::new(input.budget.as_ref())?;
    let response_profile = input.profile.unwrap_or(ResponseProfile::Compact);
    let adapter = Arc::new(McpAgentToolPort {
        port,
        validator,
        unsupported: unsupported.clone(),
        invalid_arguments: invalid_arguments.clone(),
        invalid_cursor: invalid_cursor.clone(),
        exposure_profile,
        cursor_key,
    });
    let output = PlanChangeService
        .execute_with_identity(adapter, input, identity, cancellation, deadline)
        .await
        .map_err(|error| map_plan_change_service_error(error, unsupported))?;
    serialize_profiled_read_success(
        output,
        response_profile,
        started_at,
        ResponseShaping::CanonicalInternal,
        budget.limits,
    )
}

fn map_plan_change_service_error(
    error: PlanChangeServiceError,
    unsupported: &PublicError,
) -> ToolExecutionError {
    match error {
        PlanChangeServiceError::Admission(
            PlanChangeError::UnsupportedRepository
            | PlanChangeError::UnsupportedOption
            | PlanChangeError::EmptyTargets,
        ) => ToolExecutionError::new(unsupported.clone()),
        PlanChangeServiceError::Admission(
            PlanChangeError::InvalidRisk | PlanChangeError::InvalidPlan,
        )
        | PlanChangeServiceError::InvalidResponse => {
            internal(ToolExecutionFailure::InvalidResponse)
        }
        PlanChangeServiceError::Public(error) => ToolExecutionError::new(*error),
        PlanChangeServiceError::DeadlineExceeded | PlanChangeServiceError::BudgetExceeded => {
            ToolExecutionError::new(authoritative_error(MappedDomainFailure::budget_exceeded()))
        }
        PlanChangeServiceError::Cancelled | PlanChangeServiceError::Unavailable => {
            internal(ToolExecutionFailure::Executor)
        }
        _ => internal(ToolExecutionFailure::Executor),
    }
}

fn adapt_plan_change_response(
    response: PlanChangePortResponse,
    request: &PlanChangePortRequest,
) -> Result<PlanChangePortOutput, ToolExecutionError> {
    validate_query_context(
        &response.result.context,
        request.repository(),
        client_generation_ref(request.generation()),
    )?;
    let mut plan = Vec::new();
    plan.try_reserve_exact(response.result.plan.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for step in response.result.plan {
        plan.push(ChangePlanStep {
            step: step.step,
            action: step.action,
            rationale: "structural planner proposal awaiting provider evidence".to_owned(),
            evidence_refs: Vec::new(),
            targets: step.targets,
            depends_on: step.depends_on,
            risks: step.risks,
            verification: step.verification,
        });
    }
    let scope = response.result.affected_scope;
    let mut test_plan = Vec::new();
    test_plan
        .try_reserve_exact(response.result.test_plan.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for test in response.result.test_plan {
        test_plan.push(TestCandidate {
            test_id: test.test_id,
            relevance: test.relevance,
            why: test.why,
            estimated_cost_ms: test.estimated_cost_ms,
        });
    }
    let mut open_decisions = Vec::new();
    open_decisions
        .try_reserve_exact(response.result.open_decisions.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for decision in response.result.open_decisions {
        open_decisions.push(PlanDecision {
            question: decision.question,
            recommended_default: decision.recommended_default,
        });
    }
    let pack = response.result.context_pack_request;
    let result = PlanChangeResult {
        plan,
        affected_scope: PlanImpactResult {
            affected_symbols: scope.affected_symbols,
            affected_files: scope.affected_files,
            risk_level: scope.risk_level,
            touches_public_surface: scope.touches_public_surface,
        },
        test_plan,
        open_decisions,
        context_pack_request: ContextPackRequest {
            symbols: pack.symbols,
            files: pack.files,
        },
    };
    let metadata = map_read_envelope(
        response.result.context,
        response.metadata,
        (),
        response.result.execution_completeness,
        None,
    )?;
    Ok(PlanChangePortOutput {
        identity: AgentResolvedIdentity {
            repository: metadata.repository,
            generation: metadata.generation,
            coverage: metadata.coverage,
            warnings: Vec::new(),
        },
        result,
        usage: metadata.usage,
        truncated: metadata.truncated,
        completeness: metadata.completeness,
        warnings: metadata.warnings,
    })
}

/// Builds the source-free `history.compare` plan without executing retrieval.
///
/// Only repository metadata is read (to pin the generation); no revision
/// comparison runs. The plan is deterministic for the normalized request.
async fn explain_history_compare<P>(
    port: Arc<P>,
    request: HistoryComparePortRequest,
    cancellation: RequestCancellation,
) -> Result<ReadEnvelope<HistoryCompareData>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let status_request = RepositoryStatusPortRequest::new(
        request.repository,
        match &request.head {
            client::HistoryRevisionSelector::Generation(generation) => {
                client::GenerationSelector::Generation(*generation)
            }
            client::HistoryRevisionSelector::Git(_) => client::GenerationSelector::Active,
        },
    );
    let status = await_port(
        port.repository_status(status_request, cancellation.clone()),
        cancellation,
    )
    .await?;
    let explanation = rootlight_agent::explain::finalize_plan(
        rootlight_agent::explain::history_compare_plan(request.max_results),
        &status.resolved_generation.to_string(),
    );
    let data = HistoryCompareData {
        matched_states: MatchedStates {
            base_generation: match &request.base {
                client::HistoryRevisionSelector::Generation(generation) => *generation,
                client::HistoryRevisionSelector::Git(_) => status.resolved_generation,
            },
            head_generation: match &request.head {
                client::HistoryRevisionSelector::Generation(generation) => *generation,
                client::HistoryRevisionSelector::Git(_) => status.resolved_generation,
            },
            coverage: rootlight_ir::CoverageStatus::Unknown,
        },
        changes: Vec::new(),
        architecture_delta: ArchitectureDelta {
            new_cross_service_edges: 0,
            removed_cross_service_edges: 0,
            new_boundaries: 0,
            removed_boundaries: 0,
        },
        breaking_candidates: Vec::new(),
        lineage: Vec::new(),
        explanation: Some(explanation),
    };
    explain_envelope_from_status(status, data)
}

async fn execute_history_compare<P>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: HistoryCompareInput = decode_input(arguments)?;
    let budget = AnalyticalBudget::new(input.budget.as_ref())?;
    let response_profile = input.profile.unwrap_or(ResponseProfile::Compact);
    let explain_only = input.explain == Some(true);
    let request = normalize_history_compare(input, unsupported)?;
    let started_at = prepare_port(&port, &cancellation).await?;
    if explain_only {
        let output = explain_history_compare(port, request, cancellation).await?;
        return serialize_profiled_read_success(
            output,
            response_profile,
            started_at,
            ResponseShaping::Public,
            budget.limits,
        );
    }
    let expected = request.clone();
    let future = port.history_compare(request, budget.options, cancellation.clone());
    let response = await_port(future, cancellation).await?;
    let output = map_history_compare(response, &expected)?;
    serialize_profiled_read_success(
        output,
        response_profile,
        started_at,
        ResponseShaping::Public,
        budget.limits,
    )
}

fn normalize_history_compare(
    input: HistoryCompareInput,
    unsupported: &PublicError,
) -> Result<HistoryComparePortRequest, ToolExecutionError> {
    let repository = repository_id(input.repository, unsupported)?;
    let base = history_revision_selector(input.base);
    let head = history_revision_selector(input.head);
    let requested_change_kinds = input.change_kinds.unwrap_or_default();
    let change_kinds = requested_change_kinds
        .iter()
        .map(|kind| compare_change_kind_label(*kind).to_owned())
        .collect();
    let scope = input
        .scope
        .map_or_else(client::HistoryCompareScope::default, |scope| {
            client::HistoryCompareScope {
                paths: scope.paths.unwrap_or_default(),
                packages: scope.packages.unwrap_or_default(),
                services: scope.services.unwrap_or_default(),
                symbols: scope.symbols.unwrap_or_default(),
            }
        });
    Ok(HistoryComparePortRequest {
        repository,
        base,
        head,
        scope,
        change_kinds,
        include_unchanged_context: input.include_unchanged_context.unwrap_or(false),
        max_results: input.max_results,
    })
}

fn history_revision_selector(selector: RevisionSelector) -> client::HistoryRevisionSelector {
    match selector {
        RevisionSelector::Generation(generation) => {
            client::HistoryRevisionSelector::Generation(generation)
        }
        RevisionSelector::Git(git) => client::HistoryRevisionSelector::Git(git.git),
    }
}

/// Returns the stable wire label for one typed compare change kind.
const fn compare_change_kind_label(kind: CompareChangeKind) -> &'static str {
    match kind {
        CompareChangeKind::Entities => "entities",
        CompareChangeKind::Signatures => "signatures",
        CompareChangeKind::Relations => "relations",
        CompareChangeKind::Architecture => "architecture",
        CompareChangeKind::Ownership => "ownership",
        CompareChangeKind::Tests => "tests",
        CompareChangeKind::Routes => "routes",
        CompareChangeKind::Data => "data",
    }
}

fn map_history_compare(
    response: HistoryComparePortResponse,
    request: &HistoryComparePortRequest,
) -> Result<ReadEnvelope<HistoryCompareData>, ToolExecutionError> {
    validate_query_context(
        &response.result.context,
        request.repository,
        client::GenerationSelector::Generation(response.result.matched_states.head_generation),
    )?;
    let states = response.result.matched_states;
    if matches!(
        &request.base,
        client::HistoryRevisionSelector::Generation(expected)
            if states.base_generation != *expected
    ) || matches!(
        &request.head,
        client::HistoryRevisionSelector::Generation(expected)
            if states.head_generation != *expected
    ) {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    let delta = response.result.architecture_delta;
    let mut changes = Vec::new();
    changes
        .try_reserve_exact(response.result.changes.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for change in response.result.changes {
        changes.push(SemanticChange {
            kind: semantic_change_kind_from_label(&change.kind)?,
            symbol_id: change.symbol_id,
            entity_kind: ir_entity_kind_from_label(&change.entity_kind)?,
            breaking_candidate: change.breaking_candidate,
            significance: change.significance,
        });
    }
    let mut breaking_candidates = Vec::new();
    breaking_candidates
        .try_reserve_exact(response.result.breaking_candidates.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for candidate in response.result.breaking_candidates {
        breaking_candidates.push(BreakingCandidate {
            symbol_id: candidate.symbol_id,
            consumer_count: candidate.consumer_count,
            is_public_surface: candidate.is_public_surface,
            reason: SafeLabel::parse(&candidate.reason)
                .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?,
        });
    }
    let mut lineage = Vec::new();
    lineage
        .try_reserve_exact(response.result.lineage.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for lineage_match in response.result.lineage {
        lineage.push(LineageMatch {
            base_symbol_id: lineage_match.base_symbol_id,
            head_symbol_id: lineage_match.head_symbol_id,
            confidence: lineage_match.confidence,
            is_rename: lineage_match.is_rename,
        });
    }
    let data = HistoryCompareData {
        matched_states: MatchedStates {
            base_generation: states.base_generation,
            head_generation: states.head_generation,
            coverage: coverage_status_from_label(&states.coverage),
        },
        changes,
        architecture_delta: ArchitectureDelta {
            new_cross_service_edges: delta.new_cross_service_edges,
            removed_cross_service_edges: delta.removed_cross_service_edges,
            new_boundaries: delta.new_boundaries,
            removed_boundaries: delta.removed_boundaries,
        },
        breaking_candidates,
        lineage,
        explanation: None,
    };
    map_read_envelope(
        response.result.context,
        response.metadata,
        data,
        response.result.execution_completeness,
        None,
    )
}

fn semantic_change_kind_from_label(label: &str) -> Result<SemanticChangeKind, ToolExecutionError> {
    serde_json::from_value(Value::String(label.to_owned()))
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

async fn execute_query_advanced<P>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    exposure_profile: ExposureProfile,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
    invalid_cursor: &PublicError,
    cursor_key: CursorSigningKey,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: QueryAdvancedInput = decode_input(arguments)?;
    let budget = AnalyticalBudget::new(None)?;
    if input.explain == Some(true) && input.cursor.is_some() {
        return Err(ToolExecutionError::new(invalid_cursor.clone()));
    }
    let cursor = input.cursor.clone();
    let mut request = normalize_query_advanced(input, unsupported)?;
    if let Some(parsed) = parse_repository_cursor(cursor.as_ref(), invalid_cursor)? {
        pin_request_generation(&mut request.generation, &parsed, invalid_cursor)?;
        request.page_offset = decode_page_offset(parsed.last_sort_key(), invalid_cursor)?;
        let context = query_advanced_cursor_context(
            &request,
            parsed.generation(),
            exposure_profile,
            cursor_key.key_id,
        );
        validate_repository_cursor(&parsed, &context, invalid_cursor, cursor_key)?;
    }
    let started_at = prepare_port(&port, &cancellation).await?;
    let expected = request.clone();
    let future = port.query_advanced(request, budget.options, cancellation.clone());
    let response = await_port(future, cancellation).await?;
    let generation = response.result.context.generation;
    let next_cursor = create_page_cursor(
        response.result.next_page_offset,
        query_advanced_cursor_context(&expected, generation, exposure_profile, cursor_key.key_id),
        cursor_key,
    )?;
    let output = map_query_advanced(response, &expected, next_cursor)?;
    serialize_measured_read_success(output, started_at, budget.limits)
}

fn normalize_query_advanced(
    input: QueryAdvancedInput,
    unsupported: &PublicError,
) -> Result<QueryAdvancedPortRequest, ToolExecutionError> {
    let repository = repository_id(input.repository, unsupported)?;
    let query = bind_query_parameters(&input.query, input.parameters.as_ref())
        .map_err(advanced_query_error)?;
    let max_rows = usize::from(input.max_results.unwrap_or(DEFAULT_ADVANCED_RESULTS));
    let plan = AdvancedQueryPlan::from_ast(&query, max_rows, MAX_ADVANCED_TRAVERSAL, None)
        .map_err(advanced_query_error)?;
    if input
        .cost_limit
        .is_some_and(|limit| plan.estimated_cost > limit)
    {
        return Err(cost_limit_error(plan.estimated_cost, input.cost_limit));
    }
    let query_ast =
        serde_json::to_string(&query).map_err(|_| ToolExecutionError::new(unsupported.clone()))?;
    Ok(QueryAdvancedPortRequest {
        repository,
        generation: client_generation(input.generation),
        query_ast,
        explain: input.explain,
        max_results: input.max_results,
        max_depth: input.max_depth,
        cost_limit: input.cost_limit,
        page_offset: 0,
    })
}

fn map_query_advanced(
    response: QueryAdvancedPortResponse,
    request: &QueryAdvancedPortRequest,
    next_cursor: Option<ContinuationCursor>,
) -> Result<ReadEnvelope<QueryAdvancedData>, ToolExecutionError> {
    validate_query_context(
        &response.result.context,
        request.repository,
        request.generation,
    )?;
    if response.result.columns.is_empty() || response.result.columns.len() > 64 {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    let mut columns = Vec::new();
    columns
        .try_reserve_exact(response.result.columns.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for column in response.result.columns {
        columns.push(ColumnSchema {
            name: column.name,
            column_type: column_type_from_label(&column.column_type)?,
        });
    }
    let next_page_offset = response.result.next_page_offset;
    if response.result.rows.len()
        > usize::from(request.max_results.unwrap_or(DEFAULT_ADVANCED_RESULTS))
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    let returned_end = request
        .page_offset
        .checked_add(
            u64::try_from(response.result.rows.len())
                .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?,
        )
        .ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
    let rows = response.result.rows;
    let resolved_generation = response.result.context.generation.to_string();
    let plan = match response.result.plan {
        Some(plan) => {
            if plan.estimated_cost > 10_000_000
                || plan.operators.len() > 64
                || plan.applied_limits.len() > 16
            {
                return Err(internal(ToolExecutionFailure::InvalidResponse));
            }
            let explanation = rootlight_agent::explain::finalize_plan(
                PlanExplanation::new(plan.estimated_cost, plan.operators, plan.applied_limits),
                &resolved_generation,
            );
            RequiredNullable(Some(explanation))
        }
        None => RequiredNullable(None),
    };
    let completeness = query_completeness_from_label(&response.result.completeness)?;
    if matches!(completeness, QueryCompleteness::Paged) != next_page_offset.is_some()
        || next_page_offset.is_some_and(|next| next != returned_end || next <= request.page_offset)
        || next_cursor.is_some() != next_page_offset.is_some()
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    let data = QueryAdvancedData {
        columns,
        rows,
        plan,
        completeness,
    };
    map_read_envelope(
        response.result.context,
        response.metadata,
        data,
        response.result.execution_completeness,
        next_cursor,
    )
}

fn column_type_from_label(label: &str) -> Result<ColumnType, ToolExecutionError> {
    serde_json::from_value(Value::String(label.to_owned()))
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

fn query_completeness_from_label(label: &str) -> Result<QueryCompleteness, ToolExecutionError> {
    serde_json::from_value(Value::String(label.to_owned()))
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

#[path = "executor/source_recovery.rs"]
mod source_recovery;

async fn execute_source_read<P>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
    invalid_arguments: &PublicError,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    if arguments.get("encoding").and_then(Value::as_str) == Some("lossless_text") {
        return execute_lossless_source_read(
            port,
            arguments,
            cancellation,
            unsupported,
            invalid_arguments,
        )
        .await;
    }
    let input: SourceReadInput = decode_input(arguments)?;
    let response_profile = input.response_profile.unwrap_or(ResponseProfile::Compact);
    let budget =
        AnalyticalBudget::with_source_limit(input.budget.as_ref(), input.max_source_bytes)?;
    let explain_only = input.explain == Some(true);
    let request = normalize_source_read(input, unsupported, invalid_arguments)?;
    let started_at = prepare_port(&port, &cancellation).await?;
    if explain_only {
        let output = explain_source_read(port, request, cancellation).await?;
        return serialize_source_read_success(output, response_profile, started_at, budget);
    }
    let transport_options = budget.projected_response_options()?;
    let request = resolve_source_read_symbols(
        &port,
        request,
        transport_options,
        cancellation.clone(),
        invalid_arguments,
    )
    .await?;
    let expected = request.clone();
    let future = port.source_read(request, transport_options, cancellation.clone());
    let response = await_port(future, cancellation).await?;
    source_recovery::validate_analysis(
        response.result.source_recovery.as_ref(),
        &response.result.context,
        response.result.chunks.iter().map(|chunk| chunk.tier),
    )?;
    let recovery = response.result.source_recovery.clone();
    let output = map_source_read(response, &expected)?;
    let mut output = serialize_source_read_success(output, response_profile, started_at, budget)?;
    source_recovery::attach(&mut output, recovery)?;
    Ok(output)
}

async fn execute_lossless_source_read<P>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
    invalid_arguments: &PublicError,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let input: SourceReadInputV1_3 = decode_input(arguments)?;
    let response_profile = input.response_profile.unwrap_or(ResponseProfile::Compact);
    let budget =
        AnalyticalBudget::with_source_limit(input.budget.as_ref(), input.max_source_bytes)?;
    let explain_only = input.explain == Some(true);
    let request =
        normalize_source_read(input.into_legacy_controls(), unsupported, invalid_arguments)?;
    let started_at = prepare_port(&port, &cancellation).await?;
    if explain_only {
        let status = await_port(
            port.repository_status(
                RepositoryStatusPortRequest::new(request.repository, request.generation),
                cancellation.clone(),
            ),
            cancellation,
        )
        .await?;
        let explanation = rootlight_agent::explain::finalize_plan(
            rootlight_agent::explain::source_read_plan(request.selector_count),
            &status.resolved_generation.to_string(),
        );
        let mut output = explain_envelope_from_status(
            status,
            SourceReadDataV1_3 {
                chunks: Vec::new(),
                stale_references: Vec::new(),
                elisions: Vec::new(),
                total_source_bytes: 0,
                total_text_bytes: 0,
                explanation: Some(explanation),
                conditional_activity: Vec::new(),
            },
        )?;
        rootlight_agent::response_profile::shape_read_envelope(&mut output, response_profile);
        return serialize_measured_source_success(output, started_at, budget, |output| {
            &mut output.usage
        });
    }
    let transport_options = budget.projected_response_options()?;
    let request = resolve_source_read_symbols(
        &port,
        request,
        transport_options,
        cancellation.clone(),
        invalid_arguments,
    )
    .await?;
    let expected = request.clone();
    let response = await_port(
        port.source_read_lossless_text(request, transport_options, cancellation.clone()),
        cancellation,
    )
    .await?;
    source_recovery::validate_analysis(
        response.result.source_recovery.as_ref(),
        &response.result.context,
        response.result.chunks.iter().map(|chunk| chunk.tier),
    )?;
    let recovery = response.result.source_recovery.clone();
    let mut output = map_lossless_source_read(response, &expected)?;
    rootlight_agent::response_profile::shape_read_envelope(&mut output, response_profile);
    let mut output =
        serialize_measured_source_success(output, started_at, budget, |output| &mut output.usage)?;
    source_recovery::attach(&mut output, recovery)?;
    Ok(output)
}

async fn await_port<T>(
    future: ClientPortFuture<T>,
    mut cancellation: RequestCancellation,
) -> Result<T, ToolExecutionError> {
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => Err(internal(ToolExecutionFailure::Executor)),
        response = future => response.map_err(map_port_error),
    }
}

async fn prepare_port<P>(
    port: &Arc<P>,
    cancellation: &RequestCancellation,
) -> Result<Instant, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    let readiness = port.prepare(cancellation.clone());
    await_port(readiness, cancellation.clone()).await?;
    Ok(Instant::now())
}

fn decode_input<T>(arguments: Map<String, Value>) -> Result<T, ToolExecutionError>
where
    T: DeserializeOwned,
{
    serde_json::from_value(Value::Object(arguments)).map_err(|_| type_mismatch_error("arguments"))
}

fn authoritative_error(failure: MappedDomainFailure) -> PublicError {
    mapped_public_error(failure)
        .expect("authoritative MCP error mappings satisfy public error bounds")
}

fn stale_generation_error() -> PublicError {
    let definition = error_definition(ErrorCode::StaleGeneration);
    PublicError::builder(ErrorCode::StaleGeneration, definition.message)
        .build()
        .expect("stale-generation registry entry satisfies public error bounds")
}

fn type_mismatch_error(field: &'static str) -> ToolExecutionError {
    ToolExecutionError::new(authoritative_error(MappedDomainFailure::type_mismatch(
        field,
    )))
}

fn binding_invalid_error() -> PublicError {
    authoritative_error(MappedDomainFailure::binding_invalid())
}

fn binding_type_mismatch_error() -> PublicError {
    authoritative_error(MappedDomainFailure::binding_type_mismatch())
}

fn batch_dependency_error(error: BatchExecutionError) -> ToolExecutionError {
    let failure = match error {
        BatchExecutionError::InvalidOperationId | BatchExecutionError::DuplicateOperationId => {
            MappedDomainFailure::invalid_argument("operations")
        }
        BatchExecutionError::UnknownDependency => {
            MappedDomainFailure::invalid_argument("depends_on")
        }
        BatchExecutionError::InvalidBinding
        | BatchExecutionError::MissingBindingValue
        | BatchExecutionError::BindingTypeMismatch
        | BatchExecutionError::BindingCardinalityMismatch
        | BatchExecutionError::BindingIdentityMismatch => MappedDomainFailure::binding_invalid(),
        BatchExecutionError::Serialization | BatchExecutionError::MemoryUnavailable => {
            return internal(ToolExecutionFailure::Executor);
        }
    };
    ToolExecutionError::new(authoritative_error(failure))
}

fn batch_plan_error(error: BatchValidationError) -> ToolExecutionError {
    ToolExecutionError::new(authoritative_error(error.into()))
}

fn advanced_query_error(error: AdvancedQueryError) -> ToolExecutionError {
    ToolExecutionError::new(authoritative_error(error.into()))
}

fn cost_limit_error(estimated_cost: u64, requested_limit: Option<u64>) -> ToolExecutionError {
    let mut details = vec![(
        DetailKey::parse("estimated_cost").expect("static detail key is valid"),
        PublicValue::Unsigned(estimated_cost),
    )];
    if let Some(limit) = requested_limit {
        details.push((
            DetailKey::parse("cost_limit").expect("static detail key is valid"),
            PublicValue::Unsigned(limit),
        ));
    }
    ToolExecutionError::new(
        public_error_with_details(MappedDomainFailure::cost_limit("cost_limit"), details)
            .expect("authoritative cost-limit details satisfy public bounds"),
    )
}

/// Builds the client-correctable error for malformed tool arguments.
///
/// Argument decoding failures are caller errors, not internal failures, so they
/// are reported as invalid arguments with a stable correct-field action rather
/// than collapsed into an opaque internal error.
fn invalid_input() -> ToolExecutionError {
    ToolExecutionError::new(authoritative_error(MappedDomainFailure::invalid_argument(
        "arguments",
    )))
}

/// Builds the pre-execution error for a schema-valid field this slice does not
/// serve, naming the offending field so a client can correct the request
/// instead of seeing a generic arguments-level rejection.
fn unsupported_field(field: &'static str) -> ToolExecutionError {
    ToolExecutionError::new(authoritative_error(
        MappedDomainFailure::unsupported_capability(field),
    ))
}
fn normalize_repository_index(
    input: RepoIndexInput,
    unsupported: &PublicError,
    invalid_arguments: &PublicError,
) -> Result<RepositoryIndexPortRequest, ToolExecutionError> {
    if input.repository_id.is_some()
        || input.scope.is_some()
        || input
            .requested_tiers
            .as_ref()
            .is_some_and(|tiers| !tiers.is_empty())
        || input
            .configuration_patch
            .as_ref()
            .is_some_and(|patch| !patch.is_empty())
    {
        return Err(ToolExecutionError::new(unsupported.clone()));
    }
    let root = input
        .root
        .ok_or_else(|| internal(ToolExecutionFailure::Executor))?;
    if root.contains('\0') {
        return Err(ToolExecutionError::new(invalid_arguments.clone()));
    }
    Ok(RepositoryIndexPortRequest {
        root,
        mode: input.mode.unwrap_or(IndexMode::Auto),
        wait_ms: input.wait_ms,
        detached: input.detached.unwrap_or(true),
    })
}

fn normalize_code_locate(
    input: CodeLocateInput,
    unsupported: &PublicError,
    invalid_arguments: &PublicError,
) -> Result<CodeLocatePortRequest, ToolExecutionError> {
    let repository = repository_id(input.repository, unsupported)?;
    if input.related_to.is_some() || input.min_confidence.is_some() {
        return Err(ToolExecutionError::new(unsupported.clone()));
    }
    let mode = locate_mode(input.search_modes.as_ref(), unsupported)?;
    let languages = canonical_locate_languages(input.languages, invalid_arguments)?;
    let path_prefixes =
        canonical_locate_path_prefixes(input.scope, unsupported, invalid_arguments)?;
    let maximum_results = input
        .max_results
        .into_iter()
        .chain(input.budget.as_ref().and_then(|budget| budget.max_results))
        .min()
        .unwrap_or(DEFAULT_LOCATE_RESULTS);
    Ok(CodeLocatePortRequest {
        repository,
        generation: client_generation(input.generation),
        query: input.query,
        mode,
        languages,
        path_prefixes,
        kinds: input.kinds.map(|kinds| {
            kinds
                .into_iter()
                .flat_map(raw_entity_kinds)
                .map(|kind| (*kind).to_owned())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        }),
        maximum_results: u32::from(maximum_results),
        page_offset: 0,
    })
}

fn canonical_locate_path_prefixes(
    scope: Option<ScopeSelector>,
    unsupported: &PublicError,
    invalid_arguments: &PublicError,
) -> Result<Vec<String>, ToolExecutionError> {
    let Some(scope) = scope else {
        return Ok(Vec::new());
    };
    let ScopeSelector::Paths(scope) = scope else {
        return Err(ToolExecutionError::new(unsupported.clone()));
    };
    if scope.paths.is_empty()
        || scope.paths.len() > 256
        || scope
            .paths
            .iter()
            .any(|path| !safe_repository_relative_path(path))
    {
        return Err(ToolExecutionError::new(invalid_arguments.clone()));
    }
    Ok(scope.paths.into_iter().collect())
}

fn canonical_locate_languages(
    languages: Option<BTreeSet<String>>,
    invalid_arguments: &PublicError,
) -> Result<Vec<String>, ToolExecutionError> {
    let Some(languages) = languages else {
        return Ok(Vec::new());
    };
    if languages.len() > MAX_LOCATE_LANGUAGES
        || languages.iter().any(|language| {
            language.is_empty()
                || language.len() > MAX_LOCATE_LANGUAGE_BYTES
                || !language.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+' | b'#')
                })
        })
    {
        return Err(ToolExecutionError::new(invalid_arguments.clone()));
    }
    Ok(languages
        .into_iter()
        .map(|language| language.to_ascii_lowercase())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect())
}

fn normalize_symbol_explain(
    input: SymbolExplainInput,
    unsupported: &PublicError,
) -> Result<SymbolExplainPortRequest, ToolExecutionError> {
    let repository = repository_id(input.repository, unsupported)?;
    let sections = input
        .sections
        .unwrap_or_default()
        .into_iter()
        .map(contract_enum_label)
        .collect::<Result<Vec<_>, ToolExecutionError>>()?;
    let include_provenance = input.include_provenance.unwrap_or(ProvenanceLevel::Compact);
    Ok(SymbolExplainPortRequest {
        repository,
        generation: client_generation(input.generation),
        symbols: input.symbol_ids.into_iter().collect(),
        sections,
        relation_sample_limit: input.relation_sample_limit,
        source_preview_lines: input.source_preview_lines,
        include_provenance,
    })
}

const fn provenance_ceiling(
    requested: ProvenanceLevel,
    ceiling: ProvenanceLevel,
) -> ProvenanceLevel {
    match (requested, ceiling) {
        (ProvenanceLevel::None, _) | (_, ProvenanceLevel::None) => ProvenanceLevel::None,
        (ProvenanceLevel::Compact, _) | (_, ProvenanceLevel::Compact) => ProvenanceLevel::Compact,
        (ProvenanceLevel::Full, ProvenanceLevel::Full) => ProvenanceLevel::Full,
    }
}

fn normalize_source_read(
    input: SourceReadInput,
    unsupported: &PublicError,
    invalid_arguments: &PublicError,
) -> Result<SourceReadPortRequest, ToolExecutionError> {
    let repository = repository_id(input.repository, unsupported)?;
    let encoding = input
        .encoding
        .unwrap_or(SourceEncodingRequest::Utf8LosslessWhenValid);
    let context_lines_before = input.context_lines_before.unwrap_or(0);
    let context_lines_after = input.context_lines_after.unwrap_or(0);
    let include_line_numbers = input.include_line_numbers.unwrap_or(matches!(
        encoding,
        SourceEncodingRequest::Utf8LosslessWhenValid
    ));
    if matches!(encoding, SourceEncodingRequest::BytesBase64)
        && (context_lines_before != 0 || context_lines_after != 0 || include_line_numbers)
    {
        return Err(ToolExecutionError::new(unsupported.clone()));
    }

    let mut generation = client_generation(input.generation);
    let explicit_generation = match generation {
        client::GenerationSelector::Active => None,
        client::GenerationSelector::Generation(generation) => Some(generation),
    };
    let mut reference_generation = None;
    let mut references = Vec::new();
    let mut reference_selector_indexes = Vec::new();
    let mut symbol_selectors = Vec::new();
    references
        .try_reserve_exact(input.references.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    reference_selector_indexes
        .try_reserve_exact(input.references.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    symbol_selectors
        .try_reserve_exact(input.references.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    let selector_count = input.references.len();
    for (selector_index, selector) in input.references.into_iter().enumerate() {
        match selector {
            SourceReadSelector::Reference(reference) => {
                let source = reference.source_ref;
                if source.repository() != repository
                    || explicit_generation
                        .is_some_and(|generation| source.generation() != generation)
                    || reference_generation
                        .is_some_and(|generation| source.generation() != generation)
                {
                    return Err(ToolExecutionError::new(invalid_arguments.clone()));
                }
                reference_generation = Some(source.generation());
                let span = source.span();
                let lines = source
                    .line_hint()
                    .map(|lines| lines.start_line()..=lines.end_line());
                let reference = client::SourceReference::new(
                    source.repository(),
                    source.generation(),
                    span.file(),
                    span.start_byte()..span.end_byte(),
                    source.content_hash(),
                    lines,
                )
                .map_err(|_| internal(ToolExecutionFailure::Executor))?;
                if references.contains(&reference) {
                    return Err(ToolExecutionError::new(invalid_arguments.clone()));
                }
                reference_selector_indexes.push(selector_index);
                references.push(reference);
            }
            SourceReadSelector::Symbol(selector) => {
                if symbol_selectors
                    .iter()
                    .any(|(_, symbol)| *symbol == selector.symbol_id)
                {
                    return Err(ToolExecutionError::new(invalid_arguments.clone()));
                }
                symbol_selectors.push((selector_index, selector.symbol_id));
            }
            SourceReadSelector::FileRange(_) => {
                return Err(ToolExecutionError::new(unsupported.clone()));
            }
        }
    }
    if explicit_generation.is_none()
        && let Some(reference_generation) = reference_generation
    {
        generation = client::GenerationSelector::Generation(reference_generation);
    }
    Ok(SourceReadPortRequest {
        repository,
        generation,
        references,
        reference_selector_indexes,
        symbol_selectors,
        selector_count,
        context_lines_before,
        context_lines_after,
        merge_overlaps: input.merge_overlaps.unwrap_or(false),
        include_line_numbers,
        encoding,
    })
}

async fn resolve_source_read_symbols<P>(
    port: &Arc<P>,
    mut request: SourceReadPortRequest,
    options: client::RequestOptions,
    cancellation: RequestCancellation,
    invalid_arguments: &PublicError,
) -> Result<SourceReadPortRequest, ToolExecutionError>
where
    P: FirstSliceClientPort,
{
    if request.symbol_selectors.is_empty() {
        return Ok(request);
    }

    let mut resolved = vec![None; request.selector_count];
    for (selector_index, reference) in request
        .reference_selector_indexes
        .iter()
        .copied()
        .zip(request.references.drain(..))
    {
        resolved[selector_index] = Some(reference);
    }

    for selectors in request.symbol_selectors.chunks(16) {
        let symbols = selectors
            .iter()
            .map(|(_, symbol)| *symbol)
            .collect::<Vec<_>>();
        let explain_request = SymbolExplainPortRequest {
            repository: request.repository,
            generation: request.generation,
            symbols,
            sections: Vec::new(),
            relation_sample_limit: Some(0),
            source_preview_lines: Some(0),
            include_provenance: ProvenanceLevel::None,
        };
        let response = await_port(
            port.symbol_explain(explain_request.clone(), options, cancellation.clone()),
            cancellation.clone(),
        )
        .await?;
        validate_query_context(
            &response.result.context,
            explain_request.repository,
            explain_request.generation,
        )?;
        let resolved_every_selector = response.result.unresolved_symbols.is_empty()
            && response.result.symbols.len() == selectors.len();
        // Symbol explanation can exhaust optional relation or section work after
        // returning every mandatory definition. Source reads depend only on those
        // exact definitions, so truncation is fatal only when correlation is incomplete.
        if response.result.truncated && !resolved_every_selector {
            return Err(ToolExecutionError::new(authoritative_error(
                MappedDomainFailure::budget_exceeded(),
            )));
        }
        if !resolved_every_selector {
            return Err(ToolExecutionError::new(invalid_arguments.clone()));
        }
        let resolved_generation = response.result.context.generation;
        request.generation = client::GenerationSelector::Generation(resolved_generation);
        for ((selector_index, requested_symbol), explanation) in
            selectors.iter().zip(response.result.symbols)
        {
            if explanation.symbol != *requested_symbol
                || explanation.definition.repository() != request.repository
                || explanation.definition.generation() != resolved_generation
                || resolved[*selector_index].is_some()
            {
                return Err(internal(ToolExecutionFailure::InvalidResponse));
            }
            resolved[*selector_index] = Some(explanation.definition);
        }
    }

    request.references = resolved
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
    if request
        .references
        .iter()
        .enumerate()
        .any(|(index, reference)| request.references[..index].contains(reference))
    {
        return Err(ToolExecutionError::new(invalid_arguments.clone()));
    }
    request.reference_selector_indexes.clear();
    request.symbol_selectors.clear();
    Ok(request)
}

fn repository_id(
    selector: RepositorySelector,
    unsupported: &PublicError,
) -> Result<RepositoryId, ToolExecutionError> {
    match selector {
        RepositorySelector::ById(selector) => Ok(selector.repository_id),
        RepositorySelector::ByAlias(_) => Err(ToolExecutionError::new(unsupported.clone())),
    }
}

fn client_generation(selector: Option<GenerationSelector>) -> client::GenerationSelector {
    match selector {
        None | Some(GenerationSelector::Active(ActiveGeneration::Active)) => {
            client::GenerationSelector::Active
        }
        Some(GenerationSelector::Explicit(generation)) => {
            client::GenerationSelector::Generation(generation)
        }
    }
}

fn client_generation_ref(selector: &GenerationSelector) -> client::GenerationSelector {
    match selector {
        GenerationSelector::Active(ActiveGeneration::Active) => client::GenerationSelector::Active,
        GenerationSelector::Explicit(generation) => {
            client::GenerationSelector::Generation(*generation)
        }
    }
}

fn locate_mode(
    modes: Option<&BTreeSet<SearchMode>>,
    unsupported: &PublicError,
) -> Result<LocateMode, ToolExecutionError> {
    match modes {
        None => Ok(LocateMode::Text),
        Some(modes) if modes.is_empty() => Ok(LocateMode::Text),
        Some(modes) if modes.len() == 1 && modes.contains(&SearchMode::Exact) => {
            Ok(LocateMode::Exact)
        }
        Some(modes) if modes.len() == 1 && modes.contains(&SearchMode::Lexical) => {
            Ok(LocateMode::Text)
        }
        Some(modes) if modes.len() == 1 && modes.contains(&SearchMode::Path) => {
            Ok(LocateMode::Prefix)
        }
        Some(_) => Err(ToolExecutionError::new(unsupported.clone())),
    }
}

fn map_repository_index(
    mut response: RepositoryIndexPortResponse,
    expected_mode: IndexMode,
) -> Result<RepoIndexSuccess, ToolExecutionError> {
    if response.accepted_plan.scope != IndexPlanScope::Repository
        || response
            .result
            .indexed_files
            .checked_sub(response.result.extracted_files)
            .is_none_or(|physical| {
                physical > response.result.discovered_inputs
                    || (physical == 0 && response.result.extracted_files != 0)
            })
        || !matches!(
            (expected_mode, response.accepted_plan.mode),
            (IndexMode::Auto, IndexMode::Structural | IndexMode::Deep)
                | (IndexMode::Structural, IndexMode::Structural)
                | (IndexMode::Deep, IndexMode::Deep)
                | (IndexMode::Rebuild, IndexMode::Rebuild)
        )
        || response.accepted_plan.parent_generation.0 != response.result.parent_generation
        || response.result.published_generation.is_some()
            != (response.result.state == client::OperationState::Succeeded)
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    response.accepted_plan.providers.sort();
    if response
        .accepted_plan
        .providers
        .iter()
        .any(|provider| !safe_label(provider, 128))
        || has_adjacent_duplicates(&response.accepted_plan.providers)
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    response.diagnostics.sort_by(|left, right| {
        left.code
            .as_str()
            .cmp(right.code.as_str())
            .then_with(|| left.message.as_str().cmp(right.message.as_str()))
    });
    Ok(RepoIndexSuccess {
        schema_version: OperationSchemaVersion::V1_3,
        data: RepoIndexData {
            repository_id: response.result.repository,
            operation_id: response.result.operation,
            semantic_operation_id: response.result.semantic_operation,
            accepted_plan: response.accepted_plan,
            state: operation_state(response.result.state),
            published_generation: RequiredNullable(response.result.published_generation),
            diagnostics: response.diagnostics,
        },
    })
}

fn map_operation_status(
    response: RepositoryOperationStatus,
    expected_operation: OperationId,
) -> Result<OperationStatusSuccess, ToolExecutionError> {
    let operation = response.operation;
    let kind = repository_operation_kind(operation.kind)?;
    let valid_publication = match operation.kind {
        client::OperationKind::RepositoryIndex => {
            response.published_generation.is_some()
                == (operation.state == client::OperationState::Succeeded)
        }
        client::OperationKind::Recovery => response.published_generation.is_none(),
        client::OperationKind::ControlProbe => false,
    };
    if operation.operation != expected_operation || !valid_publication {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    if let Some(planning) = response.planning.as_ref() {
        if operation.kind != client::OperationKind::RepositoryIndex
            || operation.state == client::OperationState::Queued
        {
            return Err(internal(ToolExecutionFailure::InvalidResponse));
        }
        if let Some(evidence) = response.evidence.as_ref()
            && (planning.build_strategy != evidence.build_strategy
                || planning.fallback_reason != evidence.fallback_reason
                || evidence.invalidated_units > planning.estimated_analysis_units
                || evidence.rebuilt_files > planning.estimated_files
                || evidence.rebuilt_facts > planning.estimated_facts
                || evidence.newly_written_bytes > planning.estimated_durable_bytes)
        {
            return Err(internal(ToolExecutionFailure::InvalidResponse));
        }
    }
    let error = operation_status_error(&operation)?
        .as_ref()
        .map(McpPublicError::try_from)
        .transpose()
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
    let total_units = (operation.total_units != 0).then_some(u64::from(operation.total_units));
    Ok(OperationStatusSuccess {
        schema_version: OperationStatusSchemaVersion::V1_6,
        data: OperationStatusData {
            operation: CurrentOperationDetail {
                kind: kind.to_owned(),
                state: operation_state(operation.state),
                stage: operation_stage(operation.stage).to_owned(),
                progress: OperationProgress {
                    completed_units: u64::from(operation.completed_units),
                    total_units: RequiredNullable(total_units),
                },
                revision: operation.revision,
                started_at: format_unix_millis(response.started_unix_ms)?,
                deadline_unix_ms: RequiredNullable(operation.deadline_unix_ms),
                resources: OperationResources {
                    peak_rss_bytes: response.peak_rss_bytes,
                    written_bytes: response.written_bytes,
                    files_examined: response.files_examined,
                    bytes_examined: Some(response.bytes_examined),
                    referenced_bytes: response
                        .evidence
                        .as_ref()
                        .map_or(0, |evidence| evidence.referenced_bytes),
                    newly_written_bytes: response
                        .evidence
                        .as_ref()
                        .map_or(0, |evidence| evidence.newly_written_bytes),
                    reserved_memory_bytes: response
                        .evidence
                        .as_ref()
                        .map_or(0, |evidence| evidence.reserved_memory_bytes),
                    owned_memory_bytes: response
                        .evidence
                        .as_ref()
                        .map_or(0, |evidence| evidence.owned_memory_bytes),
                    retained_durable_bytes: response
                        .evidence
                        .as_ref()
                        .map_or(0, |evidence| evidence.retained_durable_bytes),
                },
            },
            published_generation: RequiredNullable(response.published_generation),
            semantic_operation_id: response.semantic_operation,
            index_stage: (operation.kind == client::OperationKind::RepositoryIndex)
                .then_some(response.index_stage),
            planning: response.planning.map(map_operation_planning).transpose()?,
            incremental: response
                .evidence
                .map(map_operation_incremental_evidence)
                .transpose()?,
            error: RequiredNullable(error),
            retry_after_ms: RequiredNullable(response.retry_after_ms),
        },
    })
}

fn map_operation_planning(
    planning: client::RepositoryOperationPlanning,
) -> Result<OperationPlanning, ToolExecutionError> {
    let sample_count = u64::try_from(planning.dependency_keys.samples.len())
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
    if planning.dependency_keys.samples.len() > 32
        || sample_count > planning.dependency_keys.total
        || planning.dependency_keys.complete != (sample_count == planning.dependency_keys.total)
        || !planning
            .dependency_keys
            .samples
            .windows(2)
            .all(|pair| pair[0] < pair[1])
        || (planning.build_strategy
            == client::RepositoryBuildStrategy::ConservativeRepositoryRebuild)
            != planning.fallback_reason.is_some()
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    Ok(OperationPlanning {
        build_strategy: map_operation_build_strategy(planning.build_strategy),
        fallback_reason: RequiredNullable(
            planning.fallback_reason.map(map_operation_fallback_reason),
        ),
        estimated_analysis_units: planning.estimated_analysis_units,
        estimated_files: planning.estimated_files,
        estimated_facts: planning.estimated_facts,
        estimated_cost_units: planning.estimated_cost_units,
        estimated_durable_bytes: planning.estimated_durable_bytes,
        dependency_keys: OperationPlanningDependencyKeys {
            total: planning.dependency_keys.total,
            samples: planning
                .dependency_keys
                .samples
                .into_iter()
                .map(|key| match key {
                    client::RepositoryPlanningDependencyKey::FileContent(id) => {
                        OperationPlanningDependencyKey::FileContent(id)
                    }
                    client::RepositoryPlanningDependencyKey::FilePath(id) => {
                        OperationPlanningDependencyKey::FilePath(id)
                    }
                    client::RepositoryPlanningDependencyKey::FileParserRoute(id) => {
                        OperationPlanningDependencyKey::FileParserRoute(id)
                    }
                    client::RepositoryPlanningDependencyKey::PublicSurface(id) => {
                        OperationPlanningDependencyKey::PublicSurface(id)
                    }
                    client::RepositoryPlanningDependencyKey::BodySummary(id) => {
                        OperationPlanningDependencyKey::BodySummary(id)
                    }
                    client::RepositoryPlanningDependencyKey::ImportSet(id) => {
                        OperationPlanningDependencyKey::ImportSet(id)
                    }
                    client::RepositoryPlanningDependencyKey::BuildTarget(id) => {
                        OperationPlanningDependencyKey::BuildTarget(id)
                    }
                    client::RepositoryPlanningDependencyKey::CompilerOptions(id) => {
                        OperationPlanningDependencyKey::CompilerOptions(id)
                    }
                    client::RepositoryPlanningDependencyKey::DependencyVersion(id) => {
                        OperationPlanningDependencyKey::DependencyVersion(id)
                    }
                    client::RepositoryPlanningDependencyKey::GrammarVersion(id) => {
                        OperationPlanningDependencyKey::GrammarVersion(id)
                    }
                    client::RepositoryPlanningDependencyKey::AdapterVersion(id) => {
                        OperationPlanningDependencyKey::AdapterVersion(id)
                    }
                    client::RepositoryPlanningDependencyKey::ResolverVersion => {
                        OperationPlanningDependencyKey::ResolverVersion
                    }
                    client::RepositoryPlanningDependencyKey::ConfigurationRevision => {
                        OperationPlanningDependencyKey::ConfigurationRevision
                    }
                    client::RepositoryPlanningDependencyKey::SearchRevision => {
                        OperationPlanningDependencyKey::SearchRevision
                    }
                    client::RepositoryPlanningDependencyKey::DerivedPlan(id) => {
                        OperationPlanningDependencyKey::DerivedPlan(id)
                    }
                })
                .collect(),
            complete: planning.dependency_keys.complete,
        },
    })
}

const fn map_operation_build_strategy(
    strategy: client::RepositoryBuildStrategy,
) -> OperationBuildStrategy {
    match strategy {
        client::RepositoryBuildStrategy::Initial => OperationBuildStrategy::Initial,
        client::RepositoryBuildStrategy::DependencyDirected => {
            OperationBuildStrategy::DependencyDirected
        }
        client::RepositoryBuildStrategy::ConservativeRepositoryRebuild => {
            OperationBuildStrategy::ConservativeRepositoryRebuild
        }
        client::RepositoryBuildStrategy::RetainedGeneration => {
            OperationBuildStrategy::RetainedGeneration
        }
        client::RepositoryBuildStrategy::CleanRebuild => OperationBuildStrategy::CleanRebuild,
    }
}

const fn map_operation_fallback_reason(
    reason: client::RepositoryFallbackReason,
) -> OperationFallbackReason {
    match reason {
        client::RepositoryFallbackReason::MissingDependencyDeclaration => {
            OperationFallbackReason::MissingDependencyDeclaration
        }
        client::RepositoryFallbackReason::ClosureWorkExceeded => {
            OperationFallbackReason::ClosureWorkExceeded
        }
    }
}

fn map_operation_incremental_evidence(
    evidence: client::RepositoryOperationEvidence,
) -> Result<OperationIncrementalEvidence, ToolExecutionError> {
    let fact_work = evidence
        .fact_work
        .as_ref()
        .map(|fact_work| map_operation_fact_work(&evidence, fact_work))
        .transpose()?;
    Ok(OperationIncrementalEvidence {
        build_strategy: map_operation_build_strategy(evidence.build_strategy),
        fallback_reason: RequiredNullable(
            evidence.fallback_reason.map(map_operation_fallback_reason),
        ),
        invalidated_units: evidence.invalidated_units,
        changed_inputs: evidence.changed_inputs,
        changed_files: evidence.changed_files,
        reused_files: evidence.reused_files,
        rebuilt_files: evidence.rebuilt_files,
        reused_facts: evidence.reused_facts,
        rebuilt_facts: evidence.rebuilt_facts,
        invalidation_trace: evidence
            .invalidation_trace_json
            .as_deref()
            .map(|trace| {
                serde_json::from_slice::<OperationInvalidationTrace>(trace)
                    .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
            })
            .transpose()?,
        fact_work,
    })
}

fn map_operation_fact_work(
    evidence: &client::RepositoryOperationEvidence,
    fact_work: &client::RepositoryIncrementalFactWorkEvidence,
) -> Result<OperationIncrementalFactWorkEvidence, ToolExecutionError> {
    validate_operation_fact_work_collection(
        fact_work.planned.groups.len(),
        fact_work.planned.total_groups,
        fact_work.planned.complete,
    )?;
    validate_operation_fact_work_collection(
        fact_work.normalized.groups.len(),
        fact_work.normalized.total_groups,
        fact_work.normalized.complete,
    )?;
    if !fact_work.planned.groups.windows(2).all(|pair| {
        operation_planned_fact_work_key(&pair[0]) < operation_planned_fact_work_key(&pair[1])
    }) || !fact_work.normalized.groups.windows(2).all(|pair| {
        operation_normalized_fact_work_key(&pair[0]) < operation_normalized_fact_work_key(&pair[1])
    }) {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }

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
        .collect::<BTreeSet<_>>();
    if provider_passes.len() > 16
        || provider_passes
            .iter()
            .any(|provider| !valid_operation_fact_work_provider(provider))
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }

    let mut retained_reused_facts = 0_u64;
    let mut retained_rebuilt_facts = 0_u64;
    for group in &fact_work.planned.groups {
        validate_operation_fact_work_cause(group.disposition, group.cause, false)?;
        validate_operation_affected_ids(
            group.affected_files.total,
            &group.affected_files.samples,
            group.affected_files.complete,
        )?;
        validate_operation_affected_ids(
            group.affected_analysis_units.total,
            &group.affected_analysis_units.samples,
            group.affected_analysis_units.complete,
        )?;
    }
    for group in &fact_work.normalized.groups {
        validate_operation_fact_work_cause(group.disposition, group.cause, true)?;
        validate_operation_affected_ids(
            group.affected_files.total,
            &group.affected_files.samples,
            group.affected_files.complete,
        )?;
        validate_operation_affected_ids(
            group.affected_analysis_units.total,
            &group.affected_analysis_units.samples,
            group.affected_analysis_units.complete,
        )?;
        if group.fact_count == 0 {
            return Err(internal(ToolExecutionFailure::InvalidResponse));
        }
        let total = match group.disposition {
            client::RepositoryFactWorkDisposition::Rebuild => &mut retained_rebuilt_facts,
            client::RepositoryFactWorkDisposition::Reuse => &mut retained_reused_facts,
        };
        *total = total
            .checked_add(group.fact_count)
            .ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
    }
    if fact_work.normalized.complete {
        if retained_reused_facts != evidence.reused_facts
            || retained_rebuilt_facts != evidence.rebuilt_facts
        {
            return Err(internal(ToolExecutionFailure::InvalidResponse));
        }
    } else if retained_reused_facts > evidence.reused_facts
        || retained_rebuilt_facts > evidence.rebuilt_facts
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    validate_operation_fact_work_strategy(evidence, fact_work)?;

    Ok(OperationIncrementalFactWorkEvidence {
        planned: OperationPlannedFactWorkCollection {
            groups: fact_work
                .planned
                .groups
                .iter()
                .map(map_operation_planned_fact_work_group)
                .collect(),
            total_groups: fact_work.planned.total_groups,
            complete: fact_work.planned.complete,
        },
        normalized: OperationNormalizedFactWorkCollection {
            groups: fact_work
                .normalized
                .groups
                .iter()
                .map(map_operation_normalized_fact_work_group)
                .collect(),
            total_groups: fact_work.normalized.total_groups,
            complete: fact_work.normalized.complete,
        },
    })
}

fn validate_operation_fact_work_collection(
    retained_groups: usize,
    total_groups: u64,
    complete: bool,
) -> Result<(), ToolExecutionError> {
    let retained_groups = u64::try_from(retained_groups)
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
    if retained_groups > 32
        || retained_groups > total_groups
        || complete != (retained_groups == total_groups)
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    Ok(())
}

fn validate_operation_affected_ids<Id: Ord>(
    total: u64,
    samples: &[Id],
    complete: bool,
) -> Result<(), ToolExecutionError> {
    let sample_count = u64::try_from(samples.len())
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
    if samples.len() > 4
        || !samples.windows(2).all(|pair| pair[0] < pair[1])
        || sample_count > total
        || complete != (sample_count == total)
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    Ok(())
}

fn valid_operation_fact_work_provider(provider: &str) -> bool {
    !provider.is_empty()
        && provider.len() <= 128
        && provider
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+'))
}

fn validate_operation_fact_work_cause(
    disposition: client::RepositoryFactWorkDisposition,
    cause: client::RepositoryFactWorkCause,
    normalized: bool,
) -> Result<(), ToolExecutionError> {
    if matches!(
        (disposition, cause, normalized),
        (
            client::RepositoryFactWorkDisposition::Reuse,
            client::RepositoryFactWorkCause::CompleteDependencyMatch,
            _
        ) | (
            client::RepositoryFactWorkDisposition::Rebuild,
            client::RepositoryFactWorkCause::InitialGeneration
                | client::RepositoryFactWorkCause::DependencyClosure
                | client::RepositoryFactWorkCause::ConservativeFallback,
            false
        ) | (
            client::RepositoryFactWorkDisposition::Rebuild,
            client::RepositoryFactWorkCause::GenerationBoundLowering
                | client::RepositoryFactWorkCause::Resolution,
            true
        ) | (
            client::RepositoryFactWorkDisposition::Rebuild,
            client::RepositoryFactWorkCause::UserRequestedCleanRebuild,
            false
        )
    ) {
        Ok(())
    } else {
        Err(internal(ToolExecutionFailure::InvalidResponse))
    }
}

fn validate_operation_fact_work_strategy(
    evidence: &client::RepositoryOperationEvidence,
    fact_work: &client::RepositoryIncrementalFactWorkEvidence,
) -> Result<(), ToolExecutionError> {
    let planned = &fact_work.planned.groups;
    let normalized = &fact_work.normalized.groups;
    let valid = match evidence.build_strategy {
        client::RepositoryBuildStrategy::Initial => {
            evidence.fallback_reason.is_none()
                && evidence.reused_facts == 0
                && planned.iter().all(|group| {
                    group.disposition == client::RepositoryFactWorkDisposition::Rebuild
                        && group.cause == client::RepositoryFactWorkCause::InitialGeneration
                })
                && normalized.iter().all(|group| {
                    group.disposition == client::RepositoryFactWorkDisposition::Rebuild
                })
        }
        client::RepositoryBuildStrategy::DependencyDirected => {
            evidence.fallback_reason.is_none()
                && planned.iter().all(|group| {
                    group.disposition != client::RepositoryFactWorkDisposition::Rebuild
                        || group.cause == client::RepositoryFactWorkCause::DependencyClosure
                })
        }
        client::RepositoryBuildStrategy::ConservativeRepositoryRebuild => {
            evidence.fallback_reason.is_some()
                && evidence.reused_facts == 0
                && planned.iter().all(|group| {
                    group.disposition == client::RepositoryFactWorkDisposition::Rebuild
                        && group.cause == client::RepositoryFactWorkCause::ConservativeFallback
                })
                && normalized.iter().all(|group| {
                    group.disposition == client::RepositoryFactWorkDisposition::Rebuild
                })
        }
        client::RepositoryBuildStrategy::CleanRebuild => {
            evidence.fallback_reason.is_none()
                && evidence.reused_files == 0
                && evidence.reused_facts == 0
                && planned.iter().all(|group| {
                    group.disposition == client::RepositoryFactWorkDisposition::Rebuild
                        && group.cause == client::RepositoryFactWorkCause::UserRequestedCleanRebuild
                })
                && normalized.iter().all(|group| {
                    group.disposition == client::RepositoryFactWorkDisposition::Rebuild
                })
        }
        client::RepositoryBuildStrategy::RetainedGeneration => false,
    };
    if valid {
        Ok(())
    } else {
        Err(internal(ToolExecutionFailure::InvalidResponse))
    }
}

fn operation_planned_fact_work_key(
    group: &client::RepositoryPlannedFactWorkGroup,
) -> (
    client::RepositoryFactWorkDisposition,
    client::RepositoryPlannedFactDomain,
    &str,
    client::RepositoryFactWorkCause,
) {
    (
        group.disposition,
        group.domain,
        group.provider_pass.as_str(),
        group.cause,
    )
}

fn operation_normalized_fact_work_key(
    group: &client::RepositoryNormalizedFactWorkGroup,
) -> (
    client::RepositoryFactWorkDisposition,
    client::RepositoryNormalizedFactDomain,
    &str,
    client::RepositoryFactWorkCause,
) {
    (
        group.disposition,
        group.domain,
        group.provider_pass.as_str(),
        group.cause,
    )
}

fn map_operation_planned_fact_work_group(
    group: &client::RepositoryPlannedFactWorkGroup,
) -> OperationPlannedFactWorkGroup {
    OperationPlannedFactWorkGroup {
        disposition: operation_fact_work_disposition(group.disposition),
        domain: operation_planned_fact_domain(group.domain),
        provider_pass: group.provider_pass.clone(),
        cause: operation_fact_work_cause(group.cause),
        affected_files: OperationAffectedFileIds {
            total: group.affected_files.total,
            samples: group.affected_files.samples.clone(),
            complete: group.affected_files.complete,
        },
        affected_analysis_units: OperationAffectedAnalysisUnitIds {
            total: group.affected_analysis_units.total,
            samples: group.affected_analysis_units.samples.clone(),
            complete: group.affected_analysis_units.complete,
        },
    }
}

fn map_operation_normalized_fact_work_group(
    group: &client::RepositoryNormalizedFactWorkGroup,
) -> OperationNormalizedFactWorkGroup {
    OperationNormalizedFactWorkGroup {
        disposition: operation_fact_work_disposition(group.disposition),
        domain: operation_normalized_fact_domain(group.domain),
        provider_pass: group.provider_pass.clone(),
        cause: operation_fact_work_cause(group.cause),
        fact_count: group.fact_count,
        affected_files: OperationAffectedFileIds {
            total: group.affected_files.total,
            samples: group.affected_files.samples.clone(),
            complete: group.affected_files.complete,
        },
        affected_analysis_units: OperationAffectedAnalysisUnitIds {
            total: group.affected_analysis_units.total,
            samples: group.affected_analysis_units.samples.clone(),
            complete: group.affected_analysis_units.complete,
        },
    }
}

const fn operation_fact_work_disposition(
    disposition: client::RepositoryFactWorkDisposition,
) -> OperationFactWorkDisposition {
    match disposition {
        client::RepositoryFactWorkDisposition::Rebuild => OperationFactWorkDisposition::Rebuild,
        client::RepositoryFactWorkDisposition::Reuse => OperationFactWorkDisposition::Reuse,
    }
}

const fn operation_fact_work_cause(
    cause: client::RepositoryFactWorkCause,
) -> OperationFactWorkCause {
    match cause {
        client::RepositoryFactWorkCause::InitialGeneration => {
            OperationFactWorkCause::InitialGeneration
        }
        client::RepositoryFactWorkCause::DependencyClosure => {
            OperationFactWorkCause::DependencyClosure
        }
        client::RepositoryFactWorkCause::CompleteDependencyMatch => {
            OperationFactWorkCause::CompleteDependencyMatch
        }
        client::RepositoryFactWorkCause::ConservativeFallback => {
            OperationFactWorkCause::ConservativeFallback
        }
        client::RepositoryFactWorkCause::GenerationBoundLowering => {
            OperationFactWorkCause::GenerationBoundLowering
        }
        client::RepositoryFactWorkCause::Resolution => OperationFactWorkCause::Resolution,
        client::RepositoryFactWorkCause::UserRequestedCleanRebuild => {
            OperationFactWorkCause::UserRequestedCleanRebuild
        }
    }
}

const fn operation_planned_fact_domain(
    domain: client::RepositoryPlannedFactDomain,
) -> OperationPlannedFactDomain {
    match domain {
        client::RepositoryPlannedFactDomain::Syntax => OperationPlannedFactDomain::Syntax,
        client::RepositoryPlannedFactDomain::PublicSurface => {
            OperationPlannedFactDomain::PublicSurface
        }
        client::RepositoryPlannedFactDomain::Body => OperationPlannedFactDomain::Body,
        client::RepositoryPlannedFactDomain::Resolution => OperationPlannedFactDomain::Resolution,
        client::RepositoryPlannedFactDomain::Search => OperationPlannedFactDomain::Search,
        client::RepositoryPlannedFactDomain::DerivedGraph => {
            OperationPlannedFactDomain::DerivedGraph
        }
        client::RepositoryPlannedFactDomain::Tests => OperationPlannedFactDomain::Tests,
        client::RepositoryPlannedFactDomain::Services => OperationPlannedFactDomain::Services,
        client::RepositoryPlannedFactDomain::History => OperationPlannedFactDomain::History,
    }
}

const fn operation_normalized_fact_domain(
    domain: client::RepositoryNormalizedFactDomain,
) -> OperationNormalizedFactDomain {
    match domain {
        client::RepositoryNormalizedFactDomain::Files => OperationNormalizedFactDomain::Files,
        client::RepositoryNormalizedFactDomain::Entities => OperationNormalizedFactDomain::Entities,
        client::RepositoryNormalizedFactDomain::Occurrences => {
            OperationNormalizedFactDomain::Occurrences
        }
        client::RepositoryNormalizedFactDomain::Relations => {
            OperationNormalizedFactDomain::Relations
        }
        client::RepositoryNormalizedFactDomain::Provenance => {
            OperationNormalizedFactDomain::Provenance
        }
        client::RepositoryNormalizedFactDomain::SourceMappings => {
            OperationNormalizedFactDomain::SourceMappings
        }
        client::RepositoryNormalizedFactDomain::Diagnostics => {
            OperationNormalizedFactDomain::Diagnostics
        }
        client::RepositoryNormalizedFactDomain::Extensions => {
            OperationNormalizedFactDomain::Extensions
        }
    }
}

fn repository_operation_kind(
    kind: client::OperationKind,
) -> Result<&'static str, ToolExecutionError> {
    match kind {
        client::OperationKind::RepositoryIndex => Ok("repository_index"),
        client::OperationKind::Recovery => Ok("recovery"),
        client::OperationKind::ControlProbe => Err(internal(ToolExecutionFailure::InvalidResponse)),
    }
}

fn operation_status_error(
    operation: &client::OperationStatus,
) -> Result<Option<PublicError>, ToolExecutionError> {
    if operation.state != client::OperationState::Interrupted {
        if operation.recovery_class != client::RecoveryClass::NotApplicable
            || (operation.state == client::OperationState::Failed) != operation.error.is_some()
        {
            return Err(internal(ToolExecutionFailure::InvalidResponse));
        }
        return Ok(operation.error.clone());
    }
    if operation.error.is_some() {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    let (code, message) = match operation.recovery_class {
        client::RecoveryClass::InterruptedByRestart => {
            (ErrorCode::Busy, "operation was interrupted by restart")
        }
        client::RecoveryClass::DeadlineElapsed => (ErrorCode::Busy, "operation deadline elapsed"),
        client::RecoveryClass::LeaseExpired => (ErrorCode::Cancelled, "operation lease expired"),
        client::RecoveryClass::NotApplicable => {
            return Err(internal(ToolExecutionFailure::InvalidResponse));
        }
    };
    PublicError::builder(code, message)
        .retryable()
        .operation(operation.operation)
        .next_action(NextAction::Retry)
        .build()
        .map(Some)
        .map_err(|_| internal(ToolExecutionFailure::Executor))
}

fn map_code_locate(
    mut response: CodeLocatePortResponse,
    request: &CodeLocatePortRequest,
    next_cursor: Option<ContinuationCursor>,
) -> Result<ReadEnvelope<CodeLocateData>, ToolExecutionError> {
    validate_query_context(
        &response.result.context,
        request.repository,
        request.generation,
    )?;
    let returned_end = request
        .page_offset
        .checked_add(
            u64::try_from(response.result.hits.len())
                .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?,
        )
        .ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
    let next_page_offset = response.result.next_page_offset;
    if response.result.hits.len()
        > usize::try_from(request.maximum_results)
            .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?
        || response.result.matched_candidates < returned_end
        || (request.kinds.as_ref().is_some_and(Vec::is_empty)
            && response.result.matched_candidates != 0)
        || (!response.result.truncated && response.result.matched_candidates != returned_end)
        || next_page_offset.is_some_and(|next| {
            !response.result.truncated
                || next != returned_end
                || next >= response.result.matched_candidates
        })
        || next_cursor.is_some() != next_page_offset.is_some()
        || response.query_tokens.len() > 128
        || response
            .query_tokens
            .iter()
            .any(|token| token.is_empty() || token.len() > 256)
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }

    let reason = match request.mode {
        LocateMode::Exact => LocateReason::Identifier,
        LocateMode::Text => LocateReason::Lexical,
        LocateMode::Prefix => LocateReason::Path,
        LocateMode::SafeRegex | LocateMode::Glob => {
            return Err(internal(ToolExecutionFailure::InvalidResponse));
        }
    };
    let mut matches = Vec::new();
    matches
        .try_reserve_exact(response.result.hits.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    let resolved_generation = response.result.context.generation;
    let applicable_indices = response
        .result
        .hits
        .iter()
        .enumerate()
        .filter(|(_, hit)| is_conditional_activity_language(&hit.language))
        .map(|(index, _)| {
            u32::try_from(index).map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let conditional_activity = map_conditional_activity(response.result.conditional_activity)?;
    if conditional_activity
        .iter()
        .map(|assessment| assessment.result_index)
        .ne(applicable_indices)
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    let mut seen_targets = BTreeSet::new();
    let mut has_truncated_signature = false;
    for hit in response.result.hits {
        if hit.identifier.is_empty()
            || request
                .kinds
                .as_ref()
                .is_some_and(|kinds| kinds.binary_search(&hit.kind).is_err())
            || hit.identifier.len() > 1_024
            || !safe_repository_relative_path(&hit.path)
            || !safe_label(&hit.language, 64)
            || !seen_targets.insert((hit.symbol, hit.file))
            || (hit.symbol.is_none() && hit.kind != "file")
            || hit.signature.as_ref().is_some_and(|signature| {
                signature.is_empty()
                    || signature.len() > 4_096
                    || signature.contains('\0')
                    || hit.symbol.is_none()
                    || hit.source.is_none()
            })
            || (hit.signature_truncated && hit.signature.is_none())
            || hit.source.as_ref().is_some_and(|source| {
                source.repository() != request.repository
                    || source.generation() != resolved_generation
                    || source.file() != hit.file
            })
        {
            return Err(internal(ToolExecutionFailure::InvalidResponse));
        }
        has_truncated_signature |= hit.signature_truncated;
        let source_ref = hit.source.as_ref().map(client_source_ref).transpose()?;
        let extracted_from = hit
            .extracted_from
            .as_ref()
            .map(|origin| client_extracted_from(origin, source_ref.as_ref()))
            .transpose()?;
        matches.push(LocatedItem {
            extracted_from,
            symbol_id: hit.symbol,
            file_id: Some(hit.file),
            kind: entity_kind(&hit.kind)?,
            display_name: hit.identifier,
            signature: hit.signature,
            path: hit.path,
            score: u16::try_from(hit.score)
                .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?,
            why: vec![reason],
            source_ref,
            trust: TrustClassification::UntrustedRepositoryData,
        });
    }
    let mode = match request.mode {
        LocateMode::Exact => SearchMode::Exact,
        LocateMode::Text => SearchMode::Lexical,
        LocateMode::Prefix => SearchMode::Path,
        LocateMode::SafeRegex | LocateMode::Glob => {
            return Err(internal(ToolExecutionFailure::InvalidResponse));
        }
    };
    let data = CodeLocateData {
        matches,
        conditional_activity,
        query_interpretation: QueryInterpretation {
            tokens: response.query_tokens,
            modes: BTreeSet::from([mode]),
            semantic_available: false,
        },
        suggested_next: Vec::new(),
        explanation: None,
    };
    data.validate_conditional_activity()
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
    if data
        .conditional_activity
        .iter()
        .any(|assessment| assessment.reason.0 == Some(ConditionalActivityReason::ScanIncomplete))
        && (response.result.execution_completeness.state
            != client::ResultCompletenessState::Truncated
            || next_cursor.is_some()
            || !response
                .result
                .execution_completeness
                .limiting_resources
                .iter()
                .any(|resource| {
                    matches!(
                        resource.kind,
                        client::LimitingResourceKind::Rows
                            | client::LimitingResourceKind::MemoryBytes
                    )
                }))
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    append_conditional_activity_warning(
        &mut response.metadata.warnings,
        &data.conditional_activity,
    )?;
    if has_truncated_signature {
        push_completeness_warning(
            &mut response.metadata.warnings,
            "signature_truncated",
            "one or more returned signatures are truncated",
        )?;
    }
    map_read_envelope(
        response.result.context,
        response.metadata,
        data,
        response.result.execution_completeness,
        next_cursor,
    )
}

fn map_symbol_explain(
    response: SymbolExplainPortResponse,
    request: &SymbolExplainPortRequest,
) -> Result<ReadEnvelope<SymbolExplainData>, ToolExecutionError> {
    validate_query_context(
        &response.result.context,
        request.repository,
        request.generation,
    )?;
    let resolved_generation = response.result.context.generation;
    let requested = request.symbols.iter().copied().collect::<BTreeSet<_>>();
    let mut accounted = BTreeSet::new();
    let mut previous_resolved = None;
    for explanation in &response.result.symbols {
        if !requested.contains(&explanation.symbol)
            || !accounted.insert(explanation.symbol)
            || previous_resolved.is_some_and(|previous| previous >= explanation.symbol)
        {
            return Err(internal(ToolExecutionFailure::InvalidResponse));
        }
        previous_resolved = Some(explanation.symbol);
    }
    let mut previous_unresolved = None;
    for unresolved in &response.result.unresolved_symbols {
        if !requested.contains(unresolved)
            || !accounted.insert(*unresolved)
            || previous_unresolved.is_some_and(|previous| previous >= *unresolved)
        {
            return Err(internal(ToolExecutionFailure::InvalidResponse));
        }
        previous_unresolved = Some(*unresolved);
    }
    if accounted != requested && !response.result.truncated {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }

    let mut symbols = Vec::new();
    symbols
        .try_reserve_exact(response.result.symbols.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    for explanation in response.result.symbols {
        if explanation.display_name.is_empty()
            || explanation.display_name.len() > 1_024
            || explanation.qualified_name.is_empty()
            || explanation.qualified_name.len() > 4_096
            || explanation
                .signature
                .as_ref()
                .is_some_and(|signature| signature.len() > 4_096)
            || explanation
                .source_preview
                .as_ref()
                .is_some_and(|preview| preview.is_empty() || preview.len() > 65_536)
            || !safe_label(&explanation.provider, 128)
            || !safe_label(&explanation.evidence, 128)
            || !safe_label(&explanation.language, 64)
            || explanation.definition.repository() != request.repository
            || explanation.definition.generation() != resolved_generation
        {
            return Err(internal(ToolExecutionFailure::InvalidResponse));
        }
        let confidence = u16::try_from(explanation.confidence)
            .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
        let provenance = if request.include_provenance() {
            vec![ProvenanceSummary {
                provider: explanation.provider,
                evidence: explanation.evidence,
                confidence,
                frontend_version: matches!(request.provenance_level(), ProvenanceLevel::Full)
                    .then_some(explanation.provenance_frontend_version)
                    .flatten(),
                rule: matches!(request.provenance_level(), ProvenanceLevel::Full)
                    .then_some(explanation.provenance_rule)
                    .flatten(),
            }]
        } else {
            Vec::new()
        };
        let relation_samples = explanation
            .relation_samples
            .into_iter()
            .map(|sample| {
                let source_refs = sample
                    .source_refs
                    .iter()
                    .map(client_source_ref)
                    .collect::<Result<Vec<_>, ToolExecutionError>>()?;
                Ok(rootlight_mcp_contract::vertical::SymbolRelationSample {
                    kind: sample.kind,
                    direction: sample.direction,
                    target: sample.target,
                    source_refs,
                    confidence: sample.confidence,
                })
            })
            .collect::<Result<Vec<_>, ToolExecutionError>>()?;
        // Retained 1.0 responses omit section gaps but preserve uncertainty.
        // A non-defining source site must remain explicit in every schema.
        let uncertainty = if explanation
            .section_gaps
            .iter()
            .any(|gap| gap == "definition_is_declaration")
        {
            vec![ResponseWarning {
                code: SafeLabel::parse("definition_is_declaration")
                    .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?,
                message: source_free_message(
                    "definition reference points to a non-defining declaration",
                )?,
            }]
        } else {
            Vec::new()
        };
        let section_gaps = explanation
            .section_gaps
            .into_iter()
            .map(|gap| {
                let message = if gap == "reference_candidates_unverified" {
                    "reference candidates have unverified binding targets"
                } else {
                    "requested section evidence is unavailable"
                };
                Ok(ResponseWarning {
                    code: SafeLabel::parse(&gap)
                        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?,
                    message: source_free_message(message)?,
                })
            })
            .collect::<Result<Vec<_>, ToolExecutionError>>()?;
        symbols.push(SymbolExplanation {
            symbol_id: explanation.symbol,
            kind: entity_kind(&explanation.kind)?,
            display_name: explanation.display_name,
            qualified_name: Some(explanation.qualified_name),
            signature: explanation.signature,
            definition: client_source_ref(&explanation.definition)?,
            relations: rootlight_mcp_contract::vertical::RelationSummary {
                outbound_exact: explanation.outbound_exact,
                outbound_candidates: explanation.outbound_candidates,
                inbound_exact: explanation.inbound_exact,
                inbound_candidates: explanation.inbound_candidates,
                references_exact: explanation.references_exact,
            },
            container: explanation.container,
            relation_samples,
            source_preview: explanation.source_preview,
            provenance,
            confidence,
            uncertainty,
            section_gaps,
            trust: TrustClassification::UntrustedRepositoryData,
        });
    }
    let data = SymbolExplainData {
        symbols,
        unresolved_ids: response.result.unresolved_symbols,
        detail_handles: Vec::<DetailHandle>::new(),
        explanation: None,
    };
    map_read_envelope(
        response.result.context,
        response.metadata,
        data,
        response.result.execution_completeness,
        None,
    )
}

fn map_source_read(
    mut response: SourceReadPortResponse,
    request: &SourceReadPortRequest,
) -> Result<ReadEnvelope<SourceReadData>, ToolExecutionError> {
    validate_query_context(
        &response.result.context,
        request.repository,
        request.generation,
    )?;
    let conditional_activity = map_conditional_activity(response.result.conditional_activity)?;
    let metadata_partial = response.result.execution_completeness.state
        == client::ResultCompletenessState::Truncated
        && response
            .result
            .execution_completeness
            .limiting_resources
            .iter()
            .any(|resource| {
                matches!(
                    resource.kind,
                    client::LimitingResourceKind::Rows | client::LimitingResourceKind::MemoryBytes
                )
            })
        && conditional_activity.iter().any(|assessment| {
            assessment.reason.0 == Some(ConditionalActivityReason::ScanIncomplete)
        });
    if response.result.truncated
        != (response.result.execution_completeness.state
            == client::ResultCompletenessState::Truncated)
        || (metadata_partial
            && response.stale_references.is_empty()
            && response.elisions.is_empty()
            && !request.merge_overlaps
            && response.result.chunks.len() != request.references.len())
        || response.result.chunks.len() > request.references.len()
        || (!response.result.truncated
            && (!request.merge_overlaps
                && response.result.chunks.len() != request.references.len()
                || !response.stale_references.is_empty()
                || !response.elisions.is_empty()))
        || (response.result.truncated
            && response.stale_references.is_empty()
            && response.elisions.is_empty()
            && !metadata_partial)
        || response
            .stale_references
            .iter()
            .any(|item| usize::from(item.selector_index) >= request.references.len())
        || response
            .elisions
            .iter()
            .any(|item| usize::from(item.selector_index) >= request.references.len())
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }

    let mut chunks = Vec::new();
    chunks
        .try_reserve_exact(response.result.chunks.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    let resolved_generation = response.result.context.generation;
    let mut measured_source_bytes = 0_u64;
    for (index, chunk) in response.result.chunks.into_iter().enumerate() {
        let requested = &chunk.source;
        let requested_bytes = requested.byte_range();
        let selector_correlates = if request.merge_overlaps {
            request.references.iter().any(|selector| {
                selector.repository() == requested.repository()
                    && selector.generation() == requested.generation()
                    && selector.file() == requested.file()
                    && selector.content_hash() == requested.content_hash()
                    && selector.byte_range().start < requested_bytes.end
                    && selector.byte_range().end > requested_bytes.start
            })
        } else {
            request.references.get(index) == Some(requested)
        };
        let returned_bytes = chunk
            .end_byte
            .checked_sub(chunk.start_byte)
            .ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
        if !selector_correlates
            || chunk.source.repository() != request.repository
            || chunk.source.generation() != resolved_generation
            || chunk.start_byte > requested_bytes.start
            || chunk.end_byte < requested_bytes.end
            || request.context_lines_before == 0 && chunk.start_byte != requested_bytes.start
            || request.context_lines_after == 0 && chunk.end_byte != requested_bytes.end
            || request.include_line_numbers
                && (chunk.start_line.is_none()
                    || chunk.end_line.is_none()
                    || chunk.start_line == Some(0)
                    || chunk.start_line > chunk.end_line)
            || !request.include_line_numbers
                && (chunk.start_line.is_some() || chunk.end_line.is_some())
            || chunk.content_hash != requested.content_hash()
            || u64::try_from(chunk.content.len())
                .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?
                != returned_bytes
            || !safe_label(&chunk.language, 256)
            || !safe_repository_relative_path(&chunk.path)
        {
            return Err(internal(ToolExecutionFailure::InvalidResponse));
        }
        measured_source_bytes = measured_source_bytes
            .checked_add(returned_bytes)
            .ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
        let span = SourceSpan::new(requested.file(), chunk.start_byte, chunk.end_byte)
            .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
        let lines = match (chunk.start_line, chunk.end_line) {
            (Some(start), Some(end)) => Some(
                LineRange::new(start, end)
                    .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?,
            ),
            (None, None) => None,
            _ => return Err(internal(ToolExecutionFailure::InvalidResponse)),
        };
        let source_ref = SourceRef::new(
            requested.repository(),
            requested.generation(),
            span,
            requested.content_hash(),
            lines,
        );
        let (content, encoding) = match (request.encoding, chunk.encoding) {
            (SourceEncodingRequest::Utf8LosslessWhenValid, client::SourceEncoding::Utf8) => (
                String::from_utf8(chunk.content)
                    .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?,
                SourceEncoding::Utf8,
            ),
            (SourceEncodingRequest::BytesBase64, client::SourceEncoding::Bytes) => {
                (base64_encode(&chunk.content), SourceEncoding::Base64)
            }
            _ => return Err(internal(ToolExecutionFailure::InvalidResponse)),
        };
        let extracted_from = chunk
            .extracted_from
            .as_ref()
            .map(|origin| client_extracted_from(origin, Some(&source_ref)))
            .transpose()?;
        chunks.push(SourceChunk {
            extracted_from,
            source_ref,
            path: chunk.path,
            start_byte: chunk.start_byte,
            end_byte: chunk.end_byte,
            start_line: chunk.start_line,
            end_line: chunk.end_line,
            content,
            encoding,
            content_hash: chunk.content_hash,
            language: chunk.language,
            generated: chunk.generated,
            trust: TrustClassification::UntrustedRepositoryData,
        });
    }
    if response.result.total_source_bytes != measured_source_bytes {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    let total_source_bytes = u32::try_from(response.result.total_source_bytes)
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
    let data = SourceReadData {
        chunks,
        conditional_activity,
        stale_references: response.stale_references,
        elisions: response.elisions,
        total_source_bytes,
        explanation: None,
    };
    data.validate_conditional_activity()
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
    if data
        .conditional_activity
        .iter()
        .any(|assessment| assessment.reason.0 == Some(ConditionalActivityReason::ScanIncomplete))
        && !metadata_partial
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    append_conditional_activity_warning(
        &mut response.metadata.warnings,
        &data.conditional_activity,
    )?;
    map_read_envelope(
        response.result.context,
        response.metadata,
        data,
        response.result.execution_completeness,
        None,
    )
}

fn map_lossless_source_read(
    mut response: SourceReadLosslessPortResponse,
    request: &SourceReadPortRequest,
) -> Result<ReadEnvelope<SourceReadDataV1_3>, ToolExecutionError> {
    validate_query_context(
        &response.result.context,
        request.repository,
        request.generation,
    )?;
    let conditional_activity = map_conditional_activity(response.result.conditional_activity)?;
    let metadata_partial = response.result.execution_completeness.state
        == client::ResultCompletenessState::Truncated
        && response
            .result
            .execution_completeness
            .limiting_resources
            .iter()
            .any(|resource| {
                matches!(
                    resource.kind,
                    client::LimitingResourceKind::Rows | client::LimitingResourceKind::MemoryBytes
                )
            })
        && conditional_activity.iter().any(|assessment| {
            assessment.reason.0 == Some(ConditionalActivityReason::ScanIncomplete)
        });
    if response.result.truncated
        != (response.result.execution_completeness.state
            == client::ResultCompletenessState::Truncated)
        || (metadata_partial
            && response.stale_references.is_empty()
            && response.elisions.is_empty()
            && !request.merge_overlaps
            && response.result.chunks.len() != request.references.len())
        || response.result.chunks.len() > request.references.len()
        || (!response.result.truncated
            && (!request.merge_overlaps
                && response.result.chunks.len() != request.references.len()
                || !response.stale_references.is_empty()
                || !response.elisions.is_empty()))
        || (response.result.truncated
            && response.stale_references.is_empty()
            && response.elisions.is_empty()
            && !metadata_partial)
        || response
            .stale_references
            .iter()
            .any(|item| usize::from(item.selector_index) >= request.references.len())
        || response
            .elisions
            .iter()
            .any(|item| usize::from(item.selector_index) >= request.references.len())
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }

    let mut chunks = Vec::new();
    chunks
        .try_reserve_exact(response.result.chunks.len())
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    let resolved_generation = response.result.context.generation;
    let mut measured_source_bytes = 0_u64;
    let mut measured_text_bytes = 0_u64;
    for (index, chunk) in response.result.chunks.into_iter().enumerate() {
        let requested = &chunk.source;
        let requested_bytes = requested.byte_range();
        let selector_correlates = if request.merge_overlaps {
            request.references.iter().any(|selector| {
                selector.repository() == requested.repository()
                    && selector.generation() == requested.generation()
                    && selector.file() == requested.file()
                    && selector.content_hash() == requested.content_hash()
                    && selector.byte_range().start < requested_bytes.end
                    && selector.byte_range().end > requested_bytes.start
            })
        } else {
            request.references.get(index) == Some(requested)
        };
        let returned_bytes = chunk
            .end_byte
            .checked_sub(chunk.start_byte)
            .ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
        if !selector_correlates
            || chunk.source.repository() != request.repository
            || chunk.source.generation() != resolved_generation
            || chunk.start_byte > requested_bytes.start
            || chunk.end_byte < requested_bytes.end
            || request.context_lines_before == 0 && chunk.start_byte != requested_bytes.start
            || request.context_lines_after == 0 && chunk.end_byte != requested_bytes.end
            || request.include_line_numbers
                && (chunk.start_line.is_none()
                    || chunk.end_line.is_none()
                    || chunk.start_line == Some(0)
                    || chunk.start_line > chunk.end_line)
            || !request.include_line_numbers
                && (chunk.start_line.is_some() || chunk.end_line.is_some())
            || chunk.content_hash != requested.content_hash()
            || !safe_label(&chunk.language, 256)
            || !safe_repository_relative_path(&chunk.path)
        {
            return Err(internal(ToolExecutionFailure::InvalidResponse));
        }
        measured_source_bytes = measured_source_bytes
            .checked_add(returned_bytes)
            .ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
        let span = SourceSpan::new(requested.file(), chunk.start_byte, chunk.end_byte)
            .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
        let lines = match (chunk.start_line, chunk.end_line) {
            (Some(start), Some(end)) => Some(
                LineRange::new(start, end)
                    .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?,
            ),
            (None, None) => None,
            _ => return Err(internal(ToolExecutionFailure::InvalidResponse)),
        };
        let source_ref = SourceRef::new(
            requested.repository(),
            requested.generation(),
            span,
            requested.content_hash(),
            lines,
        );
        let physical_encoding = match chunk.physical_encoding {
            client::SourceTextEncoding::Utf8 => SourceTextEncoding::Utf8,
            client::SourceTextEncoding::Utf16Le => SourceTextEncoding::Utf16Le,
            client::SourceTextEncoding::Utf16Be => SourceTextEncoding::Utf16Be,
        };
        measured_text_bytes = measured_text_bytes
            .checked_add(
                u64::try_from(chunk.content.len())
                    .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?,
            )
            .ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
        let extracted_from = chunk
            .extracted_from
            .as_ref()
            .map(|origin| client_extracted_from(origin, Some(&source_ref)))
            .transpose()?;
        let mapped = SourceTextChunk {
            extracted_from,
            source_ref,
            path: chunk.path,
            start_byte: chunk.start_byte,
            end_byte: chunk.end_byte,
            start_line: chunk.start_line,
            end_line: chunk.end_line,
            content: chunk.content,
            encoding: LosslessContentEncoding::LosslessText,
            physical_encoding,
            content_hash: chunk.content_hash,
            language: chunk.language,
            generated: chunk.generated,
            trust: TrustClassification::UntrustedRepositoryData,
        };
        mapped
            .validate()
            .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
        chunks.push(SourceChunkV1_3::Lossless(mapped));
    }
    if response.result.total_source_bytes != measured_source_bytes
        || response.result.total_text_bytes != measured_text_bytes
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    let total_source_bytes = u32::try_from(response.result.total_source_bytes)
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
    let data = SourceReadDataV1_3 {
        chunks,
        conditional_activity,
        stale_references: response.stale_references,
        elisions: response.elisions,
        total_source_bytes,
        total_text_bytes: u32::try_from(measured_text_bytes)
            .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?,
        explanation: None,
    };
    data.validate_conditional_activity()
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
    if data
        .conditional_activity
        .iter()
        .any(|assessment| assessment.reason.0 == Some(ConditionalActivityReason::ScanIncomplete))
        && !metadata_partial
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    append_conditional_activity_warning(
        &mut response.metadata.warnings,
        &data.conditional_activity,
    )?;
    map_read_envelope(
        response.result.context,
        response.metadata,
        data,
        response.result.execution_completeness,
        None,
    )
}

fn map_conditional_activity(
    values: Vec<client::ConditionalActivityAssessment>,
) -> Result<Vec<ConditionalActivityAssessment>, ToolExecutionError> {
    if values.len() > 200 {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    values
        .into_iter()
        .map(|value| {
            let assessment = ConditionalActivityAssessment {
                result_index: value.result_index,
                basis: match value.basis {
                    client::ConditionalActivityBasis::DefinitionToken => {
                        ConditionalActivityBasis::DefinitionToken
                    }
                    client::ConditionalActivityBasis::ReturnedRange => {
                        ConditionalActivityBasis::ReturnedRange
                    }
                },
                activity: match value.activity {
                    client::ConditionalActivityState::Active => ConditionalActivityState::Active,
                    client::ConditionalActivityState::Inactive => {
                        ConditionalActivityState::Inactive
                    }
                    client::ConditionalActivityState::Unproven => {
                        ConditionalActivityState::Unproven
                    }
                },
                assessed_source_ref: RequiredNullable(
                    value
                        .assessed_source_ref
                        .as_ref()
                        .map(client_source_ref)
                        .transpose()?,
                ),
                inventory: RequiredNullable(value.inventory.map(|inventory| {
                    ConditionalActivityInventory {
                        fact_id: inventory.fact_id,
                        parser_provenance_id: inventory.parser_provenance_id,
                        scope: ConditionalActivityScope {
                            start_byte: inventory.scope.start_byte,
                            end_byte: inventory.scope.end_byte,
                        },
                        complete: inventory.complete,
                    }
                })),
                reason: RequiredNullable(value.reason.map(|reason| match reason {
                    client::ConditionalActivityReason::NoInventory => {
                        ConditionalActivityReason::NoInventory
                    }
                    client::ConditionalActivityReason::IncompleteInventory => {
                        ConditionalActivityReason::IncompleteInventory
                    }
                    client::ConditionalActivityReason::MissingDefinition => {
                        ConditionalActivityReason::MissingDefinition
                    }
                    client::ConditionalActivityReason::AmbiguousDefinition => {
                        ConditionalActivityReason::AmbiguousDefinition
                    }
                    client::ConditionalActivityReason::CrossScope => {
                        ConditionalActivityReason::CrossScope
                    }
                    client::ConditionalActivityReason::EmptyRange => {
                        ConditionalActivityReason::EmptyRange
                    }
                    client::ConditionalActivityReason::MembershipUnproven => {
                        ConditionalActivityReason::MembershipUnproven
                    }
                    client::ConditionalActivityReason::ScanIncomplete => {
                        ConditionalActivityReason::ScanIncomplete
                    }
                    client::ConditionalActivityReason::TransportUnavailable => {
                        ConditionalActivityReason::TransportUnavailable
                    }
                })),
            };
            assessment
                .validate()
                .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
            Ok(assessment)
        })
        .collect()
}

fn append_conditional_activity_warning(
    warnings: &mut Vec<ResponseWarning>,
    assessments: &[ConditionalActivityAssessment],
) -> Result<(), ToolExecutionError> {
    let affected = assessments
        .iter()
        .filter(|assessment| assessment.activity == ConditionalActivityState::Unproven)
        .count();
    let code = SafeLabel::parse("conditional_activity_unproven")
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    // Only this mapper owns the count; incoming metadata cannot supply a stale summary.
    if warnings.iter().any(|warning| warning.code == code) {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    if affected > 0 {
        if warnings.len() >= 100 {
            return Err(internal(ToolExecutionFailure::InvalidResponse));
        }
        warnings.push(ResponseWarning {
            code,
            message: SourceFreeMessage::parse(&format!(
                "conditional activity unproven for {affected} returned items"
            ))
            .map_err(|_| internal(ToolExecutionFailure::Executor))?,
        });
    }
    Ok(())
}

fn map_read_envelope<T>(
    context: client::QueryContext,
    mut metadata: ReadResponseMetadata,
    data: T,
    completeness: client::ResultCompleteness,
    next_cursor: Option<ContinuationCursor>,
) -> Result<ReadEnvelope<T>, ToolExecutionError> {
    if !safe_display_name(&metadata.display_name) || !safe_label(&metadata.trace_id, 128) {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    metadata
        .languages
        .sort_by(|left, right| left.language.cmp(&right.language));
    if metadata
        .languages
        .iter()
        .any(|language| !safe_label(&language.language, 64))
        || metadata
            .languages
            .windows(2)
            .any(|pair| pair[0].language == pair[1].language)
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    let completeness = contract_completeness(completeness)?;
    if (completeness.continuation == ContinuationAvailability::Available) != next_cursor.is_some() {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    append_completeness_warnings(&mut metadata.warnings, &completeness)?;
    let coverage_status = coverage_status(context.coverage_status);
    let claim_assessment = rootlight_agent::claim_safety::assess_public_claim(
        rootlight_agent::claim_safety::ClaimKind::NegativeExistence,
        Some(&completeness),
        Some(coverage_status),
    );
    if claim_assessment.disposition()
        == rootlight_agent::claim_safety::ClaimDisposition::Inconclusive
    {
        push_completeness_warning(
            &mut metadata.warnings,
            "negative_claims_inconclusive",
            "negative and exhaustive claims are inconclusive",
        )?;
    }
    if metadata.warnings.len() > 100 {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    metadata.warnings.sort_by(|left, right| {
        left.code
            .as_str()
            .cmp(right.code.as_str())
            .then_with(|| left.message.as_str().cmp(right.message.as_str()))
    });
    let wall_time_ms = context.usage.elapsed_micros.div_ceil(1_000);
    let truncated = completeness.state == CompletenessState::Truncated
        || completeness.limiting_resources.iter().any(|resource| {
            !matches!(
                resource.kind,
                ContractLimitingResourceKind::Capability | ContractLimitingResourceKind::Coverage
            )
        });
    Ok(ReadEnvelope {
        schema_version: SchemaVersion::V1_0,
        repository: rootlight_mcp_contract::vertical::ResolvedRepository {
            repository_id: context.repository,
            display_name: metadata.display_name,
        },
        generation: GenerationSummary {
            generation_id: context.generation,
            parent_generation: RequiredNullable(context.parent_generation),
            structural_freshness: metadata.structural_freshness,
            semantic_freshness: metadata.semantic_freshness,
        },
        coverage: CoverageSummary {
            status: coverage_status,
            languages: metadata.languages,
            skipped_inputs: context.skipped_inputs,
        },
        data,
        truncated,
        completeness,
        next_cursor: RequiredNullable(next_cursor),
        usage: UsageSummary {
            rows: context.usage.rows,
            edges: context.usage.edges,
            source_bytes: context.usage.source_bytes,
            json_bytes: context.usage.json_bytes,
            estimated_tokens: context.usage.estimated_tokens,
            wall_time_ms,
            cache_status: metadata.cache_status,
            trace_id: metadata.trace_id,
        },
        warnings: metadata.warnings,
        trust: TrustClassification::UntrustedRepositoryData,
    })
}

fn complete_client_result() -> client::ResultCompleteness {
    client::ResultCompleteness {
        state: client::ResultCompletenessState::Complete,
        limiting_resources: Vec::new(),
        continuation: client::ContinuationAvailability::NotApplicable,
        guidance: Vec::new(),
    }
}

fn contract_completeness(
    value: client::ResultCompleteness,
) -> Result<ResultCompleteness, ToolExecutionError> {
    let state = match value.state {
        client::ResultCompletenessState::Complete => CompletenessState::Complete,
        client::ResultCompletenessState::Truncated => CompletenessState::Truncated,
        client::ResultCompletenessState::UnsupportedPartial => {
            CompletenessState::UnsupportedPartial
        }
        client::ResultCompletenessState::Indeterminate => CompletenessState::Indeterminate,
    };
    let limiting_resources = value
        .limiting_resources
        .into_iter()
        .map(|resource| ContractLimitingResource {
            kind: match resource.kind {
                client::LimitingResourceKind::Rows => ContractLimitingResourceKind::Rows,
                client::LimitingResourceKind::Edges => ContractLimitingResourceKind::Edges,
                client::LimitingResourceKind::Results => ContractLimitingResourceKind::Results,
                client::LimitingResourceKind::Depth => ContractLimitingResourceKind::Depth,
                client::LimitingResourceKind::Paths => ContractLimitingResourceKind::Paths,
                client::LimitingResourceKind::SourceBytes => {
                    ContractLimitingResourceKind::SourceBytes
                }
                client::LimitingResourceKind::ResponseBytes => {
                    ContractLimitingResourceKind::ResponseBytes
                }
                client::LimitingResourceKind::MemoryBytes => {
                    ContractLimitingResourceKind::MemoryBytes
                }
                client::LimitingResourceKind::Deadline => ContractLimitingResourceKind::Deadline,
                client::LimitingResourceKind::EstimatedTokens => {
                    ContractLimitingResourceKind::EstimatedTokens
                }
                client::LimitingResourceKind::Cancellation => {
                    ContractLimitingResourceKind::Cancellation
                }
                client::LimitingResourceKind::Capability => {
                    ContractLimitingResourceKind::Capability
                }
                client::LimitingResourceKind::Coverage => ContractLimitingResourceKind::Coverage,
                client::LimitingResourceKind::PageSize => ContractLimitingResourceKind::PageSize,
            },
            limit: resource.limit,
            observed: resource.observed,
        })
        .collect();
    let continuation = match value.continuation {
        client::ContinuationAvailability::NotApplicable => ContinuationAvailability::NotApplicable,
        client::ContinuationAvailability::Available => ContinuationAvailability::Available,
        client::ContinuationAvailability::Unavailable => ContinuationAvailability::Unavailable,
    };
    let guidance = value
        .guidance
        .into_iter()
        .map(|guidance| match guidance {
            client::ContinuationGuidance::UseCursor => ContinuationGuidance::UseCursor,
            client::ContinuationGuidance::NarrowScope => ContinuationGuidance::NarrowScope,
            client::ContinuationGuidance::SplitRequest => ContinuationGuidance::SplitRequest,
            client::ContinuationGuidance::ReduceDepth => ContinuationGuidance::ReduceDepth,
            client::ContinuationGuidance::ReduceRelations => ContinuationGuidance::ReduceRelations,
            client::ContinuationGuidance::RequestSource => ContinuationGuidance::RequestSource,
            client::ContinuationGuidance::IncreaseBudgetWithinLimit => {
                ContinuationGuidance::IncreaseBudgetWithinLimit
            }
            client::ContinuationGuidance::RefreshCoverage => ContinuationGuidance::RefreshCoverage,
            client::ContinuationGuidance::UnsupportedNoContinuation => {
                ContinuationGuidance::UnsupportedNoContinuation
            }
        })
        .collect();
    ResultCompleteness::new(state, limiting_resources, continuation, guidance)
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))
}

fn append_completeness_warnings(
    warnings: &mut Vec<ResponseWarning>,
    completeness: &ResultCompleteness,
) -> Result<(), ToolExecutionError> {
    let state_warning = match completeness.state {
        CompletenessState::Complete => None,
        CompletenessState::Truncated => {
            Some(("result_truncated", "a bounded limit stopped execution"))
        }
        CompletenessState::UnsupportedPartial => Some((
            "unsupported_partial",
            "the result excludes an unsupported portion",
        )),
        CompletenessState::Indeterminate => Some((
            "completeness_indeterminate",
            "result completeness is indeterminate",
        )),
    };
    if let Some((code, message)) = state_warning {
        push_completeness_warning(warnings, code, message)?;
    }
    for resource in &completeness.limiting_resources {
        let (code, message) = match resource.kind {
            ContractLimitingResourceKind::Rows => ("limit_rows", "row limit stopped execution"),
            ContractLimitingResourceKind::Edges => ("limit_edges", "edge limit stopped execution"),
            ContractLimitingResourceKind::Results => {
                ("limit_results", "result limit stopped execution")
            }
            ContractLimitingResourceKind::Depth => ("limit_depth", "depth limit stopped execution"),
            ContractLimitingResourceKind::Paths => ("limit_paths", "path limit stopped execution"),
            ContractLimitingResourceKind::SourceBytes => {
                ("limit_source_bytes", "source byte limit stopped execution")
            }
            ContractLimitingResourceKind::ResponseBytes => (
                "limit_response_bytes",
                "response byte limit stopped execution",
            ),
            ContractLimitingResourceKind::MemoryBytes => {
                ("limit_memory", "memory limit stopped execution")
            }
            ContractLimitingResourceKind::Deadline => {
                ("limit_deadline", "deadline stopped execution")
            }
            ContractLimitingResourceKind::EstimatedTokens => {
                ("limit_tokens", "token limit stopped execution")
            }
            ContractLimitingResourceKind::Cancellation => {
                ("limit_cancellation", "cancellation stopped execution")
            }
            ContractLimitingResourceKind::Capability => (
                "limit_capability",
                "an unavailable capability bounded the result",
            ),
            ContractLimitingResourceKind::Coverage => {
                ("limit_coverage", "coverage bounded the result")
            }
            ContractLimitingResourceKind::PageSize => {
                ("limit_page_size", "page size bounded the result")
            }
        };
        push_completeness_warning(warnings, code, message)?;
    }
    for guidance in &completeness.guidance {
        let (code, message) = match guidance {
            ContinuationGuidance::UseCursor => {
                ("use_cursor", "continue with the authenticated cursor")
            }
            ContinuationGuidance::NarrowScope => ("narrow_scope", "narrow the request scope"),
            ContinuationGuidance::SplitRequest => ("split_request", "split the request"),
            ContinuationGuidance::ReduceDepth => ("reduce_depth", "reduce traversal depth"),
            ContinuationGuidance::ReduceRelations => {
                ("reduce_relations", "reduce the relation projection")
            }
            ContinuationGuidance::RequestSource => ("request_source", "request source separately"),
            ContinuationGuidance::IncreaseBudgetWithinLimit => (
                "increase_budget",
                "increase the budget within the supported limit",
            ),
            ContinuationGuidance::RefreshCoverage => {
                ("refresh_coverage", "refresh indexed coverage")
            }
            ContinuationGuidance::UnsupportedNoContinuation => (
                "no_continuation",
                "the unsupported portion has no continuation",
            ),
        };
        push_completeness_warning(warnings, code, message)?;
    }
    Ok(())
}

fn push_completeness_warning(
    warnings: &mut Vec<ResponseWarning>,
    code: &str,
    message: &str,
) -> Result<(), ToolExecutionError> {
    warnings
        .try_reserve(1)
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    warnings.push(ResponseWarning {
        code: SafeLabel::parse(code)
            .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?,
        message: SourceFreeMessage::parse(message)
            .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?,
    });
    Ok(())
}

fn validate_query_context(
    context: &client::QueryContext,
    repository: RepositoryId,
    generation: client::GenerationSelector,
) -> Result<(), ToolExecutionError> {
    let generation_matches = match generation {
        client::GenerationSelector::Active => context.active_generation,
        client::GenerationSelector::Generation(expected) => context.generation == expected,
    };
    if context.repository != repository
        || !generation_matches
        || context.parent_generation == Some(context.generation)
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    Ok(())
}

const fn operation_state(state: client::OperationState) -> OperationState {
    match state {
        client::OperationState::Queued => OperationState::Queued,
        client::OperationState::Running | client::OperationState::Cancelling => {
            OperationState::Running
        }
        client::OperationState::Succeeded => OperationState::Published,
        client::OperationState::Failed | client::OperationState::Interrupted => {
            OperationState::Failed
        }
        client::OperationState::Cancelled => OperationState::Cancelled,
    }
}

const fn operation_stage(stage: client::OperationStage) -> &'static str {
    match stage {
        client::OperationStage::Accepted => "accepted",
        client::OperationStage::Executing => "executing",
        client::OperationStage::Cleanup => "cleanup",
    }
}

const fn coverage_status(status: client::CoverageStatus) -> rootlight_ir::CoverageStatus {
    match status {
        client::CoverageStatus::Complete => rootlight_ir::CoverageStatus::Complete,
        client::CoverageStatus::Bounded => rootlight_ir::CoverageStatus::Bounded,
        client::CoverageStatus::Sampled => rootlight_ir::CoverageStatus::Sampled,
        client::CoverageStatus::Unknown => rootlight_ir::CoverageStatus::Unknown,
    }
}

fn raw_entity_kinds(kind: EntityKind) -> &'static [&'static str] {
    match kind {
        EntityKind::File => &["file"],
        EntityKind::BuildTarget => &["build_target"],
        EntityKind::Module => &["module", "namespace"],
        EntityKind::Namespace => &["namespace"],
        EntityKind::Type => &[
            "class",
            "struct",
            "enum",
            "union",
            "type_alias",
            "trait",
            "interface",
            "protocol",
            "type_parameter",
        ],
        EntityKind::Class => &["class"],
        EntityKind::Struct => &["struct"],
        EntityKind::Enum => &["enum"],
        EntityKind::Union => &["union"],
        EntityKind::TypeAlias => &["type_alias"],
        EntityKind::Trait => &["trait"],
        EntityKind::Interface => &["interface"],
        EntityKind::Protocol => &["protocol"],
        EntityKind::TypeParameter => &["type_parameter"],
        EntityKind::Function => &["function", "closure"],
        EntityKind::Closure => &["closure"],
        EntityKind::Method => &["method", "constructor"],
        EntityKind::Constructor => &["constructor"],
        EntityKind::Field => &["field", "property"],
        EntityKind::Property => &["property"],
        EntityKind::Constant => &["constant"],
        EntityKind::Variable => &["variable", "parameter"],
        EntityKind::Parameter => &["parameter"],
        EntityKind::Import => &["import"],
        EntityKind::Export => &["export"],
        EntityKind::Configuration => &["configuration_key"],
        EntityKind::ConfigurationKey => &["configuration_key"],
        EntityKind::Route => &["route"],
        EntityKind::ExternalSymbol => &["external_symbol"],
        EntityKind::StyleRule => &["style_rule"],
        EntityKind::Keyframes => &["keyframes"],
        EntityKind::MarkupElement => &["markup_element"],
        EntityKind::MarkupAttribute => &["markup_attribute"],
        EntityKind::DatabaseObject => &["database_object"],
        EntityKind::Event => &["event"],
        EntityKind::ErrorDeclaration => &["error_declaration"],
        EntityKind::Modifier => &["modifier"],
        EntityKind::DocumentSection => &["document_section"],
        EntityKind::LinkDefinition => &["link_definition"],
        EntityKind::StatementLabel => &["statement_label"],
    }
}

fn entity_kind(kind: &str) -> Result<EntityKind, ToolExecutionError> {
    let kind = match kind {
        "file" => EntityKind::File,
        "build_target" => EntityKind::BuildTarget,
        "module" => EntityKind::Module,
        "namespace" => EntityKind::Namespace,
        "class" => EntityKind::Class,
        "struct" => EntityKind::Struct,
        "enum" => EntityKind::Enum,
        "union" => EntityKind::Union,
        "type_alias" => EntityKind::TypeAlias,
        "trait" => EntityKind::Trait,
        "interface" => EntityKind::Interface,
        "protocol" => EntityKind::Protocol,
        "type_parameter" => EntityKind::TypeParameter,
        "function" => EntityKind::Function,
        "closure" => EntityKind::Closure,
        "method" => EntityKind::Method,
        "constructor" => EntityKind::Constructor,
        "field" => EntityKind::Field,
        "property" => EntityKind::Property,
        "constant" => EntityKind::Constant,
        "variable" => EntityKind::Variable,
        "parameter" => EntityKind::Parameter,
        "import" => EntityKind::Import,
        "export" => EntityKind::Export,
        "configuration_key" => EntityKind::ConfigurationKey,
        "route" => EntityKind::Route,
        "external_symbol" => EntityKind::ExternalSymbol,
        "style_rule" => EntityKind::StyleRule,
        "keyframes" => EntityKind::Keyframes,
        "markup_element" => EntityKind::MarkupElement,
        "markup_attribute" => EntityKind::MarkupAttribute,
        "database_object" => EntityKind::DatabaseObject,
        "event" => EntityKind::Event,
        "error_declaration" => EntityKind::ErrorDeclaration,
        "modifier" => EntityKind::Modifier,
        "document_section" => EntityKind::DocumentSection,
        "link_definition" => EntityKind::LinkDefinition,
        "statement_label" => EntityKind::StatementLabel,
        _ => return Err(internal(ToolExecutionFailure::InvalidResponse)),
    };
    Ok(kind)
}

fn client_extracted_from(
    origin: &client::SourceReference,
    source: Option<&SourceRef>,
) -> Result<SourceRef, ToolExecutionError> {
    let source = source.ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
    if origin.repository() != source.repository()
        || origin.generation() != source.generation()
        || origin.file() == source.span().file()
        || origin.byte_range().start != 0
        || origin.line_range().is_some()
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    client_source_ref(origin)
}

fn client_source_ref(reference: &client::SourceReference) -> Result<SourceRef, ToolExecutionError> {
    let bytes = reference.byte_range();
    let span = SourceSpan::new(reference.file(), bytes.start, bytes.end)
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
    let lines = reference
        .line_range()
        .map(|lines| LineRange::new(*lines.start(), *lines.end()))
        .transpose()
        .map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;
    Ok(SourceRef::new(
        reference.repository(),
        reference.generation(),
        span,
        reference.content_hash(),
        lines,
    ))
}

fn format_unix_millis(value: u64) -> Result<String, ToolExecutionError> {
    const SECONDS_PER_DAY: u64 = 86_400;
    let seconds = value / 1_000;
    let millis = value % 1_000;
    let days = seconds / SECONDS_PER_DAY;
    let day_seconds = seconds % SECONDS_PER_DAY;
    let days = i64::try_from(days).map_err(|_| internal(ToolExecutionFailure::InvalidResponse))?;

    // This is the proleptic Gregorian conversion for nonnegative Unix days.
    // Keeping it local avoids adding a time dependency solely for one wire field.
    let shifted = days
        .checked_add(719_468)
        .ok_or_else(|| internal(ToolExecutionFailure::InvalidResponse))?;
    let era = shifted / 146_097;
    let day_of_era = shifted - (era * 146_097);
    let year_of_era =
        (day_of_era - (day_of_era / 1_460) + (day_of_era / 36_524) - (day_of_era / 146_096)) / 365;
    let mut year = year_of_era + (era * 400);
    let day_of_year = day_of_era - ((365 * year_of_era) + (year_of_era / 4) - (year_of_era / 100));
    let month_prime = ((5 * day_of_year) + 2) / 153;
    let day = day_of_year - (((153 * month_prime) + 2) / 5) + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    if !(1970..=9999).contains(&year) {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    let hour = day_seconds / 3_600;
    let minute = (day_seconds % 3_600) / 60;
    let second = day_seconds % 60;
    if millis == 0 {
        Ok(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    } else {
        Ok(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
        ))
    }
}

fn safe_display_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b' ' || matches!(byte, b'_' | b'-' | b'.')
        })
}

fn safe_label(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':' | b'+')
        })
}

fn safe_repository_relative_path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 8_192
        && !value.starts_with('/')
        && !value
            .bytes()
            .any(|byte| matches!(byte, b'\0' | b'\\' | b':'))
        && value
            .split('/')
            .all(|segment| !segment.is_empty() && !matches!(segment, "." | ".."))
}

fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = u32::from(*chunk.get(1).unwrap_or(&0));
        let third = u32::from(*chunk.get(2).unwrap_or(&0));
        let value = (first << 16) | (second << 8) | third;
        encoded.push(char::from(ALPHABET[((value >> 18) & 0x3f) as usize]));
        encoded.push(char::from(ALPHABET[((value >> 12) & 0x3f) as usize]));
        encoded.push(if chunk.len() > 1 {
            char::from(ALPHABET[((value >> 6) & 0x3f) as usize])
        } else {
            '='
        });
        encoded.push(if chunk.len() > 2 {
            char::from(ALPHABET[(value & 0x3f) as usize])
        } else {
            '='
        });
    }
    encoded
}

fn has_adjacent_duplicates(values: &[String]) -> bool {
    values.windows(2).any(|pair| pair[0] == pair[1])
}

fn serialize_success<T>(output: T) -> Result<Map<String, Value>, ToolExecutionError>
where
    T: Serialize,
{
    let value = serde_json::to_value(ToolResponse::Success(output))
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    let Value::Object(output) = value else {
        return Err(internal(ToolExecutionFailure::Executor));
    };
    Ok(output)
}

fn serialize_catalog_success(
    output: CatalogEnvelope<RepoListData>,
    started_at: Instant,
) -> Result<Map<String, Value>, ToolExecutionError> {
    // Catalog requests use the transport deadline, without a caller analytical
    // time budget. Preserve inclusive wall usage and every output/resource
    // ceiling without applying the analytical execution-time ceiling.
    serialize_measured_success_with_duration(
        output,
        started_at,
        BudgetLimits::server_ceiling(),
        false,
        |output| &mut output.usage,
    )
}

fn serialize_context_pack_success(
    output: ReadEnvelope<ContextPackData>,
    limits: BudgetLimits,
) -> Result<Map<String, Value>, ToolExecutionError> {
    let value = serde_json::to_value(ToolResponse::Success(&output))
        .map_err(|_| internal(ToolExecutionFailure::Executor))?;
    let serialized =
        serde_json::to_vec(&value).map_err(|_| internal(ToolExecutionFailure::Executor))?;
    let json_bytes =
        u64::try_from(serialized.len()).map_err(|_| internal(ToolExecutionFailure::Executor))?;
    let estimated_tokens = rootlight_mcp_contract::accounting::estimate_tokens(serialized.len());
    let section_total = output
        .data
        .token_accounting
        .by_section
        .values()
        .copied()
        .fold(0_u32, u32::saturating_add);
    if output.usage.json_bytes != json_bytes
        || output.usage.estimated_tokens != estimated_tokens
        || u64::from(output.data.token_accounting.estimated_total) != estimated_tokens
        || section_total != output.data.token_accounting.estimated_total
    {
        return Err(internal(ToolExecutionFailure::InvalidResponse));
    }
    let maximums = limits.maximums();
    if output.usage.rows > maximums.rows
        || output.usage.edges > maximums.traversal_facts
        || output.usage.source_bytes > maximums.source_bytes
        || output.usage.json_bytes > maximums.json_bytes
        || output.usage.estimated_tokens > maximums.tokens
        || output.usage.wall_time_ms > maximums.time_ms
    {
        return Err(ToolExecutionError::new(authoritative_error(
            MappedDomainFailure::budget_exceeded(),
        )));
    }
    let Value::Object(output) = value else {
        return Err(internal(ToolExecutionFailure::Executor));
    };
    Ok(output)
}

fn serialize_measured_read_success<T>(
    output: ReadEnvelope<T>,
    started_at: Instant,
    limits: BudgetLimits,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    T: Serialize,
{
    serialize_measured_success(output, started_at, limits, |output| &mut output.usage)
}

fn serialize_measured_repo_status_success<T>(
    output: RepoStatusReadEnvelope<T>,
    started_at: Instant,
    limits: BudgetLimits,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    T: Serialize,
{
    // Status rejects caller budgets and uses the ordinary transport deadline.
    // Preserve inclusive latency telemetry without an analytical deadline;
    // every resource and output limit remains enforced.
    serialize_measured_success_with_duration(output, started_at, limits, false, |output| {
        &mut output.usage
    })
}

fn serialize_measured_batch_success(
    mut output: ReadEnvelope<QueryBatchData>,
    started_at: Instant,
    limits: BudgetLimits,
) -> Result<Map<String, Value>, ToolExecutionError> {
    output.usage.wall_time_ms = u64::try_from(started_at.elapsed().as_micros())
        .unwrap_or(u64::MAX)
        .div_ceil(1_000);
    let mut payload_was_reduced = false;
    for _ in 0..8 {
        let value = serde_json::to_value(ToolResponse::Success(&output))
            .map_err(|_| internal(ToolExecutionFailure::Executor))?;
        let serialized =
            serde_json::to_vec(&value).map_err(|_| internal(ToolExecutionFailure::Executor))?;
        let json_bytes = u64::try_from(serialized.len())
            .map_err(|_| internal(ToolExecutionFailure::Executor))?;
        let estimated_tokens =
            rootlight_mcp_contract::accounting::estimate_tokens(serialized.len());
        if output.usage.json_bytes == json_bytes
            && output.usage.estimated_tokens == estimated_tokens
        {
            let maximums = limits.maximums();
            // Token estimates are telemetry, not a conservative admission
            // bound when no provider tokenizer is available.
            let representation_exceeded =
                json_bytes > maximums.json_bytes || json_bytes > maximums.tokens;
            if representation_exceeded && !payload_was_reduced {
                reduce_batch_payload(&mut output)?;
                payload_was_reduced = true;
                continue;
            }
            if output.usage.rows > maximums.rows
                || output.usage.edges > maximums.traversal_facts
                || output.usage.source_bytes > maximums.source_bytes
                || representation_exceeded
                || output.usage.wall_time_ms > maximums.time_ms
            {
                return Err(ToolExecutionError::new(authoritative_error(
                    MappedDomainFailure::budget_exceeded(),
                )));
            }
            let Value::Object(output) = value else {
                return Err(internal(ToolExecutionFailure::Executor));
            };
            return Ok(output);
        }
        output.usage.json_bytes = json_bytes;
        output.usage.estimated_tokens = estimated_tokens;
    }
    Err(internal(ToolExecutionFailure::Executor))
}

fn reduce_batch_payload(
    output: &mut ReadEnvelope<QueryBatchData>,
) -> Result<(), ToolExecutionError> {
    let publication_error = authoritative_error(MappedDomainFailure::budget_exceeded());
    for result in &mut output.data.operation_results {
        if result.data.take().is_some() {
            result.truncated = true;
            result.next_cursor = RequiredNullable(None);
        }
        result.usage = None;
        result.warnings.clear();
        if result.status == BatchOperationStatus::Error {
            result.error = Some(publication_error.clone());
        }
    }
    output.truncated = true;
    output.completeness = ResultCompleteness::new(
        CompletenessState::Truncated,
        vec![ContractLimitingResource::kind(
            ContractLimitingResourceKind::ResponseBytes,
        )],
        ContinuationAvailability::Unavailable,
        vec![
            ContinuationGuidance::SplitRequest,
            ContinuationGuidance::IncreaseBudgetWithinLimit,
        ],
    )
    .unwrap_or_else(|_| ResultCompleteness::indeterminate());
    Ok(())
}

fn serialize_profiled_read_success<T>(
    mut output: ReadEnvelope<T>,
    profile: ResponseProfile,
    started_at: Instant,
    shaping: ResponseShaping,
    limits: BudgetLimits,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    T: Serialize + rootlight_agent::response_profile::ProfileShape,
{
    match shaping {
        ResponseShaping::Public => {
            rootlight_agent::response_profile::shape_read_envelope(&mut output, profile);
            serialize_measured_read_success(output, started_at, limits)
        }
        ResponseShaping::CanonicalInternal => {
            serialize_measured_read_success(output, started_at, limits)
        }
    }
}

fn serialize_source_read_success(
    mut output: ReadEnvelope<SourceReadData>,
    profile: ResponseProfile,
    started_at: Instant,
    budget: AnalyticalBudget,
) -> Result<Map<String, Value>, ToolExecutionError> {
    rootlight_agent::response_profile::shape_read_envelope(&mut output, profile);
    serialize_measured_source_success(output, started_at, budget, |output| &mut output.usage)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseShaping {
    Public,
    CanonicalInternal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CursorPresentation {
    shaping: ResponseShaping,
    exposure_profile: ExposureProfile,
}

fn serialize_measured_success<T, F>(
    output: T,
    started_at: Instant,
    limits: BudgetLimits,
    usage: F,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    T: Serialize,
    F: for<'a> Fn(&'a mut T) -> &'a mut UsageSummary,
{
    serialize_measured_success_with_duration(output, started_at, limits, true, usage)
}

fn serialize_measured_source_success<T, F>(
    output: T,
    started_at: Instant,
    budget: AnalyticalBudget,
    usage: F,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    T: Serialize,
    F: for<'a> Fn(&'a mut T) -> &'a mut UsageSummary,
{
    serialize_measured_success_with_duration(
        output,
        started_at,
        budget.limits,
        budget.source_duration != Some(false),
        usage,
    )
}

fn serialize_measured_success_with_duration<T, F>(
    mut output: T,
    started_at: Instant,
    limits: BudgetLimits,
    enforce_duration: bool,
    usage: F,
) -> Result<Map<String, Value>, ToolExecutionError>
where
    T: Serialize,
    F: for<'a> Fn(&'a mut T) -> &'a mut UsageSummary,
{
    // Freeze elapsed time before solving the self-describing byte/token
    // counters. Updating a serialized timestamp inside the fixed-point loop
    // would move the document being measured and can prevent convergence for
    // larger canonical child envelopes.
    usage(&mut output).wall_time_ms = u64::try_from(started_at.elapsed().as_micros())
        .unwrap_or(u64::MAX)
        .div_ceil(1_000);
    for _ in 0..8 {
        let value = serde_json::to_value(ToolResponse::Success(&output))
            .map_err(|_| internal(ToolExecutionFailure::Executor))?;
        let serialized =
            serde_json::to_vec(&value).map_err(|_| internal(ToolExecutionFailure::Executor))?;
        let json_bytes = u64::try_from(serialized.len())
            .map_err(|_| internal(ToolExecutionFailure::Executor))?;
        let estimated_tokens =
            rootlight_mcp_contract::accounting::estimate_tokens(serialized.len());
        let counters_match = {
            let usage = usage(&mut output);
            usage.json_bytes == json_bytes && usage.estimated_tokens == estimated_tokens
        };
        if counters_match {
            let usage = usage(&mut output);
            let maximums = limits.maximums();
            let exceeded = [
                ("rows", usage.rows, maximums.rows),
                ("edges", usage.edges, maximums.traversal_facts),
                ("source_bytes", usage.source_bytes, maximums.source_bytes),
                ("json_bytes", usage.json_bytes, maximums.json_bytes),
                // The public estimate is bytes/4 for stable comparisons, not a
                // safety upper bound. Exact UTF-8 bytes are the conservative
                // provider-neutral token ceiling used for hard admission.
                ("tokens", usage.json_bytes, maximums.tokens),
            ]
            .into_iter()
            .find(|(_, observed, limit)| observed > limit)
            .or_else(|| {
                (enforce_duration && usage.wall_time_ms > maximums.time_ms).then_some((
                    "wall_time_ms",
                    usage.wall_time_ms,
                    maximums.time_ms,
                ))
            });
            if let Some((resource, observed, limit)) = exceeded {
                return Err(final_response_budget_error(resource, limit, observed));
            }
            let Value::Object(output) = value else {
                return Err(internal(ToolExecutionFailure::Executor));
            };
            return Ok(output);
        }
        // Both counters are serialized into the measured document. Iterating
        // to a fixed point keeps the reported byte count exact across digit
        // width changes without excluding the accounting fields themselves.
        let usage = usage(&mut output);
        usage.json_bytes = json_bytes;
        usage.estimated_tokens = estimated_tokens;
    }
    Err(internal(ToolExecutionFailure::Executor))
}

fn final_response_budget_error(
    resource: &'static str,
    limit: u64,
    observed: u64,
) -> ToolExecutionError {
    ToolExecutionError::new(
        public_error_with_details(
            MappedDomainFailure::budget_exceeded(),
            [
                (
                    DetailKey::parse("resource").expect("static detail key is valid"),
                    PublicValue::Label(
                        SafeLabel::parse(resource).expect("static resource is valid"),
                    ),
                ),
                (
                    DetailKey::parse("limit").expect("static detail key is valid"),
                    PublicValue::Unsigned(limit),
                ),
                (
                    DetailKey::parse("observed").expect("static detail key is valid"),
                    PublicValue::Unsigned(observed),
                ),
            ],
        )
        .expect("authoritative budget details satisfy public bounds"),
    )
}

fn map_port_error(error: ClientPortError) -> ToolExecutionError {
    match error {
        ClientPortError::Public(error) => ToolExecutionError::new(*error),
        ClientPortError::Transport => internal(ToolExecutionFailure::Transport),
        ClientPortError::InvalidResponse => internal(ToolExecutionFailure::InvalidResponse),
        ClientPortError::Executor => internal(ToolExecutionFailure::Executor),
    }
}

const fn internal(failure: ToolExecutionFailure) -> ToolExecutionError {
    ToolExecutionError::internal(failure)
}

mod code_occurrences;
mod context_evidence;
mod source_editorconfig;
mod source_find;

async fn execute_source_editorconfig<P: FirstSliceClientPort>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    cancellation: RequestCancellation,
    invalid_arguments: &PublicError,
) -> Result<Map<String, Value>, ToolExecutionError> {
    source_editorconfig::execute(port, arguments, cancellation, invalid_arguments).await
}

async fn execute_code_occurrences<P: FirstSliceClientPort>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    cancellation: RequestCancellation,
    invalid_arguments: &PublicError,
) -> Result<Map<String, Value>, ToolExecutionError> {
    code_occurrences::execute(port, arguments, cancellation, invalid_arguments).await
}

#[expect(
    clippy::too_many_arguments,
    reason = "cursor authentication and source-free public errors remain explicit at dispatch"
)]
async fn execute_source_find<P: FirstSliceClientPort>(
    port: Arc<P>,
    arguments: Map<String, Value>,
    exposure_profile: ExposureProfile,
    cancellation: RequestCancellation,
    unsupported: &PublicError,
    invalid_arguments: &PublicError,
    invalid_cursor: &PublicError,
    cursor_key: CursorSigningKey,
) -> Result<Map<String, Value>, ToolExecutionError> {
    source_find::execute(
        port,
        arguments,
        exposure_profile,
        cancellation,
        unsupported,
        invalid_arguments,
        invalid_cursor,
        cursor_key,
    )
    .await
}

#[cfg(test)]
mod tests;
