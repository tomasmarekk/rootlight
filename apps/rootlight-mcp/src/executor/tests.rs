//! Focused fake-port tests for the production first-slice MCP executor.
//!
//! The fixtures assert wire-visible facts and keep daemon transport out of the
//! mapping suite so failures remain deterministic and source-free.

use std::{
    collections::VecDeque,
    process::Command,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use proptest::prelude::*;
use proptest::test_runner::{RngAlgorithm, RngSeed};
use rootlight_agent::context_continuation::ContextContinuationStateParts;
use rootlight_client::{
    AdvancedColumn as ClientAdvancedColumn, AdvancedPlan as ClientAdvancedPlan,
    AdvancedQuery as ClientAdvancedQuery, AnalysisTier as ClientTier,
    ArchitectureCycles as ClientArchitectureCycles,
    ArchitectureOverview as ClientArchitectureOverview,
    ArchitectureOverviewCommunity as ClientArchitectureCommunity,
    ArchitectureOverviewComponent as ClientArchitectureComponent,
    ArchitectureOverviewConnection as ClientArchitectureConnection,
    ArchitectureOverviewDerivedView as ClientDerivedView,
    ArchitectureOverviewHotspot as ClientArchitectureHotspot, ChangeImpact as ClientChangeImpact,
    ChangeImpactEntry as ClientImpactEntry, ChangeImpactGroup as ClientImpactGroup,
    ChangeImpactResolvedChange as ClientResolvedChange,
    ChangeImpactRiskSummary as ClientRiskSummary, ChangeImpactTest as ClientChangeImpactTest,
    CodeDead as ClientCodeDead, CodeDeadBlindSpot as ClientBlindSpot,
    CodeDeadCandidate as ClientDeadCandidate, CodeDeadEntryPointSummary as ClientEntryPointSummary,
    CodeDeadSuppressionRule as ClientSuppressionRule, CoverageStatus as ClientCoverage,
    Cycle as ClientCycle, CycleBreakCandidate as ClientCycleBreak,
    CycleComponent as ClientCycleComponent, CycleProjection as ClientCycleProjection,
    FlowTrace as ClientFlowTrace, FlowTraceEdge as ClientTraceEdge,
    FlowTraceFrontier as ClientTraceFrontier, FlowTracePath as ClientTracePath,
    FlowTraceProjection as ClientTraceProjection, GenerationSelector as ClientGenerationSelector,
    HistoryArchitectureDelta as ClientHistoryArchitectureDelta,
    HistoryBreakingCandidate as ClientHistoryBreakingCandidate,
    HistoryCompare as ClientHistoryCompare, HistoryLineageMatch as ClientHistoryLineageMatch,
    HistoryMatchedStates as ClientHistoryMatchedStates,
    HistorySemanticChange as ClientHistorySemanticChange, LocateHit,
    LogicalSnapshotIdentity as ClientLogicalSnapshotIdentity, OperationKind, OperationStage,
    OperationState as ClientOperationState, PlanChange as ClientPlanChange,
    PlanChangeContextPack as ClientPlanContextPack, PlanChangeDecision as ClientPlanDecision,
    PlanChangeImpactSummary as ClientPlanImpactSummary, PlanChangeStep as ClientPlanStep,
    QueryContext, QueryUsage, RecoveryClass, RelationshipGroup as ClientRelationshipGroup,
    RelationshipTarget as ClientRelationshipTarget, RepositoryAffectedAnalysisUnitIds,
    RepositoryAffectedFileIds, RepositoryBuildStrategy as ClientBuildStrategy,
    RepositoryCatalogEntry, RepositoryCatalogFreshness, RepositoryCatalogPage,
    RepositoryCatalogPageRequest, RepositoryCatalogSnapshotId, RepositoryCatalogSortKey,
    RepositoryCatalogState, RepositoryCoverageEntry, RepositoryFactWorkCause,
    RepositoryFactWorkDisposition, RepositoryIncrementalFactWorkEvidence, RepositoryList,
    RepositoryListEntry, RepositoryNormalizedFactDomain, RepositoryNormalizedFactWorkCollection,
    RepositoryNormalizedFactWorkGroup, RepositoryOperationEvidence, RepositoryOperationPlanning,
    RepositoryPlannedFactDomain, RepositoryPlannedFactWorkCollection,
    RepositoryPlannedFactWorkGroup, RepositoryPlanningDependencyKey,
    RepositoryPlanningDependencyKeys, RepositoryStatus, RepositoryStatusOperation,
    ResultCompleteness as ClientResultCompleteness,
    ResultCompletenessState as ClientResultCompletenessState, SourceChunk as ClientSourceChunk,
    SymbolExplanation as ClientExplanation, SymbolRelationships as ClientRelationships,
    TestsSelect as ClientTestsSelect, TestsSelectCoverageStrategy as ClientCoverageStrategy,
    TestsSelectGap as ClientTestGap, TestsSelectRankedTest as ClientRankedTest,
};
use rootlight_ids::{
    ContentHash, FactId, FileId, GenerationId, OperationId, RepositoryId, SymbolId,
};
use rootlight_ir::{
    CoverageStatus as IrCoverage, EntityKind as IrEntityKind, LineRange, SourceRef, SourceSpan,
};
use rootlight_mcp_contract::{
    ErrorCode, McpNextAction, OperationStatusOutput, RepoIndexOutput, ToolResponse,
    capability::{CapabilityStatus, capability_for, discovery_metadata},
    change::{
        ChangeClassification, ChangeImpactOutput, ChangeImpactOutputV1_1, HistoryCompareOutput,
        PlanChangeOutput, PlanEvidenceOmissionReason, PlanEvidenceProvider, PlanProviderState,
        RiskLevel, SemanticChangeKind, TestKind, TestsSelectOutput, TestsSelectOutputV1_1,
    },
    context::{
        ColumnType, ContextPackOutput, QueryAdvancedOutput, QueryBatchOutput, QueryCompleteness,
    },
    intent::{
        ArchitectureCyclesOutput, ArchitectureOverviewOutput, ArchitectureView, CodeDeadOutput,
        FlowTraceOutput, RelationKind, SymbolRelationshipsOutputV1_0,
    },
    repository::{LogicalSnapshotSchemaVersion, RepoListOutput, RepoStatusOutput, RepositoryState},
    vertical::{
        AnalysisReadEnvelope, AnalysisTier, AnalysisToolResponse, CacheStatus, Freshness,
        IndexMode, IndexPlanScope, IndexPlanSummary, LanguageCoverage, OperationState,
        OperationStatusToolResponse, RequiredNullable,
    },
    vertical::{OperationToolResponse, SymbolExplainOutput},
};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use tokio::sync::{Notify, watch};

use super::*;

#[path = "source_material_tests.rs"]
mod source_material_tests;

#[path = "source_budget_tests.rs"]
mod source_budget_tests;

#[path = "context_interruption_tests.rs"]
mod context_interruption_tests;

#[path = "context_relationship_tests.rs"]
mod context_relationship_tests;

#[path = "context_locate_tests.rs"]
mod context_locate_tests;

#[path = "source_metadata_quote_tests.rs"]
mod source_metadata_quote_tests;

#[path = "code_occurrences_tests.rs"]
mod code_occurrences_tests;
#[path = "source_editorconfig_tests.rs"]
mod source_editorconfig_tests;
#[path = "source_find_tests.rs"]
mod source_find_tests;

#[path = "projection_budget_tests.rs"]
mod projection_budget_tests;

type CodeLocateOutput = ToolResponse<ReadEnvelope<CodeLocateData>>;
type SourceReadOutput = ToolResponse<ReadEnvelope<SourceReadData>>;

#[test]
fn source_declaration_kinds_preserve_their_exact_public_labels() {
    for label in [
        "import",
        "export",
        "event",
        "error_declaration",
        "modifier",
        "document_section",
        "link_definition",
        "statement_label",
        "build_target",
    ] {
        let kind = entity_kind(label).expect("source declaration maps without coercion");
        assert_eq!(serde_json::to_value(kind).unwrap(), label);
    }
}
use crate::{
    HandlerResponse, OperatingRequest, RequestHandler, RequestId, ToolExecutor, ToolRouter,
};

#[derive(Debug, Clone)]
enum FakeOutcome {
    CodeOccurrences(Result<client::CodeOccurrencesResult, ClientPortError>),
    SourceEditorConfig(Result<client::SourceEditorConfigResult, ClientPortError>),
    RepositoryIndex(Result<RepositoryIndexPortResponse, ClientPortError>),
    RepositoryIndexSequence(
        Arc<Mutex<VecDeque<Result<RepositoryIndexPortResponse, ClientPortError>>>>,
    ),
    PendingRepositoryIndex {
        started: Arc<Notify>,
        dropped: Arc<AtomicBool>,
    },
    OperationStatus(Result<RepositoryOperationStatus, ClientPortError>),
    CodeLocate(Result<CodeLocatePortResponse, ClientPortError>),
    MeasuredCodeLocate {
        response: CodeLocatePortResponse,
        omitted_coverage: Vec<rootlight_ir::CoverageRecord>,
    },
    CodeLocateSequence(Arc<Mutex<VecDeque<Result<CodeLocatePortResponse, ClientPortError>>>>),
    PendingCodeLocate,
    SymbolExplain(Result<SymbolExplainPortResponse, ClientPortError>),
    MeasuredSymbolExplain(SymbolExplainPortResponse),
    SymbolExplainPerRequest(Result<SymbolExplainPortResponse, ClientPortError>),
    SourceRead(Result<SourceReadPortResponse, ClientPortError>),
    MeasuredSourceRead(SourceReadPortResponse),
    SourceFindSequence(Arc<Mutex<VecDeque<Result<client::SourceFindResult, ClientPortError>>>>),
    PendingSourceFind {
        started: Arc<Notify>,
        dropped: Arc<AtomicBool>,
    },
    SourceMetadataQuotes {
        responses: Arc<
            Mutex<VecDeque<Result<client::SourceTextPrefixMetadataQuoteResult, ClientPortError>>>,
        >,
        pending: Option<(Arc<Notify>, Arc<AtomicBool>)>,
        cancel_on_last: Option<watch::Sender<bool>>,
    },
    SourceReadPrefixSequence {
        responses:
            Arc<Mutex<VecDeque<Result<client::SourceTextPrefixReadResult, ClientPortError>>>>,
        cancel_on_last_response: Option<watch::Sender<bool>>,
    },
    SourceReadSymbolResolution {
        explain: Result<SymbolExplainPortResponse, ClientPortError>,
        source: Box<Result<SourceReadPortResponse, ClientPortError>>,
    },
    ContextSourceTrajectory {
        locate: CodeLocatePortResponse,
        explanations: Arc<Mutex<VecDeque<Result<SymbolExplainPortResponse, ClientPortError>>>>,
        source: Box<Result<SourceReadLosslessPortResponse, ClientPortError>>,
        cancel_on_source: Option<watch::Sender<bool>>,
    },
    ContextPendingExplanation {
        locate: CodeLocatePortResponse,
        started: Arc<Notify>,
        dropped: Arc<AtomicBool>,
    },
    ContextRelationshipEvidence {
        relationships: SymbolRelationshipsPortResponse,
        explanation: SymbolExplainPortResponse,
    },
    SourcePrefixThenPending {
        responses: Arc<Mutex<VecDeque<client::SourceTextPrefixReadResult>>>,
        started: Arc<Notify>,
        dropped: Arc<AtomicBool>,
    },
    RepositoryList(Result<RepositoryList, ClientPortError>),
    RepositoryCatalogPageSequence(
        Arc<Mutex<VecDeque<Result<RepositoryCatalogPage, ClientPortError>>>>,
    ),
    RepositoryStatus(Result<RepositoryStatus, ClientPortError>),
    SymbolRelationships(Result<SymbolRelationshipsPortResponse, ClientPortError>),
    SymbolRelationshipsSequence(
        Arc<Mutex<VecDeque<Result<SymbolRelationshipsPortResponse, ClientPortError>>>>,
    ),
    FlowTrace(Result<FlowTracePortResponse, ClientPortError>),
    ArchitectureCycles(Result<ArchitectureCyclesPortResponse, ClientPortError>),
    CodeDead(Result<CodeDeadPortResponse, ClientPortError>),
    ArchitectureOverview(Result<ArchitectureOverviewPortResponse, ClientPortError>),
    TestsSelect(Result<TestsSelectPortResponse, ClientPortError>),
    ChangeImpact(Result<ChangeImpactPortResponse, ClientPortError>),
    PlanChange(Result<PlanChangePortResponse, ClientPortError>),
    HistoryCompare(Result<HistoryComparePortResponse, ClientPortError>),
    QueryAdvanced(Result<QueryAdvancedPortResponse, ClientPortError>),
    QueryAdvancedSequence(Arc<Mutex<VecDeque<Result<QueryAdvancedPortResponse, ClientPortError>>>>),
    Batch {
        status: Box<Result<RepositoryStatus, ClientPortError>>,
        locate: Result<CodeLocatePortResponse, ClientPortError>,
    },
    BatchGenerationRace {
        status: Box<Result<RepositoryStatus, ClientPortError>>,
        locate: Result<CodeLocatePortResponse, ClientPortError>,
        active_generation: Arc<Mutex<GenerationId>>,
        locate_calls: Arc<AtomicUsize>,
    },
    BatchLocateSequence {
        status: Box<Result<RepositoryStatus, ClientPortError>>,
        locate: Arc<Mutex<VecDeque<Result<CodeLocatePortResponse, ClientPortError>>>>,
    },
    BatchPlanChange {
        status: Box<Result<RepositoryStatus, ClientPortError>>,
        locate: Result<CodeLocatePortResponse, ClientPortError>,
        plan_change: Box<Result<PlanChangePortResponse, ClientPortError>>,
    },
    BatchContextPack {
        status: Box<Result<RepositoryStatus, ClientPortError>>,
        explain: Result<SymbolExplainPortResponse, ClientPortError>,
    },
    BatchSourceRead {
        status: Box<Result<RepositoryStatus, ClientPortError>>,
        source: Result<SourceReadPortResponse, ClientPortError>,
    },
    BatchPendingLocate {
        status: Box<Result<RepositoryStatus, ClientPortError>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObservedAnalyticCall<T> {
    request: T,
    options: client::RequestOptions,
}

impl<T> ObservedAnalyticCall<T> {
    fn new(request: T, options: client::RequestOptions) -> Self {
        Self { request, options }
    }
}

impl<T> std::ops::Deref for ObservedAnalyticCall<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.request
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ObservedCall {
    CodeOccurrences(ObservedAnalyticCall<code_occurrences_tests::ObservedCodeOccurrences>),
    SourceEditorConfig(ObservedAnalyticCall<client::SourceReference>),
    RepositoryIndex(RepositoryIndexPortRequest),
    OperationStatus(OperationStatusPortRequest),
    CodeLocate(ObservedAnalyticCall<CodeLocatePortRequest>),
    SymbolExplain(ObservedAnalyticCall<SymbolExplainPortRequest>),
    SourceRead(ObservedAnalyticCall<SourceReadPortRequest>),
    SourceFind(ObservedAnalyticCall<source_find_tests::ObservedSourceFind>),
    SourceReadLossless(ObservedAnalyticCall<SourceReadPortRequest>),
    SourceMetadataQuote(ObservedAnalyticCall<SourceReadPortRequest>),
    SourceReadLosslessPrefix {
        call: ObservedAnalyticCall<SourceReadPortRequest>,
        maximum_text_bytes: u32,
    },
    RepositoryList(RepositoryCatalogPagePortRequest),
    RepositoryStatus(RepositoryStatusPortRequest),
    SymbolRelationships(ObservedAnalyticCall<SymbolRelationshipsPortRequest>),
    FlowTrace(ObservedAnalyticCall<FlowTracePortRequest>),
    ArchitectureCycles(ObservedAnalyticCall<ArchitectureCyclesPortRequest>),
    CodeDead(ObservedAnalyticCall<CodeDeadPortRequest>),
    ArchitectureOverview(ObservedAnalyticCall<ArchitectureOverviewPortRequest>),
    TestsSelect(ObservedAnalyticCall<TestsSelectPortRequest>),
    ChangeImpact(ObservedAnalyticCall<ChangeImpactPortRequest>),
    PlanChange(ObservedAnalyticCall<PlanChangePortRequest>),
    HistoryCompare(ObservedAnalyticCall<HistoryComparePortRequest>),
    QueryAdvanced(ObservedAnalyticCall<QueryAdvancedPortRequest>),
}

#[derive(Debug, Clone)]
struct FakePort {
    outcome: FakeOutcome,
    calls: Arc<Mutex<Vec<ObservedCall>>>,
    call_count: Arc<AtomicUsize>,
    prepare_count: Arc<AtomicUsize>,
    prepare_delay: Duration,
}

struct DropMarker(Arc<AtomicBool>);

impl Drop for DropMarker {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl FakePort {
    fn record(&self, call: ObservedCall) {
        self.call_count.fetch_add(1, Ordering::Relaxed);
        self.calls
            .lock()
            .expect("fake call recorder is not poisoned")
            .push(call);
    }
}

fn catalog_page_for_fixture(
    list: RepositoryList,
    request: &RepositoryCatalogPageRequest,
) -> Result<RepositoryCatalogPage, ClientPortError> {
    let snapshot_id = fixture_catalog_snapshot(&list.repositories);
    if request
        .snapshot_id()
        .is_some_and(|requested| requested != snapshot_id)
    {
        return Err(ClientPortError::Public(Box::new(authoritative_error(
            MappedDomainFailure::invalid_cursor(),
        ))));
    }
    let display_name = request
        .normalized_query()
        .map(str::to_owned)
        .unwrap_or_else(|| "repository".to_owned());
    let mut repositories: Vec<_> = list
        .repositories
        .into_iter()
        .map(|entry| RepositoryCatalogEntry {
            repository_id: entry.repository_id,
            display_name: display_name.clone(),
            alias: None,
            root_path: None,
            active_generation: Some(entry.active_generation),
            generation_count: 1,
            state: fixture_catalog_state(&entry.state),
            languages: entry.languages,
            structural_freshness: fixture_catalog_freshness(&entry.structural_freshness),
            semantic_freshness: fixture_catalog_freshness(&entry.semantic_freshness),
            coverage: Vec::new(),
        })
        .filter(|entry| {
            request
                .states()
                .is_none_or(|states| states.contains(&entry.state))
        })
        .collect();
    repositories.sort_by(|left, right| {
        left.display_name
            .cmp(&right.display_name)
            .then_with(|| left.repository_id.cmp(&right.repository_id))
    });
    let total_count =
        u64::try_from(repositories.len()).expect("test repository catalog is bounded");
    let start = if let Some(after) = request.after() {
        repositories
            .iter()
            .position(|entry| {
                fixture_catalog_sort_key(entry).is_ok_and(|key| key.as_bytes() == after.as_bytes())
            })
            .map(|index| index.saturating_add(1))
            .ok_or_else(|| {
                ClientPortError::Public(Box::new(authoritative_error(
                    MappedDomainFailure::invalid_cursor(),
                )))
            })?
    } else {
        0
    };
    let end = start
        .saturating_add(usize::from(request.page_size()))
        .min(repositories.len());
    let page = repositories
        .get(start..end)
        .expect("bounded test page range exists")
        .to_vec();
    let truncated = end < repositories.len();
    let next_after = if truncated {
        page.last().map(fixture_catalog_sort_key).transpose()?
    } else {
        None
    };
    Ok(RepositoryCatalogPage {
        repositories: page,
        snapshot_id,
        next_after,
        total_count: Some(total_count),
        truncated,
        sort_version: 1,
    })
}

fn fixture_catalog_snapshot(entries: &[RepositoryListEntry]) -> RepositoryCatalogSnapshotId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"rootlight.test.catalog-snapshot.v1");
    hasher.update(
        &u64::try_from(entries.len())
            .expect("test repository catalog is bounded")
            .to_le_bytes(),
    );
    for entry in entries {
        hasher.update(entry.repository_id.as_bytes());
        hasher.update(entry.active_generation.as_bytes());
    }
    RepositoryCatalogSnapshotId::from_bytes(*hasher.finalize().as_bytes())
}

fn fixture_catalog_sort_key(
    entry: &RepositoryCatalogEntry,
) -> Result<RepositoryCatalogSortKey, ClientPortError> {
    let name_length = u16::try_from(entry.display_name.len()).map_err(|_| {
        ClientPortError::Public(Box::new(authoritative_error(
            MappedDomainFailure::invalid_cursor(),
        )))
    })?;
    let mut bytes = Vec::with_capacity(2 + entry.display_name.len() + 16);
    bytes.extend_from_slice(&name_length.to_le_bytes());
    bytes.extend_from_slice(entry.display_name.as_bytes());
    bytes.extend_from_slice(entry.repository_id.as_bytes());
    RepositoryCatalogSortKey::from_bytes(&bytes).map_err(|_| {
        ClientPortError::Public(Box::new(authoritative_error(
            MappedDomainFailure::invalid_cursor(),
        )))
    })
}

fn fixture_catalog_state(state: &str) -> RepositoryCatalogState {
    match state {
        "ready" => RepositoryCatalogState::Ready,
        "indexing" => RepositoryCatalogState::Indexing,
        "corrupt" => RepositoryCatalogState::Corrupt,
        "migration_required" => RepositoryCatalogState::MigrationRequired,
        "rebuild_required" => RepositoryCatalogState::RebuildRequired,
        _ => RepositoryCatalogState::Degraded,
    }
}

fn fixture_catalog_freshness(freshness: &str) -> RepositoryCatalogFreshness {
    match freshness {
        "current" => RepositoryCatalogFreshness::Current,
        "superseded" => RepositoryCatalogFreshness::Superseded,
        _ => RepositoryCatalogFreshness::Stale,
    }
}

fn catalog_entry(marker: u8, display_name: &str) -> RepositoryCatalogEntry {
    RepositoryCatalogEntry {
        repository_id: RepositoryId::from_bytes([marker; 16]),
        display_name: display_name.to_owned(),
        alias: Some(format!("{display_name}-alias")),
        root_path: None,
        active_generation: Some(GenerationId::from_bytes([marker; 20])),
        generation_count: u64::from(marker),
        state: RepositoryCatalogState::Ready,
        languages: vec!["rust".to_owned()],
        structural_freshness: RepositoryCatalogFreshness::Current,
        semantic_freshness: RepositoryCatalogFreshness::Superseded,
        coverage: vec![RepositoryCoverageEntry {
            language: "rust".to_owned(),
            tier: "tier_c".to_owned(),
            status: "bounded".to_owned(),
            discovered_files: 3,
            indexed_files: 2,
        }],
    }
}

fn catalog_page(
    snapshot: [u8; 32],
    repositories: Vec<RepositoryCatalogEntry>,
    total_count: u64,
    truncated: bool,
) -> RepositoryCatalogPage {
    let next_after = truncated
        .then(|| {
            repositories
                .last()
                .expect("a truncated test page has a last entry")
        })
        .map(fixture_catalog_sort_key)
        .transpose()
        .expect("test catalog sort key is valid");
    RepositoryCatalogPage {
        repositories,
        snapshot_id: RepositoryCatalogSnapshotId::from_bytes(snapshot),
        next_after,
        total_count: Some(total_count),
        truncated,
        sort_version: 1,
    }
}

impl FirstSliceClientPort for FakePort {
    fn code_occurrences(
        &self,
        request: CodeOccurrencesPortRequest,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<client::CodeOccurrencesResult> {
        self.record(ObservedCall::CodeOccurrences(ObservedAnalyticCall::new(
            code_occurrences_tests::ObservedCodeOccurrences {
                source: request.source().clone(),
                roles: request.roles().map(<[_]>::to_vec),
            },
            options,
        )));
        let result = match &self.outcome {
            FakeOutcome::CodeOccurrences(value) => value.clone(),
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { result })
    }

    fn source_editorconfig(
        &self,
        source: client::SourceReference,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<client::SourceEditorConfigResult> {
        self.record(ObservedCall::SourceEditorConfig(ObservedAnalyticCall::new(
            source, options,
        )));
        let result = match &self.outcome {
            FakeOutcome::SourceEditorConfig(value) => value.clone(),
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { result })
    }

    fn source_find(
        &self,
        request: SourceFindPortRequest,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<client::SourceFindResult> {
        self.record(ObservedCall::SourceFind(ObservedAnalyticCall::new(
            source_find_tests::ObservedSourceFind {
                repository: request.repository(),
                generation: request.generation(),
                file: request.file(),
                literal: request.literal().to_owned(),
                search: request.search(),
            },
            options,
        )));
        if let FakeOutcome::PendingSourceFind { started, dropped } = &self.outcome {
            let started = Arc::clone(started);
            let dropped = Arc::clone(dropped);
            return Box::pin(async move {
                let _marker = DropMarker(dropped);
                started.notify_one();
                std::future::pending().await
            });
        }
        let result = match &self.outcome {
            FakeOutcome::SourceFindSequence(responses) => responses
                .lock()
                .expect("source find queue is not poisoned")
                .pop_front()
                .expect("source find queue is not exhausted"),
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { result })
    }

    fn prepare(&self, _cancellation: RequestCancellation) -> ClientPortFuture<()> {
        let invocation = self.prepare_count.fetch_add(1, Ordering::Relaxed);
        let delay = if invocation == 0 {
            self.prepare_delay
        } else {
            Duration::ZERO
        };
        Box::pin(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            Ok(())
        })
    }

    fn repository_index(
        &self,
        request: RepositoryIndexPortRequest,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<RepositoryIndexPortResponse> {
        self.record(ObservedCall::RepositoryIndex(request));
        let outcome = match &self.outcome {
            FakeOutcome::RepositoryIndex(outcome) => outcome.clone(),
            FakeOutcome::RepositoryIndexSequence(outcomes) => outcomes
                .lock()
                .expect("fake response sequence is not poisoned")
                .pop_front()
                .unwrap_or(Err(ClientPortError::Executor)),
            FakeOutcome::PendingRepositoryIndex { started, dropped } => {
                let started = Arc::clone(started);
                let drop_marker = DropMarker(Arc::clone(dropped));
                return Box::pin(async move {
                    let _drop_marker = drop_marker;
                    started.notify_one();
                    std::future::pending().await
                });
            }
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { outcome })
    }

    fn operation_status(
        &self,
        request: OperationStatusPortRequest,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<RepositoryOperationStatus> {
        self.record(ObservedCall::OperationStatus(request));
        let outcome = match &self.outcome {
            FakeOutcome::OperationStatus(outcome) => outcome.clone(),
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { outcome })
    }

    fn code_locate(
        &self,
        request: CodeLocatePortRequest,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<CodeLocatePortResponse> {
        let effective_budget = options.effective_budget().map(|budget| budget.limits());
        self.record(ObservedCall::CodeLocate(ObservedAnalyticCall::new(
            request, options,
        )));
        let outcome = match &self.outcome {
            FakeOutcome::CodeLocate(outcome) => outcome.clone(),
            FakeOutcome::MeasuredCodeLocate {
                response,
                omitted_coverage,
            } => {
                // The client drops query coverage records before the port DTO;
                // their encoded bytes still form part of daemon admission.
                let bytes = u64::try_from(
                    serde_json::to_vec(&response.result).unwrap().len()
                        + serde_json::to_vec(omitted_coverage).unwrap().len(),
                )
                .expect("bounded locate fixture size fits u64");
                if effective_budget.is_some_and(|budget| bytes > budget.estimated_tokens) {
                    Err(ClientPortError::Public(Box::new(authoritative_error(
                        MappedDomainFailure::budget_exceeded(),
                    ))))
                } else {
                    Ok(response.clone())
                }
            }
            FakeOutcome::ContextSourceTrajectory { locate, .. } => Ok(locate.clone()),
            FakeOutcome::ContextPendingExplanation { locate, .. } => Ok(locate.clone()),
            FakeOutcome::CodeLocateSequence(outcomes) => outcomes
                .lock()
                .expect("fake locate sequence is not poisoned")
                .pop_front()
                .expect("fake locate sequence is not exhausted"),
            FakeOutcome::Batch { locate, .. } => locate.clone(),
            FakeOutcome::BatchGenerationRace {
                locate,
                active_generation,
                locate_calls,
                ..
            } => {
                if locate_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    *active_generation
                        .lock()
                        .expect("fake active generation is not poisoned") = alternate_generation();
                }
                locate.clone()
            }
            FakeOutcome::BatchLocateSequence { locate, .. } => locate
                .lock()
                .expect("fake batch locate sequence is not poisoned")
                .pop_front()
                .expect("fake batch locate sequence is not exhausted"),
            FakeOutcome::BatchPlanChange { locate, .. } => locate.clone(),
            FakeOutcome::BatchPendingLocate { .. } => {
                return Box::pin(std::future::pending());
            }
            FakeOutcome::PendingCodeLocate => return Box::pin(std::future::pending()),
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { outcome })
    }

    fn symbol_explain(
        &self,
        request: SymbolExplainPortRequest,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<SymbolExplainPortResponse> {
        let requested_symbols = request.symbols().to_vec();
        let effective_budget = options.effective_budget().map(|budget| budget.limits());
        self.record(ObservedCall::SymbolExplain(ObservedAnalyticCall::new(
            request, options,
        )));
        let outcome = match &self.outcome {
            FakeOutcome::SymbolExplain(outcome) => outcome.clone(),
            FakeOutcome::MeasuredSymbolExplain(response) => {
                let bytes = u64::try_from(serde_json::to_vec(&response.result).unwrap().len())
                    .expect("bounded fixture size fits u64");
                if effective_budget.is_some_and(|budget| bytes > budget.estimated_tokens) {
                    Err(ClientPortError::Public(Box::new(authoritative_error(
                        MappedDomainFailure::budget_exceeded(),
                    ))))
                } else {
                    Ok(response.clone())
                }
            }
            FakeOutcome::ContextPendingExplanation {
                started, dropped, ..
            } => {
                let started = Arc::clone(started);
                let drop_marker = DropMarker(Arc::clone(dropped));
                return Box::pin(async move {
                    let _drop_marker = drop_marker;
                    started.notify_one();
                    std::future::pending().await
                });
            }
            FakeOutcome::ContextSourceTrajectory { explanations, .. } => explanations
                .lock()
                .expect("fake explanation sequence is not poisoned")
                .pop_front()
                .expect("fake explanation sequence is not exhausted"),
            FakeOutcome::SymbolExplainPerRequest(outcome) => outcome.clone().map(|mut response| {
                response
                    .result
                    .symbols
                    .retain(|explanation| requested_symbols.contains(&explanation.symbol));
                response
                    .result
                    .unresolved_symbols
                    .retain(|symbol| requested_symbols.contains(symbol));
                response
            }),
            FakeOutcome::BatchContextPack { explain, .. } => explain.clone(),
            FakeOutcome::SourceReadSymbolResolution { explain, .. } => explain.clone(),
            FakeOutcome::ContextRelationshipEvidence { explanation, .. } => Ok(explanation.clone()),
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { outcome })
    }

    fn source_read(
        &self,
        request: SourceReadPortRequest,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<SourceReadPortResponse> {
        let effective_budget = options.effective_budget().map(|budget| budget.limits());
        self.record(ObservedCall::SourceRead(ObservedAnalyticCall::new(
            request, options,
        )));
        let outcome = match &self.outcome {
            FakeOutcome::SourceRead(outcome) => outcome.clone(),
            FakeOutcome::MeasuredSourceRead(response) => {
                let bytes = u64::try_from(serde_json::to_vec(&response.result).unwrap().len())
                    .expect("bounded source fixture size fits u64");
                if effective_budget.is_some_and(|budget| bytes > budget.estimated_tokens) {
                    Err(ClientPortError::Public(Box::new(authoritative_error(
                        MappedDomainFailure::budget_exceeded(),
                    ))))
                } else {
                    Ok(response.clone())
                }
            }
            FakeOutcome::BatchSourceRead { source, .. } => source.clone(),
            FakeOutcome::SourceReadSymbolResolution { source, .. } => source.as_ref().clone(),
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { outcome })
    }

    fn source_read_lossless_text(
        &self,
        request: SourceReadPortRequest,
        options: client::RequestOptions,
        cancellation: RequestCancellation,
    ) -> ClientPortFuture<SourceReadLosslessPortResponse> {
        if let FakeOutcome::ContextSourceTrajectory {
            source,
            cancel_on_source,
            ..
        } = &self.outcome
        {
            self.record(ObservedCall::SourceReadLossless(ObservedAnalyticCall::new(
                request, options,
            )));
            let outcome = source.as_ref().clone();
            let cancel_on_source = cancel_on_source.clone();
            return Box::pin(async move {
                if let Some(sender) = cancel_on_source {
                    sender
                        .send(true)
                        .expect("test request owner remains subscribed");
                }
                outcome
            });
        }
        let future = self.source_read(request, options, cancellation);
        Box::pin(async move {
            let legacy = future.await?;
            let mut chunks = Vec::new();
            for chunk in legacy.result.chunks {
                if chunk.encoding != client::SourceEncoding::Utf8 {
                    return Err(ClientPortError::InvalidResponse);
                }
                chunks.push(client::SourceTextChunk {
                    extracted_from: chunk.extracted_from,
                    source: chunk.source,
                    path: chunk.path,
                    start_byte: chunk.start_byte,
                    end_byte: chunk.end_byte,
                    start_line: chunk.start_line,
                    end_line: chunk.end_line,
                    content: String::from_utf8(chunk.content)
                        .map_err(|_| ClientPortError::InvalidResponse)?,
                    physical_encoding: client::SourceTextEncoding::Utf8,
                    content_hash: chunk.content_hash,
                    language: chunk.language,
                    tier: chunk.tier,
                    generated: chunk.generated,
                });
            }
            Ok(SourceReadLosslessPortResponse::new(
                client::SourceTextReadResult {
                    source_recovery: legacy.result.source_recovery,
                    context: legacy.result.context,
                    chunks,
                    total_source_bytes: legacy.result.total_source_bytes,
                    total_text_bytes: legacy.result.total_source_bytes,
                    truncated: legacy.result.truncated,
                    execution_completeness: legacy.result.execution_completeness,
                    conditional_activity: legacy.result.conditional_activity,
                },
                legacy.metadata,
                legacy.stale_references,
                legacy.elisions,
            ))
        })
    }

    fn source_text_prefix_metadata_quote(
        &self,
        request: SourceReadPortRequest,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<client::SourceTextPrefixMetadataQuoteResult> {
        self.record(ObservedCall::SourceMetadataQuote(
            ObservedAnalyticCall::new(request, options),
        ));
        if let FakeOutcome::SourceMetadataQuotes {
            responses,
            pending,
            cancel_on_last,
        } = &self.outcome
        {
            let mut responses = responses.lock().expect("quote fixture lock");
            if let Some(response) = responses.pop_front() {
                let cancel = if responses.is_empty() {
                    cancel_on_last.clone()
                } else {
                    None
                };
                return Box::pin(async move {
                    if let Some(sender) = cancel {
                        sender.send(true).expect("quote owner subscribed");
                    }
                    response
                });
            }
            if let Some((started, dropped)) = pending {
                let started = Arc::clone(started);
                let drop_marker = DropMarker(Arc::clone(dropped));
                return Box::pin(async move {
                    let _drop_marker = drop_marker;
                    started.notify_one();
                    std::future::pending().await
                });
            }
        }
        Box::pin(async { Err(ClientPortError::Executor) })
    }

    fn source_read_lossless_text_prefix(
        &self,
        request: SourceReadPortRequest,
        maximum_text_bytes_per_chunk: u32,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<client::SourceTextPrefixReadResult> {
        self.record(ObservedCall::SourceReadLosslessPrefix {
            call: ObservedAnalyticCall::new(request.clone(), options),
            maximum_text_bytes: maximum_text_bytes_per_chunk,
        });
        if let FakeOutcome::SourcePrefixThenPending {
            responses,
            started,
            dropped,
        } = &self.outcome
        {
            if let Some(response) = responses
                .lock()
                .expect("fake prefix receipt lock")
                .pop_front()
            {
                return Box::pin(async move { Ok(response) });
            }
            let started = Arc::clone(started);
            let drop_marker = DropMarker(Arc::clone(dropped));
            return Box::pin(async move {
                let _drop_marker = drop_marker;
                started.notify_one();
                std::future::pending().await
            });
        }
        if let FakeOutcome::SourceReadPrefixSequence {
            responses,
            cancel_on_last_response,
        } = &self.outcome
        {
            let mut responses = responses
                .lock()
                .expect("fake prefix sequence is not poisoned");
            let outcome = responses
                .pop_front()
                .expect("fake prefix sequence is not exhausted");
            let cancel = if responses.is_empty() {
                cancel_on_last_response.clone()
            } else {
                None
            };
            return Box::pin(async move {
                if let Some(sender) = cancel {
                    sender
                        .send(true)
                        .expect("test cancellation owner remains subscribed");
                }
                outcome
            });
        }
        if let FakeOutcome::ContextSourceTrajectory { source, .. } = &self.outcome {
            let outcome = source.as_ref().clone();
            return Box::pin(async move {
                source_material_tests::prefix_text_fixture(
                    outcome?.result,
                    &request,
                    maximum_text_bytes_per_chunk,
                )
            });
        }
        let outcome = match &self.outcome {
            FakeOutcome::SourceRead(outcome)
            | FakeOutcome::BatchSourceRead {
                source: outcome, ..
            } => outcome.clone(),
            FakeOutcome::SourceReadSymbolResolution { source, .. } => source.as_ref().clone(),
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move {
            source_material_tests::prefix_legacy_fixture(
                outcome?,
                &request,
                maximum_text_bytes_per_chunk,
            )
        })
    }

    fn repository_catalog_page(
        &self,
        request: RepositoryCatalogPagePortRequest,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<RepositoryCatalogPage> {
        let catalog_request = request.clone();
        self.record(ObservedCall::RepositoryList(request));
        let outcome = match &self.outcome {
            FakeOutcome::RepositoryList(outcome) => outcome
                .clone()
                .and_then(|list| catalog_page_for_fixture(list, &catalog_request)),
            FakeOutcome::RepositoryCatalogPageSequence(outcomes) => outcomes
                .lock()
                .expect("fake catalog response sequence is not poisoned")
                .pop_front()
                .unwrap_or(Err(ClientPortError::Executor)),
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { outcome })
    }

    fn repository_status(
        &self,
        request: RepositoryStatusPortRequest,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<RepositoryStatus> {
        self.record(ObservedCall::RepositoryStatus(request));
        let outcome = match &self.outcome {
            FakeOutcome::RepositoryStatus(outcome) => outcome.clone(),
            FakeOutcome::Batch { status, .. } => status.as_ref().clone(),
            FakeOutcome::BatchGenerationRace { status, .. }
            | FakeOutcome::BatchLocateSequence { status, .. } => status.as_ref().clone(),
            FakeOutcome::BatchPlanChange { status, .. } => status.as_ref().clone(),
            FakeOutcome::BatchContextPack { status, .. } => status.as_ref().clone(),
            FakeOutcome::BatchSourceRead { status, .. } => status.as_ref().clone(),
            FakeOutcome::BatchPendingLocate { status } => status.as_ref().clone(),
            FakeOutcome::SymbolExplain(Ok(_))
            | FakeOutcome::SymbolExplainPerRequest(Ok(_))
            | FakeOutcome::SourceReadSymbolResolution { explain: Ok(_), .. } => {
                Ok(repository_status_response())
            }
            FakeOutcome::PlanChange(Ok(_)) => Ok(repository_status_response()),
            FakeOutcome::SourceFindSequence(_) | FakeOutcome::PendingSourceFind { .. } => {
                Ok(repository_status_response())
            }
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { outcome })
    }

    fn symbol_relationships(
        &self,
        request: SymbolRelationshipsPortRequest,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<SymbolRelationshipsPortResponse> {
        self.record(ObservedCall::SymbolRelationships(
            ObservedAnalyticCall::new(request, options),
        ));
        let outcome = match &self.outcome {
            FakeOutcome::SymbolRelationships(outcome) => outcome.clone(),
            FakeOutcome::ContextRelationshipEvidence { relationships, .. } => {
                Ok(relationships.clone())
            }
            FakeOutcome::SymbolRelationshipsSequence(outcomes) => outcomes
                .lock()
                .expect("fake relationships sequence is not poisoned")
                .pop_front()
                .expect("fake relationships sequence is not exhausted"),
            FakeOutcome::PlanChange(Ok(_)) | FakeOutcome::BatchPlanChange { .. } => {
                Ok(plan_relationships_response())
            }
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { outcome })
    }

    fn flow_trace(
        &self,
        request: FlowTracePortRequest,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<FlowTracePortResponse> {
        self.record(ObservedCall::FlowTrace(ObservedAnalyticCall::new(
            request, options,
        )));
        let outcome = match &self.outcome {
            FakeOutcome::FlowTrace(outcome) => outcome.clone(),
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { outcome })
    }

    fn architecture_cycles(
        &self,
        request: ArchitectureCyclesPortRequest,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<ArchitectureCyclesPortResponse> {
        self.record(ObservedCall::ArchitectureCycles(ObservedAnalyticCall::new(
            request, options,
        )));
        let outcome = match &self.outcome {
            FakeOutcome::ArchitectureCycles(outcome) => outcome.clone(),
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { outcome })
    }

    fn code_dead(
        &self,
        request: CodeDeadPortRequest,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<CodeDeadPortResponse> {
        self.record(ObservedCall::CodeDead(ObservedAnalyticCall::new(
            request, options,
        )));
        let outcome = match &self.outcome {
            FakeOutcome::CodeDead(outcome) => outcome.clone(),
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { outcome })
    }

    fn architecture_overview(
        &self,
        request: ArchitectureOverviewPortRequest,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<ArchitectureOverviewPortResponse> {
        self.record(ObservedCall::ArchitectureOverview(
            ObservedAnalyticCall::new(request, options),
        ));
        let outcome = match &self.outcome {
            FakeOutcome::ArchitectureOverview(outcome) => outcome.clone(),
            FakeOutcome::PlanChange(Ok(_)) | FakeOutcome::BatchPlanChange { .. } => {
                Ok(plan_architecture_response())
            }
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { outcome })
    }

    fn tests_select(
        &self,
        request: TestsSelectPortRequest,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<TestsSelectPortResponse> {
        self.record(ObservedCall::TestsSelect(ObservedAnalyticCall::new(
            request, options,
        )));
        let outcome = match &self.outcome {
            FakeOutcome::TestsSelect(outcome) => outcome.clone(),
            FakeOutcome::PlanChange(Ok(_)) | FakeOutcome::BatchPlanChange { .. } => {
                Ok(plan_tests_response())
            }
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { outcome })
    }

    fn change_impact(
        &self,
        request: ChangeImpactPortRequest,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<ChangeImpactPortResponse> {
        self.record(ObservedCall::ChangeImpact(ObservedAnalyticCall::new(
            request, options,
        )));
        let outcome = match &self.outcome {
            FakeOutcome::ChangeImpact(outcome) => outcome.clone(),
            FakeOutcome::PlanChange(Ok(_)) | FakeOutcome::BatchPlanChange { .. } => {
                Ok(plan_impact_response())
            }
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { outcome })
    }

    fn plan_change(
        &self,
        request: PlanChangePortRequest,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<PlanChangePortResponse> {
        self.record(ObservedCall::PlanChange(ObservedAnalyticCall::new(
            request, options,
        )));
        let outcome = match &self.outcome {
            FakeOutcome::PlanChange(outcome) => outcome.clone(),
            FakeOutcome::BatchPlanChange { plan_change, .. } => plan_change.as_ref().clone(),
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { outcome })
    }

    fn history_compare(
        &self,
        request: HistoryComparePortRequest,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<HistoryComparePortResponse> {
        self.record(ObservedCall::HistoryCompare(ObservedAnalyticCall::new(
            request, options,
        )));
        let outcome = match &self.outcome {
            FakeOutcome::HistoryCompare(outcome) => outcome.clone(),
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { outcome })
    }

    fn query_advanced(
        &self,
        request: QueryAdvancedPortRequest,
        options: client::RequestOptions,
        _cancellation: RequestCancellation,
    ) -> ClientPortFuture<QueryAdvancedPortResponse> {
        self.record(ObservedCall::QueryAdvanced(ObservedAnalyticCall::new(
            request, options,
        )));
        let outcome = match &self.outcome {
            FakeOutcome::QueryAdvanced(outcome) => outcome.clone(),
            FakeOutcome::QueryAdvancedSequence(outcomes) => outcomes
                .lock()
                .expect("fake advanced sequence is not poisoned")
                .pop_front()
                .expect("fake advanced sequence is not exhausted"),
            _ => Err(ClientPortError::Executor),
        };
        Box::pin(async move { outcome })
    }
}

struct Harness {
    executor: FirstSliceToolExecutor<FakePort>,
    calls: Arc<Mutex<Vec<ObservedCall>>>,
    call_count: Arc<AtomicUsize>,
    prepare_count: Arc<AtomicUsize>,
}

impl Harness {
    fn new(outcome: FakeOutcome) -> Self {
        Self::with_prepare_delay(outcome, Duration::ZERO)
    }

    fn with_prepare_delay(outcome: FakeOutcome, prepare_delay: Duration) -> Self {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let call_count = Arc::new(AtomicUsize::new(0));
        let prepare_count = Arc::new(AtomicUsize::new(0));
        let port = FakePort {
            outcome,
            calls: Arc::clone(&calls),
            call_count: Arc::clone(&call_count),
            prepare_count: Arc::clone(&prepare_count),
            prepare_delay,
        };
        Self {
            executor: FirstSliceToolExecutor::new(port).expect("built-in errors are valid"),
            calls,
            call_count,
            prepare_count,
        }
    }

    fn with_cursor_key(outcome: FakeOutcome, cursor_key: [u8; 32]) -> Self {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let call_count = Arc::new(AtomicUsize::new(0));
        let prepare_count = Arc::new(AtomicUsize::new(0));
        let port = FakePort {
            outcome,
            calls: Arc::clone(&calls),
            call_count: Arc::clone(&call_count),
            prepare_count: Arc::clone(&prepare_count),
            prepare_delay: Duration::ZERO,
        };
        Self {
            executor: FirstSliceToolExecutor::with_cursor_key(port, cursor_key)
                .expect("built-in errors are valid"),
            calls,
            call_count,
            prepare_count,
        }
    }

    fn only_call(&self) -> ObservedCall {
        let calls = self
            .calls
            .lock()
            .expect("fake call recorder is not poisoned");
        assert_eq!(calls.len(), 1);
        calls[0].clone()
    }
}

fn cancellation() -> RequestCancellation {
    static SENDER: OnceLock<watch::Sender<bool>> = OnceLock::new();
    let sender = SENDER.get_or_init(|| watch::channel(false).0);
    RequestCancellation {
        receiver: sender.subscribe(),
    }
}

#[tokio::test]
async fn analytic_request_options_reach_the_port_unchanged() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let port = FakePort {
        outcome: FakeOutcome::CodeLocate(Err(ClientPortError::Executor)),
        calls: Arc::clone(&calls),
        call_count: Arc::new(AtomicUsize::new(0)),
        prepare_count: Arc::new(AtomicUsize::new(0)),
        prepare_delay: Duration::ZERO,
    };
    let options = client::RequestOptions::new().with_timeout(
        client::RequestTimeout::new(std::time::Duration::from_secs(7))
            .expect("fixture timeout is strictly positive"),
    );
    let request = CodeLocatePortRequest {
        kinds: None,
        repository: repository(),
        generation: ClientGenerationSelector::Active,
        query: "transport options".to_owned(),
        mode: LocateMode::Text,
        languages: Vec::new(),
        path_prefixes: Vec::new(),
        maximum_results: 3,
        page_offset: 0,
    };

    let _ = port.code_locate(request, options, cancellation()).await;

    let calls = calls.lock().expect("fake call recorder is not poisoned");
    let [ObservedCall::CodeLocate(call)] = calls.as_slice() else {
        panic!("code locate reaches the fake port exactly once");
    };
    assert_eq!(call.options, options);
}

#[test]
fn analytical_budget_lowers_every_public_resource_dimension() {
    let ceiling = BudgetLimits::server_ceiling().maximums();
    let requested = ResponseBudget {
        max_results: Some(3),
        max_tokens: Some(100),
        max_source_bytes: Some(256),
        max_traversal_facts: Some(4),
        max_depth: Some(2),
        max_paths: Some(5),
        timeout_ms: Some(10),
        evidence_level: None,
    };
    let budget = AnalyticalBudget::new(Some(&requested)).expect("public budget is representable");
    let maximums = budget.limits.maximums();

    assert_eq!(maximums.rows, ceiling.rows);
    assert_eq!(maximums.results, 3);
    assert_eq!(maximums.tokens, 100);
    assert_eq!(maximums.actual_tokens, ceiling.actual_tokens);
    assert_eq!(maximums.source_bytes, 256);
    assert_eq!(maximums.traversal_facts, 4);
    assert_eq!(maximums.depth, 2);
    assert_eq!(maximums.paths, 5);
    assert_eq!(maximums.json_bytes, ceiling.json_bytes);
    assert_eq!(maximums.memory_bytes, ceiling.memory_bytes);
    assert_eq!(maximums.time_ms, 10);

    let timeout = budget
        .options
        .timeout()
        .expect("effective budget carries an explicit transport timeout");
    assert_eq!(
        timeout.duration(),
        Duration::from_millis(10) + ANALYTICAL_TRANSPORT_OVERHEAD
    );
    let transported = budget
        .options
        .effective_budget()
        .expect("effective budget reaches the daemon")
        .limits();
    assert_eq!(transported.rows, maximums.rows);
    assert_eq!(transported.edges, maximums.traversal_facts);
    assert_eq!(transported.results, maximums.results);
    assert_eq!(transported.source_bytes, maximums.source_bytes);
    assert_eq!(transported.json_bytes, maximums.json_bytes);
    assert_eq!(transported.estimated_tokens, maximums.tokens);
    assert_eq!(transported.memory_bytes, maximums.memory_bytes);
    assert_eq!(
        transported.duration,
        Duration::from_millis(maximums.time_ms)
    );
    assert_eq!(transported.depth, Some(maximums.depth));
    assert_eq!(transported.paths, Some(maximums.paths));

    let source_limited = AnalyticalBudget::with_source_limit(Some(&requested), Some(128))
        .expect("top-level source limit is representable");
    assert_eq!(source_limited.limits.maximums().source_bytes, 128);
}

#[test]
fn context_evidence_options_use_the_reserved_json_envelope_for_daemon_tokens() {
    let reservation = BudgetCharge {
        rows: 23,
        results: 7,
        tokens: 211,
        actual_tokens: 0,
        source_bytes: 307,
        traversal_facts: 11,
        depth: 3,
        paths: 5,
        json_bytes: 4_096,
        memory_bytes: 8_192,
        time_ms: 17,
    };
    for time_ms in [
        reservation.time_ms,
        BudgetLimits::server_ceiling().maximums().time_ms,
    ] {
        let reservation = BudgetCharge {
            time_ms,
            ..reservation
        };
        let options = context_evidence::context_evidence_options(reservation)
            .expect("complete parent reservation is valid");
        let transported = options
            .effective_budget()
            .expect("child request carries an explicit budget")
            .limits();

        assert_eq!(transported.rows, reservation.rows);
        assert_eq!(transported.edges, reservation.traversal_facts);
        assert_eq!(transported.results, reservation.results);
        assert_eq!(transported.source_bytes, reservation.source_bytes);
        assert_eq!(transported.json_bytes, reservation.json_bytes);
        assert_eq!(
            transported.estimated_tokens,
            reservation.tokens.max(reservation.json_bytes)
        );
        assert_eq!(transported.memory_bytes, reservation.memory_bytes);
        assert_eq!(
            transported.duration,
            Duration::from_millis(reservation.time_ms).min(ANALYTICAL_WORK_DURATION)
        );
        assert_eq!(transported.depth, Some(reservation.depth));
        assert_eq!(transported.paths, Some(reservation.paths));
        assert_eq!(
            options
                .timeout()
                .expect("child request carries a bounded transport deadline")
                .duration(),
            (Duration::from_millis(reservation.time_ms) + ANALYTICAL_TRANSPORT_OVERHEAD)
                .min(client::RequestTimeout::MAXIMUM)
        );
    }
}

#[test]
fn streamed_source_budget_preserves_omitted_and_explicit_duration_provenance() {
    let omitted = AnalyticalBudget::new_source(None).unwrap();
    assert!(omitted.options.timeout().is_none());
    assert_eq!(
        omitted
            .options
            .effective_budget()
            .unwrap()
            .source_verification_duration_explicit(),
        Some(false)
    );
    for milliseconds in [2_000_u64, 5_000, 60_000] {
        let requested: ResponseBudget =
            serde_json::from_value(json!({"timeout_ms": milliseconds})).unwrap();
        let explicit = AnalyticalBudget::new_source(Some(&requested)).unwrap();
        assert_eq!(
            explicit
                .options
                .effective_budget()
                .unwrap()
                .source_verification_duration_explicit(),
            Some(true)
        );
        let admitted = milliseconds.min(BudgetLimits::server_ceiling().maximums().time_ms);
        assert_eq!(
            explicit.options.timeout().unwrap().duration(),
            (Duration::from_millis(admitted) + ANALYTICAL_TRANSPORT_OVERHEAD)
                .min(client::RequestTimeout::MAXIMUM)
        );
        assert_eq!(
            explicit
                .options
                .effective_budget()
                .unwrap()
                .limits()
                .duration,
            Duration::from_millis(admitted).min(client::EffectiveBudget::MAXIMUM_DURATION)
        );
        assert_eq!(explicit.limits.maximums().time_ms, admitted);
        if milliseconds > BudgetLimits::server_ceiling().maximums().time_ms {
            assert!(explicit.limits.maximums().time_ms < milliseconds);
        }
        let ordinary = AnalyticalBudget::new(Some(&requested)).unwrap();
        assert_eq!(ordinary.limits.maximums().time_ms, admitted);
        assert_eq!(
            ordinary
                .options
                .effective_budget()
                .unwrap()
                .limits()
                .duration,
            Duration::from_millis(admitted).min(Duration::from_secs(2))
        );
        assert_eq!(
            ordinary.options.timeout().unwrap().duration(),
            (Duration::from_millis(admitted) + ANALYTICAL_TRANSPORT_OVERHEAD)
                .min(client::RequestTimeout::MAXIMUM)
        );
    }
    let ordinary = AnalyticalBudget::new(None).unwrap();
    assert!(ordinary.options.timeout().is_some());
    assert_eq!(
        ordinary
            .options
            .effective_budget()
            .unwrap()
            .limits()
            .duration,
        Duration::from_secs(2)
    );
    assert_eq!(
        omitted
            .options
            .effective_budget()
            .unwrap()
            .limits()
            .duration,
        Duration::from_secs(2)
    );
    assert_eq!(
        ordinary
            .options
            .effective_budget()
            .unwrap()
            .source_verification_duration_explicit(),
        None
    );
}

#[test]
fn measured_streamed_source_success_retains_elapsed_time_without_an_implicit_deadline() {
    #[derive(Clone, serde::Serialize)]
    struct Measured {
        usage: UsageSummary,
    }
    let output = Measured {
        usage: serde_json::from_value(json!({
            "rows":0,"edges":0,"source_bytes":0,"json_bytes":0,"estimated_tokens":0,
            "wall_time_ms":0,"cache_status":"not_applicable","trace_id":"source-duration-control"
        }))
        .unwrap(),
    };
    let elapsed = Duration::from_millis(BudgetLimits::server_ceiling().maximums().time_ms + 1);
    let started = Instant::now().checked_sub(elapsed).unwrap();
    let response = serialize_measured_source_success(
        output.clone(),
        started,
        AnalyticalBudget::new_source(None).unwrap(),
        |value| &mut value.usage,
    )
    .unwrap();
    assert!(
        response["usage"]["wall_time_ms"].as_u64().unwrap()
            >= u64::try_from(elapsed.as_millis()).unwrap()
    );
    let requested: ResponseBudget = serde_json::from_value(json!({"timeout_ms": 2000})).unwrap();
    assert!(
        serialize_measured_source_success(
            output.clone(),
            started,
            AnalyticalBudget::new_source(Some(&requested)).unwrap(),
            |value| &mut value.usage
        )
        .is_err()
    );
    assert!(
        serialize_measured_success(output, started, BudgetLimits::server_ceiling(), |value| {
            &mut value.usage
        })
        .is_err()
    );
}

#[test]
fn inclusive_analytical_allowance_preserves_explicit_and_server_duration_limits() {
    #[derive(Clone, serde::Serialize)]
    struct Measured {
        usage: UsageSummary,
    }
    let output = Measured {
        usage: serde_json::from_value(json!({
            "rows":0,"edges":0,"source_bytes":0,"json_bytes":0,"estimated_tokens":0,
            "wall_time_ms":0,"cache_status":"not_applicable","trace_id":"inclusive-duration"
        }))
        .unwrap(),
    };
    let omitted = AnalyticalBudget::new(None).unwrap();
    assert_eq!(omitted.limits.maximums().time_ms, 30_000);
    assert_eq!(
        omitted.options.timeout().unwrap().duration(),
        Duration::from_secs(30)
    );
    assert_eq!(
        omitted
            .options
            .effective_budget()
            .unwrap()
            .limits()
            .duration,
        Duration::from_secs(2)
    );
    let elapsed = Duration::from_millis(2_500);
    let started = Instant::now().checked_sub(elapsed).unwrap();
    let response = serialize_measured_success(output.clone(), started, omitted.limits, |value| {
        &mut value.usage
    })
    .expect("the inclusive allowance admits response work after the old two-second ceiling");
    assert!(response["usage"]["wall_time_ms"].as_u64().unwrap() >= 2_500);

    let requested: ResponseBudget = serde_json::from_value(json!({"timeout_ms":2000})).unwrap();
    let explicit = AnalyticalBudget::new(Some(&requested)).unwrap();
    assert_eq!(explicit.limits.maximums().time_ms, 2_000);
    assert_eq!(
        explicit.options.timeout().unwrap().duration(),
        Duration::from_secs(3)
    );
    assert_eq!(
        explicit
            .options
            .effective_budget()
            .unwrap()
            .limits()
            .duration,
        Duration::from_secs(2)
    );
    let error = serialize_measured_success(output.clone(), started, explicit.limits, |value| {
        &mut value.usage
    })
    .expect_err("an explicit lower duration still refuses the same elapsed work");
    let observed =
        assert_measured_budget_error(error.public_error().unwrap(), "wall_time_ms", 2_000);
    assert!(observed >= 2_500);

    let started = Instant::now()
        .checked_sub(Duration::from_millis(30_001))
        .unwrap();
    let error =
        serialize_measured_success(output, started, omitted.limits, |value| &mut value.usage)
            .expect_err("omitting a budget cannot disable the inclusive server ceiling");
    let observed =
        assert_measured_budget_error(error.public_error().unwrap(), "wall_time_ms", 30_000);
    assert!(observed >= 30_001);
}

#[test]
fn final_serialization_reports_the_actual_exceeded_resource() {
    #[derive(Clone, serde::Serialize)]
    struct Measured {
        usage: UsageSummary,
    }
    let output = Measured {
        usage: serde_json::from_value(json!({
            "rows":1,"edges":1,"source_bytes":1,"json_bytes":0,"estimated_tokens":0,
            "wall_time_ms":0,"cache_status":"not_applicable","trace_id":"final-resource"
        }))
        .unwrap(),
    };
    for resource in ["rows", "edges", "source_bytes", "json_bytes", "tokens"] {
        let mut maximums = BudgetLimits::server_ceiling().maximums();
        match resource {
            "rows" => maximums.rows = 0,
            "edges" => maximums.traversal_facts = 0,
            "source_bytes" => maximums.source_bytes = 0,
            "json_bytes" => maximums.json_bytes = 0,
            "tokens" => maximums.tokens = 0,
            _ => unreachable!("the test covers the closed final resource dimensions"),
        }
        let error = serialize_measured_success(
            output.clone(),
            Instant::now(),
            BudgetLimits::from_maximums(maximums),
            |value| &mut value.usage,
        )
        .expect_err("each final resource ceiling remains enforced");
        let observed = assert_measured_budget_error(error.public_error().unwrap(), resource, 0);
        if matches!(resource, "rows" | "edges" | "source_bytes") {
            assert_eq!(observed, 1);
        } else {
            assert!(observed > 1);
        }
    }
    let mut maximums = BudgetLimits::server_ceiling().maximums();
    maximums.rows = 0;
    maximums.traversal_facts = 0;
    let error = serialize_measured_success(
        output,
        Instant::now(),
        BudgetLimits::from_maximums(maximums),
        |value| &mut value.usage,
    )
    .expect_err("multiple exceeded limits preserve deterministic precedence");
    assert_eq!(
        assert_measured_budget_error(error.public_error().unwrap(), "rows", 0),
        1
    );
}

#[test]
fn relationship_evidence_reserves_an_additive_share_for_each_composite_stage() {
    let reservation = BudgetCharge {
        rows: 1_856,
        results: 40,
        tokens: 4_096,
        actual_tokens: 0,
        source_bytes: 4_096,
        traversal_facts: 384,
        depth: 4,
        paths: 16,
        json_bytes: 163_840,
        memory_bytes: 163_840,
        time_ms: 2_000,
    };
    let direct = context_evidence::relationship_evidence_options(reservation, 0)
        .expect("direct symbol evidence reserves discovery and explanation shares");
    let with_three_lookups = context_evidence::relationship_evidence_options(reservation, 3)
        .expect("path evidence also budgets each anchor lookup");
    let direct = direct.effective_budget().expect("direct budget").limits();
    let with_three_lookups = with_three_lookups
        .effective_budget()
        .expect("lookup budget")
        .limits();

    assert_eq!(direct.rows, 928);
    assert_eq!(direct.results, 20);
    assert_eq!(direct.source_bytes, 2_048);
    assert_eq!(direct.edges, 192);
    assert_eq!(direct.paths, Some(8));
    assert_eq!(direct.json_bytes, 81_920);
    assert_eq!(direct.estimated_tokens, 81_920);
    assert_eq!(direct.memory_bytes, 81_920);
    assert_eq!(direct.depth, Some(4));
    assert_eq!(direct.duration, Duration::from_millis(2_000));

    assert_eq!(with_three_lookups.rows, 371);
    assert_eq!(with_three_lookups.results, 8);
    assert_eq!(with_three_lookups.source_bytes, 819);
    assert_eq!(with_three_lookups.edges, 76);
    assert_eq!(with_three_lookups.paths, Some(3));
    assert_eq!(with_three_lookups.json_bytes, 32_768);
    assert_eq!(with_three_lookups.estimated_tokens, 32_768);
    assert_eq!(with_three_lookups.memory_bytes, 32_768);
    assert_eq!(with_three_lookups.depth, Some(4));
    assert_eq!(with_three_lookups.duration, Duration::from_millis(2_000));
}

#[test]
fn context_evidence_budget_share_reclaims_unused_additive_capacity() {
    let reservation = BudgetCharge {
        rows: 1_856,
        results: 40,
        tokens: 4_096,
        actual_tokens: 0,
        source_bytes: 4_096,
        traversal_facts: 384,
        depth: 4,
        paths: 16,
        json_bytes: 163_840,
        memory_bytes: 163_840,
        time_ms: 2_000,
    };
    let discovery_usage = BudgetCharge {
        rows: 131,
        results: 3,
        tokens: 512,
        actual_tokens: 0,
        source_bytes: 0,
        traversal_facts: 131,
        depth: 2,
        paths: 0,
        json_bytes: 16_384,
        memory_bytes: 8_192,
        time_ms: 25,
    };
    let first = context_evidence::context_evidence_budget_share(reservation, discovery_usage, 3)
        .expect("three explanations receive positive shares");
    assert_eq!(first.traversal_facts, 84);
    assert_eq!(first.depth, reservation.depth);
    assert_eq!(first.time_ms, reservation.time_ms);

    let after_underuse = BudgetCharge {
        rows: discovery_usage.rows + 100,
        results: discovery_usage.results + 1,
        tokens: discovery_usage.tokens + 128,
        actual_tokens: 0,
        source_bytes: discovery_usage.source_bytes,
        traversal_facts: discovery_usage.traversal_facts + 40,
        depth: reservation.depth,
        paths: discovery_usage.paths,
        json_bytes: discovery_usage.json_bytes + 4_096,
        memory_bytes: discovery_usage.memory_bytes + 2_048,
        time_ms: 40,
    };
    let second = context_evidence::context_evidence_budget_share(reservation, after_underuse, 2)
        .expect("later explanations reclaim unused capacity");
    assert_eq!(second.traversal_facts, 106);
    assert!(second.traversal_facts > first.traversal_facts);
    assert!(after_underuse.rows + second.rows * 2 <= reservation.rows);
    assert!(after_underuse.results + second.results * 2 <= reservation.results);
    assert!(after_underuse.source_bytes + second.source_bytes * 2 <= reservation.source_bytes);
    assert!(
        after_underuse.traversal_facts + second.traversal_facts * 2 <= reservation.traversal_facts
    );
    assert!(after_underuse.paths + second.paths * 2 <= reservation.paths);
    assert!(after_underuse.json_bytes + second.json_bytes * 2 <= reservation.json_bytes);
    assert!(after_underuse.memory_bytes + second.memory_bytes * 2 <= reservation.memory_bytes);
}

#[test]
fn source_evidence_divides_scanned_rows_across_composite_calls() {
    let reservation = BudgetCharge {
        rows: 225,
        results: 4,
        tokens: 512,
        actual_tokens: 0,
        source_bytes: 2_048,
        traversal_facts: 16,
        depth: 4,
        paths: 1,
        json_bytes: 16_384,
        memory_bytes: 16_384,
        time_ms: 2_000,
    };
    let direct = context_evidence::source_evidence_options(reservation, 0)
        .expect("direct symbol evidence has two transport calls");
    let with_three_lookups = context_evidence::source_evidence_options(reservation, 3)
        .expect("path evidence also budgets each anchor lookup");

    assert_eq!(
        direct
            .effective_budget()
            .expect("direct budget")
            .limits()
            .rows,
        112
    );
    assert_eq!(
        with_three_lookups
            .effective_budget()
            .expect("lookup budget")
            .limits()
            .rows,
        45
    );
}

#[test]
fn omitted_analytical_budget_transports_the_complete_server_ceiling() {
    let budget = AnalyticalBudget::new(None).expect("server ceiling is representable");
    assert_eq!(budget.limits, BudgetLimits::server_ceiling());
    assert_eq!(
        budget
            .options
            .effective_budget()
            .expect("omitted public budget still has a server-owned ceiling")
            .limits()
            .results,
        BudgetLimits::server_ceiling().maximums().results
    );
    assert_eq!(
        budget
            .options
            .timeout()
            .expect("server ceiling supplies the transport timeout")
            .duration(),
        (Duration::from_millis(BudgetLimits::server_ceiling().maximums().time_ms)
            + ANALYTICAL_TRANSPORT_OVERHEAD)
            .min(client::RequestTimeout::MAXIMUM)
    );
    assert_eq!(
        budget.options.effective_budget().unwrap().limits().duration,
        Duration::from_secs(2)
    );
}

#[test]
fn batch_child_budget_preserves_results_without_transporting_public_tokens() {
    let budget = ResponseBudget {
        max_results: Some(1_000),
        max_tokens: Some(3_000),
        max_source_bytes: None,
        max_traversal_facts: None,
        max_depth: None,
        max_paths: None,
        timeout_ms: Some(1_000),
        evidence_level: None,
    };
    let mut default_arguments = Map::new();
    apply_child_budget(BatchTool::CodeLocate, &budget, &mut default_arguments)
        .expect("default locate budget is representable");
    assert_eq!(
        default_arguments["budget"]["max_results"],
        json!(20),
        "the standalone default is narrower than the shared batch ceiling"
    );
    assert_eq!(
        default_arguments["budget"].get("max_tokens"),
        None,
        "the aggregate token limit is enforced against the mapped child envelope"
    );

    let mut explicit_arguments = Map::from_iter([("max_results".to_owned(), json!(7))]);
    apply_child_budget(BatchTool::CodeLocate, &budget, &mut explicit_arguments)
        .expect("explicit locate limit is representable");
    assert_eq!(explicit_arguments["budget"]["max_results"], json!(7));

    let mut explain_arguments = Map::new();
    apply_child_budget(BatchTool::SymbolExplain, &budget, &mut explain_arguments)
        .expect("symbol explain budget is representable");
    assert_eq!(explain_arguments["budget"].get("max_tokens"), None);

    let mut architecture_arguments = Map::new();
    apply_child_budget(
        BatchTool::ArchitectureOverview,
        &budget,
        &mut architecture_arguments,
    )
    .expect("architecture overview budget is representable");
    assert_eq!(
        architecture_arguments["budget"].get("max_tokens"),
        None,
        "the parent ledger accounts the mapped architecture envelope"
    );
}

#[test]
fn batch_profile_injection_uses_the_registry_wire_field() {
    let mut locate = Map::new();
    apply_child_profile(
        BatchTool::CodeLocate,
        ResponseProfile::Standard,
        &mut locate,
    )
    .expect("code.locate supports the standard representation");
    assert_eq!(locate["response_profile"], json!("standard"));

    let mut impact = Map::new();
    apply_child_profile(
        BatchTool::ChangeImpact,
        ResponseProfile::Evidence,
        &mut impact,
    )
    .expect("change.impact supports the evidence representation");
    assert_eq!(impact["profile"], json!("evidence"));

    let mut source = Map::new();
    apply_child_profile(
        BatchTool::SourceRead,
        ResponseProfile::Evidence,
        &mut source,
    )
    .expect("source.read supports the evidence representation");
    assert_eq!(source["response_profile"], json!("evidence"));
}

#[test]
fn final_serialization_enforces_exact_byte_and_conservative_token_boundaries() {
    let unsupported = PublicError::builder(ErrorCode::UnsupportedCapability, UNSUPPORTED_MESSAGE)
        .build()
        .expect("static unsupported error is valid");
    let input: CodeLocateInput = decode_input(Map::from_iter([
        (
            "repository".to_owned(),
            json!({"repository_id": repository()}),
        ),
        ("query".to_owned(), json!("publish")),
    ]))
    .expect("fixture input decodes");
    let request = normalize_code_locate(input, &unsupported, &normalization_error())
        .expect("fixture input normalizes");
    let output = map_code_locate(locate_response(), &request, None).expect("fixture output maps");
    let measured = serialize_measured_read_success(
        output.clone(),
        Instant::now(),
        BudgetLimits::server_ceiling(),
    )
    .expect("server ceiling admits the fixture");
    let exact_bytes = measured["usage"]["json_bytes"]
        .as_u64()
        .expect("measured usage contains exact JSON bytes");
    assert!(exact_bytes > 1);

    let mut exact = BudgetLimits::server_ceiling().maximums();
    exact.json_bytes = exact_bytes;
    exact.tokens = exact_bytes;
    serialize_measured_read_success(
        output.clone(),
        Instant::now(),
        BudgetLimits::from_maximums(exact),
    )
    .expect("the exact byte and conservative token boundaries are inclusive");

    let mut below_bytes = exact;
    below_bytes.json_bytes = exact_bytes - 1;
    let error = serialize_measured_read_success(
        output.clone(),
        Instant::now(),
        BudgetLimits::from_maximums(below_bytes),
    )
    .expect_err("one byte above the response ceiling is rejected");
    let observed = assert_measured_budget_error(
        error
            .public_error()
            .expect("byte exhaustion is a checked budget error"),
        "json_bytes",
        exact_bytes - 1,
    );
    assert_eq!(observed, exact_bytes);

    let mut below_tokens = exact;
    below_tokens.tokens = exact_bytes - 1;
    let error = serialize_measured_read_success(
        output,
        Instant::now(),
        BudgetLimits::from_maximums(below_tokens),
    )
    .expect_err("one byte above the conservative token ceiling is rejected");
    let observed = assert_measured_budget_error(
        error
            .public_error()
            .expect("token exhaustion is a checked budget error"),
        "tokens",
        exact_bytes - 1,
    );
    assert_eq!(observed, exact_bytes);
}

#[test]
fn context_pack_budget_exhaustion_is_a_checked_public_error() {
    let unsupported = PublicError::builder(ErrorCode::UnsupportedCapability, UNSUPPORTED_MESSAGE)
        .build()
        .expect("static unsupported error is valid");
    let error = map_context_pack_service_error(
        ContextPackServiceError::BudgetExceeded,
        &unsupported,
        &unsupported,
    );

    assert_canonical_budget_error(
        error
            .public_error()
            .expect("budget exhaustion remains a checked public error"),
    );
}

async fn execute(
    executor: &impl ToolExecutor,
    tool: VerticalTool,
    arguments: Value,
) -> Result<Map<String, Value>, ToolExecutionError> {
    execute_as(executor, tool, arguments, ExposureProfile::Developer).await
}

async fn execute_as(
    executor: &impl ToolExecutor,
    tool: VerticalTool,
    arguments: Value,
    exposure_profile: ExposureProfile,
) -> Result<Map<String, Value>, ToolExecutionError> {
    let Value::Object(arguments) = arguments else {
        panic!("test arguments are objects");
    };
    executor
        .execute(tool, arguments, exposure_profile, cancellation())
        .await
}

fn decode<T: DeserializeOwned>(output: Map<String, Value>) -> T {
    serde_json::from_value(Value::Object(output)).expect("mapped output satisfies its wire type")
}

fn decode_current_analysis<T: DeserializeOwned>(mut output: Map<String, Value>) -> T {
    output.insert("schema_version".to_owned(), Value::String("1.1".to_owned()));
    decode(output)
}

fn normalize_measured_usage(output: &mut Map<String, Value>) {
    let Some(Value::Object(usage)) = output.get_mut("usage") else {
        return;
    };
    for field in ["wall_time_ms", "json_bytes", "estimated_tokens"] {
        usage.insert(field.to_owned(), Value::from(0));
    }
}

fn repository() -> RepositoryId {
    RepositoryId::from_bytes([1; 16])
}

fn operation() -> OperationId {
    OperationId::from_bytes([2; 16])
}

fn second_operation() -> OperationId {
    OperationId::from_bytes([10; 16])
}

fn parent_generation() -> GenerationId {
    GenerationId::from_bytes([3; 20])
}

fn generation() -> GenerationId {
    GenerationId::from_bytes([4; 20])
}

fn symbol() -> SymbolId {
    SymbolId::from_bytes([5; 20])
}

fn missing_symbol() -> SymbolId {
    SymbolId::from_bytes([6; 20])
}

fn file() -> FileId {
    FileId::from_bytes([7; 20])
}

fn analysis_unit() -> FactId {
    FactId::from_bytes([8; 20])
}

fn content_hash() -> ContentHash {
    ContentHash::from_bytes([8; 32])
}

fn source_reference(
    start: u64,
    end: u64,
    start_line: u64,
    end_line: u64,
) -> client::SourceReference {
    client::SourceReference::new(
        repository(),
        generation(),
        file(),
        start..end,
        content_hash(),
        Some(start_line..=end_line),
    )
    .expect("test source reference is valid")
}

fn source_reference_without_lines(start: u64, end: u64) -> client::SourceReference {
    client::SourceReference::new(
        repository(),
        generation(),
        file(),
        start..end,
        content_hash(),
        None,
    )
    .expect("test source reference is valid")
}

fn wire_source_reference(start: u64, end: u64, start_line: u64, end_line: u64) -> SourceRef {
    wire_source_reference_for(repository(), generation(), start, end, start_line, end_line)
}

fn wire_source_reference_for(
    repository: RepositoryId,
    generation: GenerationId,
    start: u64,
    end: u64,
    start_line: u64,
    end_line: u64,
) -> SourceRef {
    SourceRef::new(
        repository,
        generation,
        SourceSpan::new(file(), start, end).expect("test span is valid"),
        content_hash(),
        Some(LineRange::new(start_line, end_line).expect("test lines are valid")),
    )
}

fn schema_valid_invalid_inputs() -> Vec<(VerticalTool, Value)> {
    let exact = wire_source_reference(5, 10, 2, 2);
    vec![
        (
            VerticalTool::RepoIndex,
            json!({"root": "C:/fixture\0invalid"}),
        ),
        (
            VerticalTool::CodeLocate,
            json!({
                "repository": {"repository_id": repository()},
                "query": "publish",
                "languages": ["rust/lang"]
            }),
        ),
        (
            VerticalTool::CodeLocate,
            json!({
                "repository": {"repository_id": repository()},
                "query": "publish",
                "scope": {"paths": ["../src"]}
            }),
        ),
        (
            VerticalTool::SourceRead,
            json!({
                "repository": {"repository_id": repository()},
                "references": [{
                    "source_ref": wire_source_reference_for(
                        RepositoryId::from_bytes([9; 16]),
                        generation(),
                        5,
                        10,
                        2,
                        2,
                    )
                }]
            }),
        ),
        (
            VerticalTool::SourceRead,
            json!({
                "repository": {"repository_id": repository()},
                "generation": generation(),
                "references": [{
                    "source_ref": wire_source_reference_for(
                        repository(),
                        parent_generation(),
                        5,
                        10,
                        2,
                        2,
                    )
                }]
            }),
        ),
        (
            VerticalTool::SourceRead,
            json!({
                "repository": {"repository_id": repository()},
                "references": [
                    {"source_ref": exact.clone()},
                    {
                        "source_ref": wire_source_reference_for(
                            repository(),
                            parent_generation(),
                            10,
                            15,
                            3,
                            3,
                        )
                    }
                ]
            }),
        ),
        (
            VerticalTool::SourceRead,
            json!({
                "repository": {"repository_id": repository()},
                "references": [
                    {"source_ref": exact.clone()},
                    {"source_ref": exact}
                ]
            }),
        ),
    ]
}

fn usage(results: u64, source_bytes: u64) -> QueryUsage {
    QueryUsage {
        rows: 11,
        edges: 3,
        results,
        source_bytes,
        json_bytes: 512,
        estimated_tokens: 64,
        token_accounting: None,
        memory_bytes: None,
        elapsed_micros: 1_001,
    }
}

fn context(results: u64, source_bytes: u64) -> QueryContext {
    QueryContext {
        repository: repository(),
        generation: generation(),
        parent_generation: Some(parent_generation()),
        active_generation: true,
        structural_freshness: client::QueryFreshness::Current,
        semantic_freshness: client::QueryFreshness::Current,
        tier: ClientTier::TierC,
        coverage_status: ClientCoverage::Complete,
        skipped_inputs: 0,
        coverage_gaps: Vec::new(),
        omitted_coverage_gap_groups: 0,
        language_coverage: None,
        usage: usage(results, source_bytes),
    }
}

fn complete_execution() -> ClientResultCompleteness {
    ClientResultCompleteness {
        state: ClientResultCompletenessState::Complete,
        limiting_resources: Vec::new(),
        continuation: client::ContinuationAvailability::NotApplicable,
        guidance: Vec::new(),
    }
}

fn pageable_execution(resource: client::LimitingResourceKind) -> ClientResultCompleteness {
    ClientResultCompleteness {
        state: ClientResultCompletenessState::Truncated,
        limiting_resources: vec![client::LimitingResource {
            kind: resource,
            limit: None,
            observed: None,
        }],
        continuation: client::ContinuationAvailability::Available,
        guidance: vec![client::ContinuationGuidance::UseCursor],
    }
}

fn truncated_execution(
    resource: client::LimitingResourceKind,
    guidance: client::ContinuationGuidance,
) -> ClientResultCompleteness {
    ClientResultCompleteness {
        state: ClientResultCompletenessState::Truncated,
        limiting_resources: vec![client::LimitingResource {
            kind: resource,
            limit: None,
            observed: None,
        }],
        continuation: client::ContinuationAvailability::Unavailable,
        guidance: vec![guidance],
    }
}

fn unsupported_execution(resource: client::LimitingResourceKind) -> ClientResultCompleteness {
    ClientResultCompleteness {
        state: ClientResultCompletenessState::UnsupportedPartial,
        limiting_resources: vec![client::LimitingResource {
            kind: resource,
            limit: None,
            observed: None,
        }],
        continuation: client::ContinuationAvailability::Unavailable,
        guidance: vec![client::ContinuationGuidance::UnsupportedNoContinuation],
    }
}

fn assert_public_truncation<T>(output: &ReadEnvelope<T>, resource: ContractLimitingResourceKind) {
    assert!(output.truncated);
    assert_eq!(output.completeness.state, CompletenessState::Truncated);
    assert!(
        output
            .completeness
            .limiting_resources
            .iter()
            .any(|observed| observed.kind == resource)
    );
    assert_eq!(
        output.completeness.continuation,
        ContinuationAvailability::Unavailable
    );
    assert!(output.next_cursor.0.is_none());
}

fn assert_public_analysis_truncation<T>(
    output: &AnalysisReadEnvelope<T>,
    resource: ContractLimitingResourceKind,
) {
    assert!(output.truncated);
    assert_eq!(output.completeness.state, CompletenessState::Truncated);
    assert!(
        output
            .completeness
            .limiting_resources
            .iter()
            .any(|observed| observed.kind == resource)
    );
    assert_eq!(
        output.completeness.continuation,
        ContinuationAvailability::Unavailable
    );
    assert!(output.next_cursor.0.is_none());
}

fn metadata(trace_id: &str) -> ReadResponseMetadata {
    ReadResponseMetadata::new(
        "fixture".to_owned(),
        Freshness::Current,
        Freshness::Current,
        vec![LanguageCoverage {
            language: "rust".to_owned(),
            tier: AnalysisTier::C,
            status: IrCoverage::Complete,
        }],
        CacheStatus::Miss,
        trace_id.to_owned(),
        Vec::new(),
    )
}

fn operation_status(state: ClientOperationState) -> client::OperationStatus {
    client::OperationStatus {
        operation: operation(),
        state,
        revision: 9,
        completed_units: 4,
        total_units: 10,
        error: None,
        kind: OperationKind::RepositoryIndex,
        stage: OperationStage::Executing,
        plan_hash: [9; 32],
        detached: true,
        cancellation_requested: false,
        deadline_unix_ms: Some(1_800_000_000_000),
        lease_expires_unix_ms: None,
        recovery_class: RecoveryClass::NotApplicable,
    }
}

fn grouped_fact_work() -> RepositoryIncrementalFactWorkEvidence {
    let affected_files = RepositoryAffectedFileIds {
        total: 1,
        samples: vec![file()],
        complete: true,
    };
    let affected_analysis_units = RepositoryAffectedAnalysisUnitIds {
        total: 1,
        samples: vec![analysis_unit()],
        complete: true,
    };
    RepositoryIncrementalFactWorkEvidence {
        planned: RepositoryPlannedFactWorkCollection {
            groups: vec![
                RepositoryPlannedFactWorkGroup {
                    disposition: RepositoryFactWorkDisposition::Rebuild,
                    domain: RepositoryPlannedFactDomain::Body,
                    provider_pass: "lower".to_owned(),
                    cause: RepositoryFactWorkCause::DependencyClosure,
                    affected_files: affected_files.clone(),
                    affected_analysis_units: affected_analysis_units.clone(),
                },
                RepositoryPlannedFactWorkGroup {
                    disposition: RepositoryFactWorkDisposition::Reuse,
                    domain: RepositoryPlannedFactDomain::Syntax,
                    provider_pass: "parser".to_owned(),
                    cause: RepositoryFactWorkCause::CompleteDependencyMatch,
                    affected_files: affected_files.clone(),
                    affected_analysis_units: affected_analysis_units.clone(),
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
                    fact_count: 12,
                    affected_files: affected_files.clone(),
                    affected_analysis_units: affected_analysis_units.clone(),
                },
                RepositoryNormalizedFactWorkGroup {
                    disposition: RepositoryFactWorkDisposition::Reuse,
                    domain: RepositoryNormalizedFactDomain::Occurrences,
                    provider_pass: "parser".to_owned(),
                    cause: RepositoryFactWorkCause::CompleteDependencyMatch,
                    fact_count: 5,
                    affected_files,
                    affected_analysis_units,
                },
            ],
            total_groups: 2,
            complete: true,
        },
    }
}

fn clean_rebuild_fact_work() -> RepositoryIncrementalFactWorkEvidence {
    let affected_files = RepositoryAffectedFileIds {
        total: 1,
        samples: vec![file()],
        complete: true,
    };
    let affected_analysis_units = RepositoryAffectedAnalysisUnitIds {
        total: 1,
        samples: vec![analysis_unit()],
        complete: true,
    };
    RepositoryIncrementalFactWorkEvidence {
        planned: RepositoryPlannedFactWorkCollection {
            groups: vec![RepositoryPlannedFactWorkGroup {
                disposition: RepositoryFactWorkDisposition::Rebuild,
                domain: RepositoryPlannedFactDomain::Body,
                provider_pass: "lower".to_owned(),
                cause: RepositoryFactWorkCause::UserRequestedCleanRebuild,
                affected_files: affected_files.clone(),
                affected_analysis_units: affected_analysis_units.clone(),
            }],
            total_groups: 1,
            complete: true,
        },
        normalized: RepositoryNormalizedFactWorkCollection {
            groups: vec![RepositoryNormalizedFactWorkGroup {
                disposition: RepositoryFactWorkDisposition::Rebuild,
                domain: RepositoryNormalizedFactDomain::Entities,
                provider_pass: "lower".to_owned(),
                cause: RepositoryFactWorkCause::GenerationBoundLowering,
                fact_count: 12,
                affected_files,
                affected_analysis_units,
            }],
            total_groups: 1,
            complete: true,
        },
    }
}

fn locate_response() -> CodeLocatePortResponse {
    CodeLocatePortResponse::new(
        client::CodeLocate {
            conditional_activity: Vec::new(),
            context: context(1, 0),
            hits: vec![LocateHit {
                extracted_from: None,
                symbol: Some(symbol()),
                file: file(),
                identifier: "Publisher".to_owned(),
                qualified_name: "crate::Publisher".to_owned(),
                signature: None,
                signature_truncated: false,
                path: "src/lib.rs".to_owned(),
                kind: "struct".to_owned(),
                language: "rust".to_owned(),
                tier: ClientTier::TierC,
                generated: false,
                score: 990,
                source: Some(source_reference(4, 12, 2, 2)),
            }],
            matched_candidates: 1,
            truncated: false,
            next_page_offset: None,
            execution_completeness: complete_execution(),
        },
        metadata("trace-locate-1"),
        vec!["publish".to_owned()],
    )
}

fn conditional_locate_request() -> CodeLocatePortRequest {
    normalize_code_locate(
        decode_arguments(json!({
            "repository": {"repository_id": repository()}, "query": "publish"
        })),
        &normalization_error(),
        &normalization_error(),
    )
    .unwrap()
}

#[test]
fn locate_mapper_preserves_supplied_signature_without_expanding_leaf_source() {
    for signature in [
        "pub struct Publisher<T>".to_owned(),
        format!("{}λ", "a".repeat(4_094)),
    ] {
        let mut response = locate_response();
        response.result.hits[0].signature = Some(signature.clone());
        let expected_source =
            client_source_ref(response.result.hits[0].source.as_ref().unwrap()).unwrap();
        let output = map_code_locate(response, &conditional_locate_request(), None).unwrap();
        assert_eq!(
            output.data.matches[0].signature.as_deref(),
            Some(signature.as_str())
        );
        assert_eq!(
            output.data.matches[0].source_ref.as_ref(),
            Some(&expected_source)
        );
        assert!(
            output
                .warnings
                .iter()
                .all(|warning| warning.code.as_str() != "signature_truncated")
        );
    }
}

#[test]
fn locate_mapper_keeps_absent_signature_null() {
    let output = map_code_locate(locate_response(), &conditional_locate_request(), None).unwrap();
    assert!(output.data.matches[0].signature.is_none());
    assert_eq!(
        serde_json::to_value(&output.data).unwrap()["matches"][0]["signature"],
        Value::Null
    );
    assert!(
        output
            .warnings
            .iter()
            .all(|warning| warning.code.as_str() != "signature_truncated")
    );
}

#[test]
fn locate_mapper_rejects_malformed_or_unowned_signature_evidence() {
    for (signature, truncated, symbol_present, source_present) in [
        (Some(String::new()), false, true, true),
        (Some("pub\0struct Publisher".to_owned()), false, true, true),
        (Some("a".repeat(4_097)), false, true, true),
        (Some("pub struct Publisher".to_owned()), false, false, true),
        (Some("pub struct Publisher".to_owned()), false, true, false),
        (None, true, true, true),
    ] {
        let mut response = locate_response();
        let hit = &mut response.result.hits[0];
        hit.signature = signature;
        hit.signature_truncated = truncated;
        if !symbol_present {
            hit.symbol = None;
            hit.kind = "file".to_owned();
        }
        if !source_present {
            hit.source = None;
        }
        let error = map_code_locate(response, &conditional_locate_request(), None)
            .expect_err("malformed or unowned signature evidence must fail closed");
        assert_eq!(error.failure(), Some(ToolExecutionFailure::InvalidResponse));
    }
}

#[test]
fn locate_mapper_reports_truncated_signature_without_repository_text_in_warning() {
    let mut response = locate_response();
    let signature = "pub struct Publisher<";
    response.result.hits[0].signature = Some(signature.to_owned());
    response.result.hits[0].signature_truncated = true;
    let mut second_hit = response.result.hits[0].clone();
    second_hit.symbol = Some(SymbolId::from_bytes([41; 20]));
    second_hit.identifier = "Subscriber".to_owned();
    second_hit.qualified_name = "crate::Subscriber".to_owned();
    second_hit.signature = Some("pub struct Subscriber<".to_owned());
    second_hit.source = Some(source_reference(16, 24, 3, 3));
    response.result.hits.push(second_hit);
    response.result.matched_candidates = 2;
    response.result.context = context(2, 0);
    let output = map_code_locate(response, &conditional_locate_request(), None).unwrap();
    assert_eq!(output.data.matches[0].signature.as_deref(), Some(signature));
    let warnings = output
        .warnings
        .iter()
        .filter(|warning| warning.code.as_str() == "signature_truncated")
        .collect::<Vec<_>>();
    assert_eq!(warnings.len(), 1);
    assert!(!warnings[0].message.as_str().contains(signature));
    assert!(!warnings[0].message.as_str().contains("Subscriber"));
    assert!(!warnings[0].message.as_str().contains("src/lib.rs"));
    assert!(!output.truncated);
    assert_eq!(output.completeness.state, CompletenessState::Complete);
}

#[tokio::test]
async fn locate_mapper_signature_respects_existing_response_profiles() {
    let signature = "pub struct Publisher<T>";
    for (profile, expected) in [
        ("compact", Value::Null),
        ("standard", json!(signature)),
        ("evidence", json!(signature)),
    ] {
        let mut response = locate_response();
        response.result.hits[0].signature = Some(signature.to_owned());
        let harness = Harness::new(FakeOutcome::CodeLocate(Ok(response)));
        let output = execute(
            &harness.executor,
            VerticalTool::CodeLocate,
            json!({
                "repository": {"repository_id": repository()},
                "query": "publish",
                "response_profile": profile,
            }),
        )
        .await
        .expect("valid locate signature maps under each response profile");
        assert_eq!(output["data"]["matches"][0]["signature"], expected);
    }
}

fn conditional_source_request() -> SourceReadPortRequest {
    normalize_source_read(
        decode_arguments(json!({
            "repository": {"repository_id": repository()},
            "references": [{"source_ref": wire_source_reference(4, 12, 2, 2)}],
            "merge_overlaps": false, "include_line_numbers": true,
        })),
        &normalization_error(),
        &normalization_error(),
    )
    .unwrap()
}

fn conditional_assessment(
    basis: client::ConditionalActivityBasis,
    activity: client::ConditionalActivityState,
    source: Option<client::SourceReference>,
) -> client::ConditionalActivityAssessment {
    let proven = activity != client::ConditionalActivityState::Unproven;
    client::ConditionalActivityAssessment {
        result_index: 0,
        basis,
        activity,
        assessed_source_ref: source,
        inventory: proven.then(|| client::ConditionalActivityInventory {
            fact_id: FactId::from_bytes([21; 20]),
            parser_provenance_id: FactId::from_bytes([22; 20]),
            scope: client::ConditionalActivityScope {
                start_byte: 0,
                end_byte: 40,
            },
            complete: true,
        }),
        reason: (!proven).then_some(client::ConditionalActivityReason::NoInventory),
    }
}

#[test]
fn maps_conditional_definition_tokens_without_claiming_whole_procedure_activity() {
    for activity in [
        client::ConditionalActivityState::Active,
        client::ConditionalActivityState::Inactive,
        client::ConditionalActivityState::Unproven,
    ] {
        let mut response = locate_response();
        response.result.hits[0].language = "vba".into();
        response.result.conditional_activity = vec![conditional_assessment(
            client::ConditionalActivityBasis::DefinitionToken,
            activity,
            Some(source_reference(5, 6, 2, 2)),
        )];
        let output = map_code_locate(response, &conditional_locate_request(), None).unwrap();
        assert_eq!(
            output.data.matches[0]
                .source_ref
                .as_ref()
                .unwrap()
                .span()
                .start_byte(),
            4
        );
        assert_eq!(
            output.data.conditional_activity[0]
                .assessed_source_ref
                .0
                .as_ref()
                .unwrap()
                .span()
                .start_byte(),
            5
        );
        assert_eq!(
            output.data.conditional_activity[0]
                .assessed_source_ref
                .0
                .as_ref()
                .unwrap()
                .span()
                .end_byte(),
            6
        );
        assert_eq!(
            output
                .warnings
                .iter()
                .filter(|warning| warning.code.as_str() == "conditional_activity_unproven")
                .count(),
            usize::from(activity == client::ConditionalActivityState::Unproven)
        );
        if activity == client::ConditionalActivityState::Unproven {
            let warning = output
                .warnings
                .iter()
                .find(|warning| warning.code.as_str() == "conditional_activity_unproven")
                .unwrap();
            assert_eq!(
                warning.message.as_str(),
                "conditional activity unproven for 1 returned items"
            );
        }
    }
}

#[test]
fn locate_mapper_rejects_missing_extraneous_and_foreign_conditional_metadata() {
    let mut missing = locate_response();
    missing.result.hits[0].language = "vba".into();
    assert!(map_code_locate(missing, &conditional_locate_request(), None).is_err());
    let mut extra = locate_response();
    extra.result.conditional_activity = vec![conditional_assessment(
        client::ConditionalActivityBasis::DefinitionToken,
        client::ConditionalActivityState::Active,
        Some(source_reference(5, 6, 2, 2)),
    )];
    assert!(map_code_locate(extra, &conditional_locate_request(), None).is_err());
    let mut bad = locate_response();
    bad.result.hits[0].language = "vba".into();
    bad.result.conditional_activity = vec![conditional_assessment(
        client::ConditionalActivityBasis::DefinitionToken,
        client::ConditionalActivityState::Active,
        Some(
            client::SourceReference::new(
                repository(),
                generation(),
                FileId::from_bytes([55; 20]),
                5..6,
                content_hash(),
                None,
            )
            .unwrap(),
        ),
    )];
    assert!(map_code_locate(bad, &conditional_locate_request(), None).is_err());
}

#[test]
fn source_metadata_only_partiality_keeps_exact_chunks_and_requires_row_or_memory_truth() {
    for resource in [
        client::LimitingResourceKind::Rows,
        client::LimitingResourceKind::MemoryBytes,
    ] {
        let mut response = source_read_response(source_reference(4, 12, 2, 2));
        response.result.chunks[0].language = "visual-basic-classic".into();
        response.result.conditional_activity = vec![conditional_assessment(
            client::ConditionalActivityBasis::ReturnedRange,
            client::ConditionalActivityState::Unproven,
            Some(source_reference(4, 12, 2, 2)),
        )];
        response.result.conditional_activity[0].reason =
            Some(client::ConditionalActivityReason::ScanIncomplete);
        response.result.truncated = true;
        response.result.execution_completeness =
            truncated_execution(resource, client::ContinuationGuidance::NarrowScope);
        let original_chunks = response.result.chunks.clone();
        let output = map_source_read(response.clone(), &conditional_source_request()).unwrap();
        assert!(output.truncated);
        assert_eq!(output.data.total_source_bytes, 8);
        assert_eq!(
            output.data.chunks[0].content.as_bytes(),
            original_chunks[0].content
        );
        assert!(output.data.stale_references.is_empty());
        assert!(output.data.elisions.is_empty());
        assert_eq!(
            output.data.conditional_activity[0].reason.0,
            Some(ConditionalActivityReason::ScanIncomplete)
        );
        let missing_selector_request = normalize_source_read(
            decode_arguments(json!({
                "repository": {"repository_id": repository()},
                "references": [
                    {"source_ref": wire_source_reference(4, 12, 2, 2)},
                    {"source_ref": wire_source_reference(20, 24, 3, 3)}
                ],
                "merge_overlaps": false, "include_line_numbers": true,
            })),
            &normalization_error(),
            &normalization_error(),
        )
        .unwrap();
        assert!(
            map_source_read(response.clone(), &missing_selector_request).is_err(),
            "metadata-only truncation cannot hide a missing verified source chunk"
        );
        response.result.execution_completeness = truncated_execution(
            client::LimitingResourceKind::SourceBytes,
            client::ContinuationGuidance::NarrowScope,
        );
        assert!(map_source_read(response.clone(), &conditional_source_request()).is_err());
        response.result.execution_completeness = complete_execution();
        response.result.truncated = false;
        assert!(map_source_read(response, &conditional_source_request()).is_err());
    }
}

#[test]
fn source_activity_must_assess_the_expanded_chunk_not_the_selector() {
    let mut request = conditional_source_request();
    request.context_lines_before = 1;
    request.context_lines_after = 1;
    let mut response = source_read_response(source_reference(4, 12, 2, 2));
    let chunk = &mut response.result.chunks[0];
    chunk.language = "vba".into();
    chunk.start_byte = 0;
    chunk.end_byte = 15;
    chunk.start_line = Some(1);
    chunk.end_line = Some(3);
    chunk.content = b"0123456789abcde".to_vec();
    response.result.total_source_bytes = 15;
    response.result.conditional_activity = vec![conditional_assessment(
        client::ConditionalActivityBasis::ReturnedRange,
        client::ConditionalActivityState::Unproven,
        Some(source_reference(0, 15, 1, 3)),
    )];
    let output = map_source_read(response.clone(), &request).unwrap();
    assert_eq!(
        output.data.conditional_activity[0]
            .assessed_source_ref
            .0
            .as_ref()
            .unwrap()
            .span(),
        output.data.chunks[0].source_ref.span()
    );
    response.result.conditional_activity[0].assessed_source_ref =
        Some(source_reference(4, 12, 2, 2));
    assert!(map_source_read(response, &request).is_err());
}

fn locate_page(
    symbol_id: SymbolId,
    label: &str,
    next_page_offset: Option<u64>,
) -> CodeLocatePortResponse {
    let mut response = locate_response();
    response.result.hits[0].symbol = Some(symbol_id);
    response.result.hits[0].identifier = label.to_owned();
    response.result.hits[0].qualified_name = format!("crate::{label}");
    response.result.matched_candidates = 3;
    response.result.truncated = next_page_offset.is_some();
    response.result.next_page_offset = next_page_offset;
    response.result.execution_completeness = if next_page_offset.is_some() {
        pageable_execution(client::LimitingResourceKind::Results)
    } else {
        complete_execution()
    };
    response
}

fn relationships_page(
    target: SymbolId,
    next_page_offset: Option<u64>,
) -> SymbolRelationshipsPortResponse {
    SymbolRelationshipsPortResponse::new(
        ClientRelationships {
            context: context(1, 0),
            groups: vec![ClientRelationshipGroup {
                seed: symbol(),
                relation: "calls".to_owned(),
                direction: "outbound".to_owned(),
                items: vec![ClientRelationshipTarget {
                    symbol: target,
                    confidence: 900,
                    source_refs: vec![source_reference(0, 10, 1, 1)],
                }],
                total_count: 3,
            }],
            returned_edges: 1,
            total_edges: 3,
            exact: true,
            truncated: next_page_offset.is_some(),
            next_page_offset,
            execution_completeness: if next_page_offset.is_some() {
                pageable_execution(client::LimitingResourceKind::Results)
            } else {
                complete_execution()
            },
        },
        metadata("trace-rel-page"),
    )
}

fn advanced_page(row_id: &str, next_page_offset: Option<u64>) -> QueryAdvancedPortResponse {
    QueryAdvancedPortResponse::new(
        ClientAdvancedQuery {
            context: context(1, 0),
            columns: vec![ClientAdvancedColumn {
                name: "id".to_owned(),
                column_type: "symbol_id".to_owned(),
            }],
            rows: vec![json!({"id": row_id})],
            plan: None,
            completeness: if next_page_offset.is_some() {
                "paged".to_owned()
            } else {
                "complete".to_owned()
            },
            next_page_offset,
            execution_completeness: if next_page_offset.is_some() {
                pageable_execution(client::LimitingResourceKind::Results)
            } else {
                complete_execution()
            },
        },
        metadata("trace-advanced-page"),
    )
}

fn repository_status_response() -> RepositoryStatus {
    RepositoryStatus {
        repository_id: repository(),
        display_name: "fixture".to_owned(),
        alias: None,
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: Some(parent_generation()),
        active_parent_generation: Some(parent_generation()),
        active_structural_freshness: "current".to_owned(),
        active_semantic_freshness: "current".to_owned(),
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        publication_state: "published".to_owned(),
        retained_durable_bytes: 0,
        logical_snapshot: Some(ClientLogicalSnapshotIdentity {
            schema_version: "1.0".to_owned(),
            hash: ContentHash::from_bytes([42; 32]),
        }),
        coverage: vec![RepositoryCoverageEntry {
            language: "rust".to_owned(),
            tier: "tier_c".to_owned(),
            status: "complete".to_owned(),
            discovered_files: 1,
            indexed_files: 1,
        }],
        operations: Vec::new(),
    }
}

fn batch_harness() -> Harness {
    Harness::new(FakeOutcome::Batch {
        status: Box::new(Ok(repository_status_response())),
        locate: Ok(locate_response()),
    })
}

fn batch_plan_change_response() -> PlanChangePortResponse {
    PlanChangePortResponse::new(
        ClientPlanChange {
            context: context(1, 0),
            plan: vec![ClientPlanStep {
                step: 1,
                action: "Apply the bounded change.".to_owned(),
                targets: vec![symbol()],
                depends_on: Vec::new(),
                risks: Vec::new(),
                verification: Some("run the focused regression test".to_owned()),
            }],
            affected_scope: ClientPlanImpactSummary {
                affected_symbols: 1,
                affected_files: 1,
                risk_level: "low".to_owned(),
                touches_public_surface: false,
            },
            test_plan: Vec::new(),
            open_decisions: Vec::new(),
            context_pack_request: ClientPlanContextPack {
                symbols: vec![symbol()],
                files: vec![file()],
            },
            execution_completeness: complete_execution(),
        },
        metadata("batch-plan-change"),
    )
}

fn plan_relationships_response() -> SymbolRelationshipsPortResponse {
    SymbolRelationshipsPortResponse::new(
        ClientRelationships {
            context: context(1, 0),
            groups: vec![ClientRelationshipGroup {
                seed: symbol(),
                relation: "calls".to_owned(),
                direction: "outbound".to_owned(),
                items: vec![ClientRelationshipTarget {
                    symbol: missing_symbol(),
                    confidence: 900,
                    source_refs: vec![source_reference(0, 10, 1, 1)],
                }],
                total_count: 1,
            }],
            returned_edges: 1,
            total_edges: 1,
            exact: true,
            truncated: false,
            next_page_offset: None,
            execution_completeness: complete_execution(),
        },
        metadata("plan-relationships"),
    )
}

fn plan_architecture_response() -> ArchitectureOverviewPortResponse {
    ArchitectureOverviewPortResponse::new(
        ClientArchitectureOverview {
            context: context(1, 0),
            components: vec![ClientArchitectureComponent {
                id: "file-a".to_owned(),
                kind: "file".to_owned(),
                name: "src/a.rs".to_owned(),
                symbol_count: 2,
                file_count: 1,
                responsibility_evidence: vec!["contains_symbols".to_owned()],
                source_refs: vec![source_reference(0, 10, 1, 1)],
                confidence: 800,
            }],
            connections: Vec::new(),
            hotspots: Vec::new(),
            communities: Vec::new(),
            views: Vec::new(),
            execution_completeness: complete_execution(),
        },
        metadata("plan-architecture"),
    )
}

fn plan_tests_response() -> TestsSelectPortResponse {
    TestsSelectPortResponse::new(
        ClientTestsSelect {
            context: context(1, 0),
            tests: vec![ClientRankedTest {
                test_id: "test-1".to_owned(),
                kind: "unit".to_owned(),
                framework: "rust_test".to_owned(),
                path: Some("src/a.rs".to_owned()),
                score: 970,
                why: vec!["direct_test_edge".to_owned()],
                estimated_cost_ms: None,
                command_hint: None,
            }],
            coverage_strategy: ClientCoverageStrategy {
                direct_edges: true,
                transitive_signals: false,
                history_signals: false,
                build_target_signals: false,
                file_colocation_signals: true,
            },
            gaps: Vec::new(),
            execution_completeness: complete_execution(),
        },
        metadata("plan-tests"),
    )
}

fn plan_impact_response() -> ChangeImpactPortResponse {
    ChangeImpactPortResponse::new(
        ClientChangeImpact {
            context: context(1, 0),
            resolved_changes: vec![ClientResolvedChange {
                symbol_id: Some(symbol()),
                file_id: Some(file()),
                classification: "body".to_owned(),
                kind: Some("function".to_owned()),
            }],
            impacted: Vec::new(),
            service_impacts: Vec::new(),
            tests: Vec::new(),
            risk_summary: ClientRiskSummary {
                level: "low".to_owned(),
                reasons: Vec::new(),
                coverage: "complete".to_owned(),
                breaking_surface: false,
                fanout: 0,
                dynamic_blind_spots: false,
            },
            execution_completeness: complete_execution(),
        },
        metadata("plan-impact"),
    )
}

fn assert_canonical_budget_error(error: &PublicError) {
    assert_budget_error_identity(error);
    assert!(error.details().is_empty());
}

fn assert_measured_budget_error(error: &PublicError, resource: &str, limit: u64) -> u64 {
    assert_budget_error_identity(error);
    let details = error.details();
    assert_eq!(details.len(), 3);
    assert_eq!(
        details.get(&DetailKey::parse("resource").unwrap()),
        Some(&PublicValue::Label(SafeLabel::parse(resource).unwrap()))
    );
    assert_eq!(
        details.get(&DetailKey::parse("limit").unwrap()),
        Some(&PublicValue::Unsigned(limit))
    );
    let PublicValue::Unsigned(observed) = details
        .get(&DetailKey::parse("observed").unwrap())
        .expect("the exact measured value is retained")
    else {
        panic!("observed usage has the unsigned public type");
    };
    assert!(*observed > limit);
    *observed
}

fn assert_budget_error_identity(error: &PublicError) {
    let definition = error_definition(ErrorCode::BudgetExceeded);
    assert_eq!(error.code(), ErrorCode::BudgetExceeded);
    assert_eq!(error.message(), definition.message);
    assert!(!error.retryable());
    assert!(error.retry_after_ms().is_none());
    assert_eq!(
        error.next_actions(),
        &[NextAction::CorrectField {
            field: DetailKey::parse("budget").expect("static detail key is valid"),
        }]
    );
}

fn pagination_arguments(tool: VerticalTool) -> Value {
    match tool {
        VerticalTool::CodeLocate => json!({
            "repository": {"repository_id": repository()},
            "query": "publish",
            "search_modes": ["exact"],
            "max_results": 2
        }),
        VerticalTool::SymbolRelationships => json!({
            "repository": {"repository_id": repository()},
            "symbol_ids": [symbol()],
            "relations": ["calls"],
            "max_results": 2
        }),
        VerticalTool::QueryAdvanced => json!({
            "repository": {"repository_id": repository()},
            "query": {"op": "scan", "entity": "function"},
            "max_results": 2
        }),
        _ => panic!("fixture supports only repository read pagination"),
    }
}

fn pagination_cursor_context(
    tool: VerticalTool,
    arguments: Value,
    exposure_profile: ExposureProfile,
    key_id: u64,
) -> CursorContext {
    let Value::Object(arguments) = arguments else {
        panic!("pagination arguments are objects");
    };
    let unsupported = PublicError::builder(ErrorCode::UnsupportedCapability, UNSUPPORTED_MESSAGE)
        .build()
        .expect("static unsupported error is valid");
    match tool {
        VerticalTool::CodeLocate => {
            let input: CodeLocateInput =
                decode_input(arguments).expect("code locate fixture decodes");
            let budget =
                AnalyticalBudget::new(input.budget.as_ref()).expect("fixture budget is valid");
            let response_profile = input.response_profile.unwrap_or(ResponseProfile::Compact);
            let request = normalize_code_locate(input, &unsupported, &normalization_error())
                .expect("code locate fixture normalizes");
            code_locate_cursor_context(
                &request,
                generation(),
                exposure_profile,
                response_profile,
                budget.limits,
                key_id,
            )
        }
        VerticalTool::SymbolRelationships => {
            let input: SymbolRelationshipsInput =
                decode_input(arguments).expect("relationships fixture decodes");
            let budget =
                AnalyticalBudget::new(input.budget.as_ref()).expect("fixture budget is valid");
            let response_profile = input.response_profile.unwrap_or(ResponseProfile::Compact);
            let request = normalize_symbol_relationships(input, &unsupported)
                .expect("relationships fixture normalizes");
            symbol_relationships_cursor_context(
                &request,
                generation(),
                exposure_profile,
                response_profile,
                budget.limits,
                key_id,
            )
        }
        VerticalTool::QueryAdvanced => {
            let input: QueryAdvancedInput =
                decode_input(arguments).expect("advanced fixture decodes");
            let request =
                normalize_query_advanced(input, &unsupported).expect("advanced fixture normalizes");
            query_advanced_cursor_context(&request, generation(), exposure_profile, key_id)
        }
        _ => panic!("fixture supports only repository read pagination"),
    }
}

fn issue_pagination_cursor(
    tool: VerticalTool,
    arguments: Value,
    exposure_profile: ExposureProfile,
    signing_key: CursorSigningKey,
    issued_at_ms: u64,
    stale_plan: bool,
) -> String {
    let mut context =
        pagination_cursor_context(tool, arguments, exposure_profile, signing_key.key_id);
    if stale_plan {
        context.plan_fingerprint = [0xA5; 32];
    }
    AuthenticatedCursor::create(
        context,
        1_u64.to_be_bytes().to_vec(),
        issued_at_ms,
        &signing_key.secret,
    )
    .expect("pagination cursor fixture is valid")
    .to_wire()
}

fn context_pack_arguments() -> Value {
    json!({
        "repository": {"repository_id": repository()},
        "task": "explain the parser",
        "seeds": {"symbols": [symbol()]},
        "token_budget": 1000
    })
}

fn issue_context_pack_cursor(
    arguments: Value,
    exposure_profile: ExposureProfile,
    signing_key: CursorSigningKey,
    issued_at_ms: u64,
    planner_version: u32,
) -> String {
    let Value::Object(arguments) = arguments else {
        panic!("context-pack arguments are objects");
    };
    let input: ContextPackInput = decode_input(arguments).expect("context-pack fixture decodes");
    let canonical = CanonicalContextPackRequest::new(&input, repository(), generation())
        .expect("context-pack fixture canonicalizes");
    let binding = ContextContinuationBinding {
        repository: canonical.repository(),
        generation: canonical.generation(),
        request_digest: canonical.digest_bytes(),
        response_profile: canonical.response_profile(),
        token_budget: canonical.token_budget(),
        planner_version,
        role_policy_version: rootlight_mcp_contract::context::OBJECTIVE_ROLE_POLICY_VERSION,
    };
    let state = ContextContinuationState::new(ContextContinuationStateParts {
        next_page: 1,
        output_budget: 1_000,
        corpus_digest: [3; 32],
        page_start_digest: [0; 32],
        page_start_count: 0,
        emitted_digest: [4; 32],
        emitted_count: 1,
        remaining_candidates: 1,
        page_item_counts: vec![1],
    })
    .expect("context frontier fixture is valid");
    AuthenticatedCursor::create(
        context_pack_cursor_context(binding, exposure_profile, signing_key.key_id),
        state.encode(),
        issued_at_ms,
        &signing_key.secret,
    )
    .expect("context cursor fixture is valid")
    .to_wire()
}

fn with_argument(mut arguments: Value, field: &str, value: Value) -> Value {
    arguments
        .as_object_mut()
        .expect("pagination arguments are objects")
        .insert(field.to_owned(), value);
    arguments
}

fn pagination_failure(tool: VerticalTool) -> FakeOutcome {
    match tool {
        VerticalTool::CodeLocate => FakeOutcome::CodeLocate(Err(ClientPortError::Executor)),
        VerticalTool::SymbolRelationships => {
            FakeOutcome::SymbolRelationships(Err(ClientPortError::Executor))
        }
        VerticalTool::QueryAdvanced => FakeOutcome::QueryAdvanced(Err(ClientPortError::Executor)),
        _ => panic!("fixture supports only repository read pagination"),
    }
}

#[tokio::test]
async fn repository_read_cursors_bind_every_cross_tool_execution_dimension() {
    const KEY_MATERIAL: [u8; 32] = [0x5C; 32];
    let signing_key =
        CursorSigningKey::deterministic(KEY_MATERIAL).expect("test signing key is valid");
    let registered: std::collections::BTreeSet<_> = accepted_field_evidence()
        .into_iter()
        .filter(|evidence| evidence.oracle == AcceptedFieldOracle::CursorContinuation)
        .flat_map(|evidence| {
            evidence
                .fields
                .iter()
                .copied()
                .map(move |field| (evidence.tool.name(), field))
        })
        .collect();
    assert_eq!(
        registered,
        std::collections::BTreeSet::from([
            ("code.locate", "cursor"),
            ("context.pack", "continuation"),
            ("query.advanced", "cursor"),
            ("symbol.relationships", "cursor"),
        ])
    );

    for tool in [
        VerticalTool::CodeLocate,
        VerticalTool::SymbolRelationships,
        VerticalTool::QueryAdvanced,
    ] {
        let base = pagination_arguments(tool);
        let valid_cursor = issue_pagination_cursor(
            tool,
            base.clone(),
            ExposureProfile::Developer,
            signing_key,
            now_unix_ms(),
            false,
        );
        let expired_cursor = issue_pagination_cursor(
            tool,
            base.clone(),
            ExposureProfile::Developer,
            signing_key,
            now_unix_ms().saturating_sub(400_000),
            false,
        );
        let stale_plan_cursor = issue_pagination_cursor(
            tool,
            base.clone(),
            ExposureProfile::Developer,
            signing_key,
            now_unix_ms(),
            true,
        );
        let mut tampered_cursor = valid_cursor.clone().into_bytes();
        let final_byte = tampered_cursor
            .last_mut()
            .expect("cursor has an encoded payload");
        *final_byte = if *final_byte == b'A' { b'B' } else { b'A' };
        let tampered_cursor = String::from_utf8(tampered_cursor).expect("base64url remains UTF-8");

        let query_mutation = match tool {
            VerticalTool::CodeLocate => {
                with_argument(base.clone(), "query", json!("different_query"))
            }
            VerticalTool::SymbolRelationships => {
                with_argument(base.clone(), "relations", json!(["references"]))
            }
            VerticalTool::QueryAdvanced => with_argument(
                base.clone(),
                "query",
                json!({"op": "scan", "entity": "file"}),
            ),
            _ => unreachable!("tool set is closed above"),
        };
        let mut cases = vec![
            (
                "exposure profile",
                with_argument(base.clone(), "cursor", json!(valid_cursor.clone())),
                ExposureProfile::Analysis,
            ),
            (
                "effective page size",
                with_argument(
                    with_argument(base.clone(), "max_results", json!(3)),
                    "cursor",
                    json!(valid_cursor.clone()),
                ),
                ExposureProfile::Developer,
            ),
            (
                "query and physical plan",
                with_argument(query_mutation, "cursor", json!(valid_cursor.clone())),
                ExposureProfile::Developer,
            ),
            (
                "generation",
                with_argument(
                    with_argument(base.clone(), "generation", json!(alternate_generation())),
                    "cursor",
                    json!(valid_cursor.clone()),
                ),
                ExposureProfile::Developer,
            ),
            (
                "expired token",
                with_argument(base.clone(), "cursor", json!(expired_cursor)),
                ExposureProfile::Developer,
            ),
            (
                "tampered token",
                with_argument(base.clone(), "cursor", json!(tampered_cursor)),
                ExposureProfile::Developer,
            ),
            (
                "stale physical plan",
                with_argument(base.clone(), "cursor", json!(stale_plan_cursor)),
                ExposureProfile::Developer,
            ),
        ];
        if matches!(
            tool,
            VerticalTool::CodeLocate | VerticalTool::SymbolRelationships
        ) {
            if tool == VerticalTool::CodeLocate {
                cases.push((
                    "language domain",
                    with_argument(
                        with_argument(base.clone(), "languages", json!(["rust"])),
                        "cursor",
                        json!(valid_cursor.clone()),
                    ),
                    ExposureProfile::Developer,
                ));
                cases.push((
                    "path domain",
                    with_argument(
                        with_argument(base.clone(), "scope", json!({"paths": ["src"]})),
                        "cursor",
                        json!(valid_cursor.clone()),
                    ),
                    ExposureProfile::Developer,
                ));
            }
            cases.push((
                "response profile",
                with_argument(
                    with_argument(base, "response_profile", json!("standard")),
                    "cursor",
                    json!(valid_cursor),
                ),
                ExposureProfile::Developer,
            ));
        }

        for (dimension, arguments, exposure_profile) in cases {
            let harness = Harness::with_cursor_key(pagination_failure(tool), KEY_MATERIAL);
            let error = execute_as(&harness.executor, tool, arguments, exposure_profile)
                .await
                .expect_err("mutated cursor is rejected");
            assert_eq!(
                error.public_error().map(PublicError::code),
                Some(ErrorCode::InvalidCursor),
                "{tool:?} failed to bind {dimension}"
            );
            assert_eq!(
                harness.call_count.load(Ordering::Relaxed),
                0,
                "{tool:?} performed daemon work for {dimension}"
            );
        }
    }
}

#[tokio::test]
async fn context_pack_cursor_failures_are_rejected_before_daemon_work() {
    const KEY_MATERIAL: [u8; 32] = [0x6D; 32];
    let signing_key =
        CursorSigningKey::deterministic(KEY_MATERIAL).expect("test signing key is valid");
    let base = context_pack_arguments();
    let valid = issue_context_pack_cursor(
        base.clone(),
        ExposureProfile::Developer,
        signing_key,
        now_unix_ms(),
        rootlight_mcp_contract::context::PLANNER_VERSION,
    );
    let expired = issue_context_pack_cursor(
        base.clone(),
        ExposureProfile::Developer,
        signing_key,
        now_unix_ms().saturating_sub(400_000),
        rootlight_mcp_contract::context::PLANNER_VERSION,
    );
    let retired_planner = issue_context_pack_cursor(
        base.clone(),
        ExposureProfile::Developer,
        signing_key,
        now_unix_ms(),
        rootlight_mcp_contract::context::PLANNER_VERSION.saturating_add(1),
    );
    let mut tampered = valid.clone().into_bytes();
    let last = tampered.last_mut().expect("cursor has an encoded payload");
    *last = if *last == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(tampered).expect("base64url remains UTF-8");

    let cases = [
        (
            "request",
            with_argument(
                with_argument(base.clone(), "task", json!("different task")),
                "continuation",
                json!(valid.clone()),
            ),
            ExposureProfile::Developer,
        ),
        (
            "generation",
            with_argument(
                with_argument(base.clone(), "generation", json!(alternate_generation())),
                "continuation",
                json!(valid.clone()),
            ),
            ExposureProfile::Developer,
        ),
        (
            "response profile",
            with_argument(
                with_argument(base.clone(), "response_profile", json!("standard")),
                "continuation",
                json!(valid.clone()),
            ),
            ExposureProfile::Developer,
        ),
        (
            "budget increase",
            with_argument(
                with_argument(base.clone(), "token_budget", json!(1001)),
                "continuation",
                json!(valid.clone()),
            ),
            ExposureProfile::Developer,
        ),
        (
            "exposure profile",
            with_argument(base.clone(), "continuation", json!(valid.clone())),
            ExposureProfile::Analysis,
        ),
        (
            "expiry",
            with_argument(base.clone(), "continuation", json!(expired)),
            ExposureProfile::Developer,
        ),
        (
            "tamper",
            with_argument(base.clone(), "continuation", json!(tampered)),
            ExposureProfile::Developer,
        ),
        (
            "planner retirement",
            with_argument(base, "continuation", json!(retired_planner)),
            ExposureProfile::Developer,
        ),
    ];

    for (dimension, arguments, exposure_profile) in cases {
        let harness = Harness::with_cursor_key(
            FakeOutcome::SymbolExplain(Err(ClientPortError::Executor)),
            KEY_MATERIAL,
        );
        let error = execute_as(
            &harness.executor,
            VerticalTool::ContextPack,
            arguments,
            exposure_profile,
        )
        .await
        .expect_err(dimension);
        assert_eq!(
            error
                .public_error()
                .expect("binding failure is public")
                .code(),
            ErrorCode::InvalidCursor,
            "{dimension}"
        );
        assert_eq!(
            harness.call_count.load(Ordering::Relaxed),
            0,
            "{dimension} fails before daemon work"
        );
    }
}

#[tokio::test]
async fn repository_read_cursor_binds_the_complete_effective_budget() {
    const KEY_MATERIAL: [u8; 32] = [0x7E; 32];
    let tool = VerticalTool::CodeLocate;
    let budgeted = with_argument(
        pagination_arguments(tool),
        "budget",
        json!({"max_tokens": 1_000}),
    );
    let cursor = issue_pagination_cursor(
        tool,
        budgeted.clone(),
        ExposureProfile::Developer,
        CursorSigningKey::deterministic(KEY_MATERIAL).expect("test signing key is valid"),
        now_unix_ms(),
        false,
    );

    let valid_harness = Harness::with_cursor_key(
        FakeOutcome::CodeLocate(Err(ClientPortError::Executor)),
        KEY_MATERIAL,
    );
    let error = execute(
        &valid_harness.executor,
        tool,
        with_argument(budgeted.clone(), "cursor", json!(cursor.clone())),
    )
    .await
    .expect_err("valid cursor reaches the failing fake port");
    assert!(error.public_error().is_none());
    assert_eq!(valid_harness.call_count.load(Ordering::Relaxed), 1);

    let changed = with_argument(
        with_argument(
            pagination_arguments(tool),
            "budget",
            json!({"max_tokens": 1_001}),
        ),
        "cursor",
        json!(cursor),
    );
    let changed_harness = Harness::with_cursor_key(
        FakeOutcome::CodeLocate(Err(ClientPortError::Executor)),
        KEY_MATERIAL,
    );
    let error = execute(&changed_harness.executor, tool, changed)
        .await
        .expect_err("cursor cannot be reused under a different budget");
    assert_eq!(
        error.public_error().map(PublicError::code),
        Some(ErrorCode::InvalidCursor)
    );
    assert_eq!(changed_harness.call_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn repository_read_pages_match_golden_sequences_without_gaps() {
    const KEY_MATERIAL: [u8; 32] = [0x6D; 32];
    let locate_ids = [symbol(), missing_symbol(), SymbolId::from_bytes([3; 20])];
    let locate_outcomes = locate_ids
        .iter()
        .zip([Some(1), Some(2), None])
        .enumerate()
        .map(|(index, (symbol_id, next))| {
            Ok(locate_page(*symbol_id, &format!("item_{index}"), next))
        })
        .collect();
    let locate_harness = Harness::with_cursor_key(
        FakeOutcome::CodeLocateSequence(Arc::new(Mutex::new(locate_outcomes))),
        KEY_MATERIAL,
    );
    let mut locate_arguments = with_argument(
        pagination_arguments(VerticalTool::CodeLocate),
        "max_results",
        json!(1),
    );
    let mut observed_locate = Vec::new();
    loop {
        let output: CodeLocateOutput = decode(
            execute(
                &locate_harness.executor,
                VerticalTool::CodeLocate,
                locate_arguments.clone(),
            )
            .await
            .expect("code locate page succeeds"),
        );
        let ToolResponse::Success(page) = output else {
            panic!("expected code locate success");
        };
        observed_locate.push(
            page.data.matches[0]
                .symbol_id
                .expect("fixture locate item is a symbol"),
        );
        match page.next_cursor.0 {
            Some(cursor) => {
                assert!(page.truncated);
                locate_arguments = with_argument(locate_arguments, "cursor", json!(cursor));
            }
            None => {
                assert!(!page.truncated);
                break;
            }
        }
    }
    assert_eq!(observed_locate, locate_ids);

    let relationship_targets = [
        missing_symbol(),
        SymbolId::from_bytes([3; 20]),
        SymbolId::from_bytes([4; 20]),
    ];
    let relationship_outcomes = relationship_targets
        .iter()
        .zip([Some(1), Some(2), None])
        .map(|(target, next)| Ok(relationships_page(*target, next)))
        .collect();
    let relationship_harness = Harness::with_cursor_key(
        FakeOutcome::SymbolRelationshipsSequence(Arc::new(Mutex::new(relationship_outcomes))),
        KEY_MATERIAL,
    );
    let mut relationship_arguments = with_argument(
        pagination_arguments(VerticalTool::SymbolRelationships),
        "max_results",
        json!(1),
    );
    let mut observed_relationships = Vec::new();
    loop {
        let output: SymbolRelationshipsOutputV1_0 = decode(
            execute(
                &relationship_harness.executor,
                VerticalTool::SymbolRelationships,
                relationship_arguments.clone(),
            )
            .await
            .expect("relationships page succeeds"),
        );
        let ToolResponse::Success(page) = output else {
            panic!("expected relationships success");
        };
        observed_relationships.push(page.data.groups[0].items[0].symbol_id);
        match page.next_cursor.0 {
            Some(cursor) => {
                assert!(page.truncated);
                relationship_arguments =
                    with_argument(relationship_arguments, "cursor", json!(cursor));
            }
            None => {
                assert!(!page.truncated);
                break;
            }
        }
    }
    assert_eq!(observed_relationships, relationship_targets);

    let advanced_ids = ["row_a", "row_b", "row_c"];
    let advanced_outcomes = advanced_ids
        .iter()
        .zip([Some(1), Some(2), None])
        .map(|(row_id, next)| Ok(advanced_page(row_id, next)))
        .collect();
    let advanced_harness = Harness::with_cursor_key(
        FakeOutcome::QueryAdvancedSequence(Arc::new(Mutex::new(advanced_outcomes))),
        KEY_MATERIAL,
    );
    let mut advanced_arguments = with_argument(
        pagination_arguments(VerticalTool::QueryAdvanced),
        "max_results",
        json!(1),
    );
    let mut observed_advanced = Vec::new();
    loop {
        let output: QueryAdvancedOutput = decode(
            execute(
                &advanced_harness.executor,
                VerticalTool::QueryAdvanced,
                advanced_arguments.clone(),
            )
            .await
            .expect("advanced page succeeds"),
        );
        let ToolResponse::Success(page) = output else {
            panic!("expected advanced success");
        };
        observed_advanced.push(
            page.data.rows[0]["id"]
                .as_str()
                .expect("fixture id is text")
                .to_owned(),
        );
        match page.next_cursor.0 {
            Some(cursor) => {
                assert!(page.truncated);
                assert_eq!(page.data.completeness, QueryCompleteness::Paged);
                advanced_arguments = with_argument(advanced_arguments, "cursor", json!(cursor));
            }
            None => {
                assert!(!page.truncated);
                assert_eq!(page.data.completeness, QueryCompleteness::Complete);
                break;
            }
        }
    }
    assert_eq!(observed_advanced, advanced_ids);

    let offsets = |harness: &Harness| {
        harness
            .calls
            .lock()
            .expect("fake call recorder is not poisoned")
            .iter()
            .map(|call| match call {
                ObservedCall::CodeLocate(request) => request.page_offset(),
                ObservedCall::SymbolRelationships(request) => request.page_offset(),
                ObservedCall::QueryAdvanced(request) => request.page_offset(),
                _ => panic!("pagination fixture recorded an unrelated call"),
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(offsets(&locate_harness), [0, 1, 2]);
    assert_eq!(offsets(&relationship_harness), [0, 1, 2]);
    assert_eq!(offsets(&advanced_harness), [0, 1, 2]);
}

#[tokio::test]
async fn hard_limits_never_masquerade_as_page_continuations() {
    for resource in ["candidates", "returned_text_bytes"] {
        let budget = PublicError::builder(
            ErrorCode::BudgetExceeded,
            error_definition(ErrorCode::BudgetExceeded).message,
        )
        .detail(
            DetailKey::parse("resource").expect("static detail key is valid"),
            PublicValue::Label(SafeLabel::parse(resource).expect("static resource label is valid")),
        )
        .next_action(NextAction::CorrectField {
            field: DetailKey::parse("budget").expect("static detail key is valid"),
        })
        .build()
        .expect("budget error fixture is checked");
        let harness = Harness::new(FakeOutcome::CodeLocate(Err(ClientPortError::Public(
            Box::new(budget),
        ))));
        let error = execute(
            &harness.executor,
            VerticalTool::CodeLocate,
            pagination_arguments(VerticalTool::CodeLocate),
        )
        .await
        .expect_err("hard search limit remains a domain error");
        assert_eq!(
            error.public_error().map(PublicError::code),
            Some(ErrorCode::BudgetExceeded)
        );
        assert_eq!(harness.call_count.load(Ordering::Relaxed), 1);
    }

    let mut relationships = relationships_page(missing_symbol(), None);
    relationships.result.exact = false;
    relationships.result.truncated = true;
    relationships.result.execution_completeness = truncated_execution(
        client::LimitingResourceKind::Edges,
        client::ContinuationGuidance::ReduceRelations,
    );
    let relationship_harness = Harness::new(FakeOutcome::SymbolRelationships(Ok(relationships)));
    let relationship_output: SymbolRelationshipsOutputV1_0 = decode(
        execute(
            &relationship_harness.executor,
            VerticalTool::SymbolRelationships,
            pagination_arguments(VerticalTool::SymbolRelationships),
        )
        .await
        .expect("hard-truncated relationships response maps"),
    );
    let ToolResponse::Success(relationship_page) = relationship_output else {
        panic!("expected relationships success");
    };
    assert!(relationship_page.truncated);
    assert!(relationship_page.next_cursor.0.is_none());
    let relationship_warning_codes = relationship_page
        .warnings
        .iter()
        .map(|warning| warning.code.as_str())
        .collect::<Vec<_>>();
    assert!(relationship_warning_codes.contains(&"result_truncated"));
    assert!(relationship_warning_codes.contains(&"limit_edges"));
    assert!(relationship_warning_codes.contains(&"reduce_relations"));
    assert!(!relationship_warning_codes.contains(&"use_cursor"));

    let mut advanced = advanced_page("partial", None);
    advanced.result.completeness = "truncated".to_owned();
    advanced.result.execution_completeness = truncated_execution(
        client::LimitingResourceKind::Results,
        client::ContinuationGuidance::NarrowScope,
    );
    let advanced_harness = Harness::new(FakeOutcome::QueryAdvanced(Ok(advanced)));
    let advanced_output: QueryAdvancedOutput = decode(
        execute(
            &advanced_harness.executor,
            VerticalTool::QueryAdvanced,
            pagination_arguments(VerticalTool::QueryAdvanced),
        )
        .await
        .expect("hard-truncated advanced response maps"),
    );
    let ToolResponse::Success(advanced_page) = advanced_output else {
        panic!("expected advanced success");
    };
    assert!(advanced_page.truncated);
    assert!(advanced_page.next_cursor.0.is_none());
    let advanced_warning_codes = advanced_page
        .warnings
        .iter()
        .map(|warning| warning.code.as_str())
        .collect::<Vec<_>>();
    assert!(advanced_warning_codes.contains(&"result_truncated"));
    assert!(advanced_warning_codes.contains(&"limit_results"));
    assert!(advanced_warning_codes.contains(&"narrow_scope"));
    assert!(!advanced_warning_codes.contains(&"use_cursor"));
}

#[tokio::test]
async fn semantic_inexactness_preserves_observed_relationship_pagination() {
    let mut relationships = relationships_page(missing_symbol(), Some(1));
    relationships.result.exact = false;
    let harness = Harness::new(FakeOutcome::SymbolRelationships(Ok(relationships)));
    let output: SymbolRelationshipsOutputV1_0 = decode(
        execute(
            &harness.executor,
            VerticalTool::SymbolRelationships,
            pagination_arguments(VerticalTool::SymbolRelationships),
        )
        .await
        .expect("semantically incomplete relationships remain pageable"),
    );
    let ToolResponse::Success(page) = output else {
        panic!("expected relationships success");
    };
    assert!(!page.data.totals.exact);
    assert!(page.truncated);
    assert!(page.next_cursor.0.is_some());
}

#[tokio::test]
async fn unsupported_partial_results_surface_public_warnings_without_a_cursor() {
    let mut advanced = advanced_page("partial", None);
    advanced.result.completeness = "unsupported".to_owned();
    advanced.result.execution_completeness =
        unsupported_execution(client::LimitingResourceKind::Capability);
    let harness = Harness::new(FakeOutcome::QueryAdvanced(Ok(advanced)));

    let output: QueryAdvancedOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::QueryAdvanced,
            pagination_arguments(VerticalTool::QueryAdvanced),
        )
        .await
        .expect("unsupported partial result maps"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected advanced success");
    };
    assert!(!output.truncated);
    assert!(output.next_cursor.0.is_none());
    assert_eq!(output.data.completeness, QueryCompleteness::Unsupported);
    let warning_codes = output
        .warnings
        .iter()
        .map(|warning| warning.code.as_str())
        .collect::<Vec<_>>();
    assert!(warning_codes.contains(&"unsupported_partial"));
    assert!(warning_codes.contains(&"limit_capability"));
    assert!(warning_codes.contains(&"no_continuation"));
    assert!(!warning_codes.contains(&"use_cursor"));
}

#[tokio::test]
async fn paging_cursor_requires_available_execution_continuation() {
    let mut advanced = advanced_page("partial", Some(1));
    advanced.result.execution_completeness = truncated_execution(
        client::LimitingResourceKind::Results,
        client::ContinuationGuidance::NarrowScope,
    );
    let harness = Harness::new(FakeOutcome::QueryAdvanced(Ok(advanced)));

    let error = execute(
        &harness.executor,
        VerticalTool::QueryAdvanced,
        pagination_arguments(VerticalTool::QueryAdvanced),
    )
    .await
    .expect_err("cursor and execution completeness must agree");
    assert_eq!(error.failure(), Some(ToolExecutionFailure::InvalidResponse));
}

fn assert_capability_rejection(
    error: &ToolExecutionError,
    code: ErrorCode,
    field_path: &str,
    reason: &str,
) {
    let public = error.public_error().expect("rejection is public");
    assert_eq!(public.code(), code);
    assert_eq!(
        public
            .details()
            .get(&DetailKey::parse("field_path").expect("static key is valid")),
        Some(&PublicValue::Label(
            SafeLabel::parse(field_path).expect("field path is valid")
        ))
    );
    assert_eq!(
        public
            .details()
            .get(&DetailKey::parse("capability_reason").expect("static key is valid")),
        Some(&PublicValue::Label(
            SafeLabel::parse(reason).expect("reason is valid")
        ))
    );
}

fn executor_failure<T>() -> Result<T, ClientPortError> {
    Err(ClientPortError::Executor)
}

fn admission_harness(tool: VerticalTool) -> Harness {
    match tool {
        VerticalTool::RepoIndex => Harness::new(FakeOutcome::RepositoryIndex(executor_failure())),
        VerticalTool::RepoStatus => Harness::new(FakeOutcome::RepositoryStatus(executor_failure())),
        VerticalTool::RepoList => Harness::new(FakeOutcome::RepositoryList(executor_failure())),
        VerticalTool::OperationStatus => {
            Harness::new(FakeOutcome::OperationStatus(executor_failure()))
        }
        VerticalTool::CodeLocate => Harness::new(FakeOutcome::CodeLocate(executor_failure())),
        VerticalTool::CodeOccurrences => {
            Harness::new(FakeOutcome::CodeOccurrences(executor_failure()))
        }
        VerticalTool::SourceEditorConfig => {
            Harness::new(FakeOutcome::SourceEditorConfig(executor_failure()))
        }
        VerticalTool::SymbolExplain => Harness::new(FakeOutcome::SymbolExplain(executor_failure())),
        VerticalTool::SymbolRelationships => {
            Harness::new(FakeOutcome::SymbolRelationships(executor_failure()))
        }
        VerticalTool::FlowTrace => Harness::new(FakeOutcome::FlowTrace(executor_failure())),
        VerticalTool::ChangeImpact => Harness::new(FakeOutcome::ChangeImpact(executor_failure())),
        VerticalTool::TestsSelect => Harness::new(FakeOutcome::TestsSelect(executor_failure())),
        VerticalTool::ArchitectureOverview => {
            Harness::new(FakeOutcome::ArchitectureOverview(executor_failure()))
        }
        VerticalTool::ArchitectureCycles => {
            Harness::new(FakeOutcome::ArchitectureCycles(executor_failure()))
        }
        VerticalTool::CodeDead => Harness::new(FakeOutcome::CodeDead(executor_failure())),
        VerticalTool::HistoryCompare => {
            Harness::new(FakeOutcome::HistoryCompare(executor_failure()))
        }
        VerticalTool::PlanChange => Harness::new(FakeOutcome::PlanChange(executor_failure())),
        VerticalTool::ContextPack => Harness::new(FakeOutcome::SymbolExplain(executor_failure())),
        VerticalTool::SourceRead => Harness::new(FakeOutcome::SourceRead(executor_failure())),
        VerticalTool::QueryAdvanced => Harness::new(FakeOutcome::QueryAdvanced(executor_failure())),
        VerticalTool::QueryBatch => batch_harness(),
        VerticalTool::SourceFind => Harness::new(FakeOutcome::SourceFindSequence(Arc::new(
            Mutex::new(VecDeque::from([executor_failure()])),
        ))),
    }
}

fn explain_response(definition: client::SourceReference) -> SymbolExplainPortResponse {
    SymbolExplainPortResponse::new(
        client::SymbolExplain {
            context: context(2, 0),
            symbols: vec![ClientExplanation {
                symbol: symbol(),
                kind: "function".to_owned(),
                display_name: "publish".to_owned(),
                qualified_name: "crate::publish".to_owned(),
                signature: Some("fn publish()".to_owned()),
                definition,
                outbound_exact: 1,
                outbound_candidates: 2,
                inbound_exact: 3,
                inbound_candidates: 4,
                references_exact: 5,
                container: None,
                relation_samples: Vec::new(),
                source_preview: None,
                section_gaps: Vec::new(),
                provider: "treesitter-rust".to_owned(),
                evidence: "syntax".to_owned(),
                language: "rust".to_owned(),
                tier: ClientTier::TierB,
                confidence: 950,
                provenance_frontend_version: None,
                provenance_rule: None,
            }],
            unresolved_symbols: vec![missing_symbol()],
            truncated: false,
            execution_completeness: complete_execution(),
        },
        metadata("trace-explain-1"),
    )
}

#[test]
fn lossless_source_mapping_keeps_physical_refs_and_independent_unicode_totals() {
    let requested = source_reference_without_lines(2, 14);
    let request = normalize_source_read(
        decode_arguments(json!({
            "repository": {"repository_id": repository()},
            "references": [{"source_ref": client_source_ref(&requested).unwrap()}],
            "include_line_numbers": false,
        })),
        &normalization_error(),
        &normalization_error(),
    )
    .unwrap();
    for encoding in [
        client::SourceTextEncoding::Utf16Le,
        client::SourceTextEncoding::Utf16Be,
    ] {
        let response = SourceReadLosslessPortResponse::new(
            client::SourceTextReadResult {
                source_recovery: None,
                context: context(1, 12),
                chunks: vec![client::SourceTextChunk {
                    extracted_from: None,
                    source: requested.clone(),
                    path: "src/lib.rs".into(),
                    start_byte: 2,
                    end_byte: 14,
                    start_line: None,
                    end_line: None,
                    content: "a\r\n\u{0100}\u{1f642}".into(),
                    physical_encoding: encoding,
                    content_hash: content_hash(),
                    language: "rust".into(),
                    tier: ClientTier::TierB,
                    generated: false,
                }],
                total_source_bytes: 12,
                total_text_bytes: 9,
                truncated: false,
                execution_completeness: complete_execution(),
                conditional_activity: Vec::new(),
            },
            metadata("trace-lossless-source"),
            Vec::new(),
            Vec::new(),
        );
        let output = map_lossless_source_read(response.clone(), &request).unwrap();
        assert_eq!(output.usage.source_bytes, 12);
        assert_eq!(output.data.total_source_bytes, 12);
        assert_eq!(output.data.total_text_bytes, 9);
        let SourceChunkV1_3::Lossless(chunk) = &output.data.chunks[0] else {
            panic!("lossless branch expected");
        };
        assert_eq!(chunk.source_ref.span().start_byte(), 2);
        assert_eq!(chunk.source_ref.span().end_byte(), 14);
        assert_eq!(chunk.source_ref.content_hash(), content_hash());
        assert_eq!(chunk.content, "a\r\n\u{0100}\u{1f642}");
        let wire = serde_json::to_value(&output.data).unwrap();
        assert!(wire["chunks"][0].get("exact_content").is_none());
        assert!(wire["chunks"][0].get("raw_bytes").is_none());
        serde_json::from_value::<SourceReadDataV1_3>(wire).unwrap();
        for mutate in 0..5 {
            let mut invalid = response.clone();
            match mutate {
                0 => invalid.result.total_source_bytes -= 1,
                1 => invalid.result.total_text_bytes -= 1,
                2 => invalid.result.chunks[0].physical_encoding = client::SourceTextEncoding::Utf8,
                3 => invalid.result.chunks[0].content.push('\0'),
                _ => {
                    invalid.result.chunks[0].content_hash = ContentHash::from_bytes([9; 32]);
                    assert_ne!(invalid.result.chunks[0].content_hash, content_hash());
                }
            }
            assert!(
                map_lossless_source_read(invalid, &request).is_err(),
                "mutation {mutate}"
            );
        }
    }
}

fn source_read_response(source: client::SourceReference) -> SourceReadPortResponse {
    assert_eq!(source.byte_range(), 4..12);
    SourceReadPortResponse::new(
        client::SourceRead {
            source_recovery: None,
            conditional_activity: Vec::new(),
            context: context(1, 8),
            chunks: vec![ClientSourceChunk {
                extracted_from: None,
                source,
                path: "src/lib.rs".to_owned(),
                start_byte: 4,
                end_byte: 12,
                start_line: Some(2),
                end_line: Some(2),
                content: b"xxxxxxxx".to_vec(),
                encoding: client::SourceEncoding::Utf8,
                content_hash: content_hash(),
                language: "rust".to_owned(),
                tier: ClientTier::TierB,
                generated: false,
            }],
            total_source_bytes: 8,
            truncated: false,
            execution_completeness: complete_execution(),
        },
        metadata("trace-source-compose"),
        Vec::new(),
        Vec::new(),
    )
}

async fn assert_source_reference_composes_with_read(
    source_ref: Value,
    expected: client::SourceReference,
) {
    let harness = Harness::new(FakeOutcome::SourceRead(Ok(source_read_response(
        expected.clone(),
    ))));
    let calls = Arc::clone(&harness.calls);
    let router = ToolRouter::new(
        harness.executor,
        rootlight_mcp_contract::ExposureProfile::Developer,
    )
    .expect("tool catalog compiles");
    let response = router
        .handle(
            operating_request(json!({
                "name": "source.read",
                "arguments": {
                    "repository": {"repository_id": repository()},
                    "generation": generation(),
                    "references": [{"source_ref": source_ref.clone()}]
                }
            })),
            cancellation(),
        )
        .await;
    let HandlerResponse::Success(result) = response else {
        panic!("source.read returns an MCP tool result");
    };

    assert_eq!(
        result["isError"], false,
        "source.read accepts the exact returned source_ref"
    );
    assert!(
        source_ref.get("line_hint").is_none(),
        "an unavailable line hint is omitted"
    );
    let calls = calls.lock().expect("fake call recorder is not poisoned");
    let [ObservedCall::SourceRead(request)] = calls.as_slice() else {
        panic!("source.read reaches the daemon port exactly once");
    };
    assert_eq!(request.references, [expected]);
}

#[tokio::test]
async fn maps_repository_index_without_replacing_stable_identities() {
    let response = RepositoryIndexPortResponse::new(
        RepositoryIndex {
            repository: repository(),
            operation: operation(),
            semantic_operation: Some(second_operation()),
            mode: client::RepositoryIndexMode::Structural,
            selected_analysis_mode: None,
            state: ClientOperationState::Succeeded,
            revision: 8,
            parent_generation: Some(parent_generation()),
            published_generation: Some(generation()),
            discovered_inputs: 4,
            indexed_files: 3,
            extracted_files: 0,
            entities: 12,
            elapsed_micros: 500,
            estimated_disk_bytes: 4_096,
            diagnostics: Vec::new(),
        },
        IndexPlanSummary {
            scope: IndexPlanScope::Repository,
            mode: IndexMode::Structural,
            providers: vec!["treesitter-rust".to_owned()],
            parent_generation: RequiredNullable(Some(parent_generation())),
            estimated_disk_bytes: 4_096,
        },
        Vec::new(),
    );
    for (discovered, indexed, extracted, valid) in [
        (1, 3, 2, true),
        (0, 0, 0, true),
        (1, 3, 0, false),
        (1, 3, 1, false),
        (1, 3, 3, false),
        (1, 3, 4, false),
        (1, 3, u64::MAX, false),
        (0, 3, 2, false),
    ] {
        let mut counted = response.clone();
        counted.result.discovered_inputs = discovered;
        counted.result.indexed_files = indexed;
        counted.result.extracted_files = extracted;
        assert_eq!(
            map_repository_index(counted, IndexMode::Auto).is_ok(),
            valid,
            "physical inputs {discovered}, retained sources {indexed}, extracted subset {extracted}"
        );
    }
    let harness = Harness::new(FakeOutcome::RepositoryIndex(Ok(response)));
    let output: RepoIndexOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoIndex,
            json!({
                "root": "C:/fixture",
                "mode": "auto",
                "detached": true
            }),
        )
        .await
        .expect("repository index maps"),
    );

    let OperationToolResponse::Success(output) = output else {
        panic!("expected repository index success");
    };
    assert_eq!(output.data.repository_id, repository());
    assert_eq!(output.data.operation_id, operation());
    assert_eq!(output.data.semantic_operation_id, Some(second_operation()));
    assert_eq!(output.data.state, OperationState::Published);
    assert_eq!(output.data.published_generation.0, Some(generation()));
    assert_eq!(output.data.accepted_plan.providers, ["treesitter-rust"]);
    assert!(matches!(
        harness.only_call(),
        ObservedCall::RepositoryIndex(RepositoryIndexPortRequest {
            mode: IndexMode::Auto,
            detached: true,
            ..
        })
    ));
}

#[test]
fn repository_index_defaults_to_durable_work_with_independent_response_waiting() {
    for (detached, wait_ms, expected) in [
        (None, None, true),
        (None, Some(0), true),
        (None, Some(30_000), true),
        (Some(true), None, true),
        (Some(false), None, false),
        (Some(false), Some(30_000), false),
    ] {
        let mut arguments = json!({"root": "C:/fixture"});
        if let Some(detached) = detached {
            arguments["detached"] = json!(detached);
        }
        if let Some(wait_ms) = wait_ms {
            arguments["wait_ms"] = json!(wait_ms);
        }
        let request = normalize_repository_index(
            decode_arguments(arguments),
            &normalization_error(),
            &normalization_error(),
        )
        .expect("index lifetime and response waiting normalize independently");
        assert_eq!(request.detached(), expected);
        assert_eq!(request.wait_ms(), wait_ms);
        assert_eq!(request.mode(), IndexMode::Auto);
    }
}

#[test]
fn repository_detached_contract_matches_runtime_normalization() {
    let schema: Value = serde_json::from_str(VerticalTool::RepoIndex.input_schema_json())
        .expect("repository-index schema is valid JSON");
    let description = schema
        .pointer("/properties/detached/description")
        .and_then(Value::as_str)
        .expect("detached schema documentation is present");
    assert!(description.contains("durable operation"));
    assert!(description.contains("recoverable after daemon restart"));
    assert!(description.contains("Defaults to `true`"));
    assert!(description.contains("explicit `false`"));

    let capability = capability_for(McpTool::RepoIndex);
    assert_eq!(
        capability.disposition("detached", Some("true")).status,
        CapabilityStatus::Implemented
    );
    let lifecycle = discovery_metadata(McpTool::RepoIndex)
        .lifecycle
        .expect("repository indexing exposes lifecycle metadata");
    assert!(lifecycle.detached);
    assert_eq!(lifecycle.state_persistence, "durable");
    assert_eq!(
        lifecycle.restart_behavior,
        "status_and_generation_recovered"
    );

    let request = normalize_repository_index(
        decode_arguments(json!({"root": "C:/fixture", "detached": true})),
        &normalization_error(),
        &normalization_error(),
    )
    .expect("detached repository indexing normalizes");
    assert!(request.detached());
}

#[tokio::test]
async fn repository_auto_mode_reports_the_selected_structural_plan() {
    let response = RepositoryIndexPortResponse::new(
        RepositoryIndex {
            repository: repository(),
            operation: operation(),
            semantic_operation: None,
            mode: client::RepositoryIndexMode::Structural,
            selected_analysis_mode: None,
            state: ClientOperationState::Succeeded,
            revision: 8,
            parent_generation: Some(parent_generation()),
            published_generation: Some(generation()),
            discovered_inputs: 4,
            indexed_files: 3,
            extracted_files: 0,
            entities: 12,
            elapsed_micros: 500,
            estimated_disk_bytes: 4_096,
            diagnostics: Vec::new(),
        },
        IndexPlanSummary {
            scope: IndexPlanScope::Repository,
            mode: IndexMode::Structural,
            providers: vec!["treesitter-rust".to_owned()],
            parent_generation: RequiredNullable(Some(parent_generation())),
            estimated_disk_bytes: 4_096,
        },
        Vec::new(),
    );
    let harness = Harness::new(FakeOutcome::RepositoryIndex(Ok(response)));

    let output: RepoIndexOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoIndex,
            json!({"root": "C:/fixture"}),
        )
        .await
        .expect("auto selects the structural first-slice plan"),
    );
    let OperationToolResponse::Success(output) = output else {
        panic!("expected repository index success");
    };

    assert_eq!(output.data.accepted_plan.mode, IndexMode::Structural);
    assert!(matches!(
        harness.only_call(),
        ObservedCall::RepositoryIndex(RepositoryIndexPortRequest {
            mode: IndexMode::Auto,
            ..
        })
    ));
}

#[tokio::test]
async fn repository_deep_mode_preserves_the_isolated_project_plan() {
    let response = RepositoryIndexPortResponse::new(
        RepositoryIndex {
            repository: repository(),
            operation: operation(),
            semantic_operation: None,
            mode: client::RepositoryIndexMode::Deep,
            selected_analysis_mode: None,
            state: ClientOperationState::Succeeded,
            revision: 8,
            parent_generation: Some(parent_generation()),
            published_generation: Some(generation()),
            discovered_inputs: 4,
            indexed_files: 4,
            extracted_files: 0,
            entities: 12,
            elapsed_micros: 500,
            estimated_disk_bytes: 4_096,
            diagnostics: Vec::new(),
        },
        IndexPlanSummary {
            scope: IndexPlanScope::Repository,
            mode: IndexMode::Deep,
            providers: vec![
                "rootlight-first-slice-treesitter".to_owned(),
                "rootlight-project-semantics".to_owned(),
            ],
            parent_generation: RequiredNullable(Some(parent_generation())),
            estimated_disk_bytes: 4_096,
        },
        Vec::new(),
    );
    let harness = Harness::new(FakeOutcome::RepositoryIndex(Ok(response)));

    let output: RepoIndexOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoIndex,
            json!({"root": "C:/fixture", "mode": "deep"}),
        )
        .await
        .expect("deep selects the isolated project plan"),
    );
    let OperationToolResponse::Success(output) = output else {
        panic!("expected repository index success");
    };

    assert_eq!(output.data.accepted_plan.mode, IndexMode::Deep);
    assert!(matches!(
        harness.only_call(),
        ObservedCall::RepositoryIndex(RepositoryIndexPortRequest {
            mode: IndexMode::Deep,
            ..
        })
    ));
}

#[tokio::test]
async fn repository_rebuild_mode_preserves_the_clean_generation_plan() {
    let response = RepositoryIndexPortResponse::new(
        RepositoryIndex {
            repository: repository(),
            operation: operation(),
            semantic_operation: None,
            mode: client::RepositoryIndexMode::Rebuild,
            selected_analysis_mode: Some(client::RepositoryIndexAnalysisMode::Structural),
            state: ClientOperationState::Succeeded,
            revision: 8,
            parent_generation: Some(parent_generation()),
            published_generation: Some(generation()),
            discovered_inputs: 4,
            indexed_files: 4,
            extracted_files: 0,
            entities: 12,
            elapsed_micros: 500,
            estimated_disk_bytes: 4_096,
            diagnostics: Vec::new(),
        },
        IndexPlanSummary {
            scope: IndexPlanScope::Repository,
            mode: IndexMode::Rebuild,
            providers: vec!["rootlight-first-slice-treesitter".to_owned()],
            parent_generation: RequiredNullable(Some(parent_generation())),
            estimated_disk_bytes: 4_096,
        },
        Vec::new(),
    );
    let harness = Harness::new(FakeOutcome::RepositoryIndex(Ok(response)));

    let output = execute(
        &harness.executor,
        VerticalTool::RepoIndex,
        json!({"root": "C:/fixture", "mode": "rebuild"}),
    )
    .await
    .expect("clean rebuild reaches the repository-index port");
    assert_eq!(output["schema_version"], "1.3");
    assert_eq!(output["data"]["accepted_plan"]["mode"], "rebuild");
    assert!(matches!(
        harness.only_call(),
        ObservedCall::RepositoryIndex(RepositoryIndexPortRequest {
            mode: IndexMode::Rebuild,
            ..
        })
    ));
}

#[tokio::test]
async fn identical_index_inputs_may_use_fresh_operations_but_converge_generation() {
    let response = |operation| {
        RepositoryIndexPortResponse::new(
            RepositoryIndex {
                repository: repository(),
                operation,
                semantic_operation: None,
                mode: client::RepositoryIndexMode::Structural,
                selected_analysis_mode: None,
                state: ClientOperationState::Succeeded,
                revision: 8,
                parent_generation: Some(parent_generation()),
                published_generation: Some(generation()),
                discovered_inputs: 4,
                indexed_files: 3,
                extracted_files: 0,
                entities: 12,
                elapsed_micros: 500,
                estimated_disk_bytes: 4_096,
                diagnostics: Vec::new(),
            },
            IndexPlanSummary {
                scope: IndexPlanScope::Repository,
                mode: IndexMode::Structural,
                providers: vec!["treesitter-rust".to_owned()],
                parent_generation: RequiredNullable(Some(parent_generation())),
                estimated_disk_bytes: 4_096,
            },
            Vec::new(),
        )
    };
    let outcomes = VecDeque::from([Ok(response(operation())), Ok(response(second_operation()))]);
    let harness = Harness::new(FakeOutcome::RepositoryIndexSequence(Arc::new(Mutex::new(
        outcomes,
    ))));
    let arguments = json!({"root": "C:/fixture", "mode": "structural"});

    let first: RepoIndexOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoIndex,
            arguments.clone(),
        )
        .await
        .expect("first index maps"),
    );
    let second: RepoIndexOutput = decode(
        execute(&harness.executor, VerticalTool::RepoIndex, arguments)
            .await
            .expect("second index maps"),
    );
    let (OperationToolResponse::Success(first), OperationToolResponse::Success(second)) =
        (first, second)
    else {
        panic!("expected repository index successes");
    };

    assert_ne!(first.data.operation_id, second.data.operation_id);
    assert_eq!(
        first.data.published_generation,
        second.data.published_generation
    );
    assert_eq!(first.data.published_generation.0, Some(generation()));
}

#[tokio::test]
async fn maps_operation_status_action_time_progress_and_resources() {
    let response = RepositoryOperationStatus {
        operation: operation_status(ClientOperationState::Running),
        published_generation: None,
        semantic_operation: None,
        started_unix_ms: 1,
        peak_rss_bytes: 100,
        written_bytes: 200,
        files_examined: 3,
        bytes_examined: 300,
        index_stage: "analysis".to_owned(),
        retry_after_ms: Some(0),
        planning: Some(RepositoryOperationPlanning {
            build_strategy: ClientBuildStrategy::DependencyDirected,
            fallback_reason: None,
            estimated_analysis_units: 2,
            estimated_files: 1,
            estimated_facts: 12,
            estimated_cost_units: 24,
            estimated_durable_bytes: 2_048,
            dependency_keys: RepositoryPlanningDependencyKeys {
                total: 2,
                samples: vec![
                    RepositoryPlanningDependencyKey::FileContent(file()),
                    RepositoryPlanningDependencyKey::BodySummary(analysis_unit()),
                ],
                complete: true,
            },
        }),
        evidence: None,
    };
    let harness = Harness::new(FakeOutcome::OperationStatus(Ok(response)));
    let output: OperationStatusOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::OperationStatus,
            json!({
                "operation_id": operation(),
                "action": "cancel",
                "wait_ms": 25,
                "after_revision": 7
            }),
        )
        .await
        .expect("operation status maps"),
    );

    let OperationStatusToolResponse::Success(output) = output else {
        panic!("expected operation status success");
    };
    assert_eq!(output.data.operation.kind, "repository_index");
    assert_eq!(output.data.operation.state, OperationState::Running);
    assert_eq!(output.data.operation.started_at, "1970-01-01T00:00:00.001Z");
    assert_eq!(
        output.data.operation.deadline_unix_ms.0,
        Some(1_800_000_000_000)
    );
    assert_eq!(output.data.operation.progress.completed_units, 4);
    assert_eq!(output.data.operation.progress.total_units.0, Some(10));
    assert_eq!(output.data.retry_after_ms.0, Some(0));
    let planning = output.data.planning.expect("running planning is projected");
    assert_eq!(planning.estimated_analysis_units, 2);
    assert_eq!(planning.dependency_keys.total, 2);
    assert_eq!(planning.dependency_keys.samples.len(), 2);
    assert_eq!(
        harness.only_call(),
        ObservedCall::OperationStatus(OperationStatusPortRequest {
            operation: operation(),
            action: RepositoryOperationAction::Cancel,
            wait_ms: Some(25),
            after_revision: Some(7),
        })
    );
}

#[tokio::test]
async fn maps_durable_incremental_and_generation_resource_evidence() {
    let trace = json!({
        "version": "1.0",
        "entries": [{
            "target": {"kind": "input", "value": {"kind": "file_parser_route", "subject": file()}},
            "action": "changed",
            "reason": {"kind": "input_transition", "value": "added"},
            "via": null
        }, {
            "target": {"kind": "artifact", "value": "syntax"},
            "action": "rebuilt",
            "reason": {"kind": "artifact_dependency_changed", "value": {"kind": "file_parser_route", "subject": file()}},
            "via": null
        }, {
            "target": {"kind": "artifact", "value": "syntax"},
            "action": "rebuilt",
            "reason": {"kind": "artifact_output_invalidated"},
            "via": {"kind": "input", "value": {"kind": "file_parser_route", "subject": file()}}
        }],
        "total_entries": 3,
        "complete": true
    });
    let response = RepositoryOperationStatus {
        operation: operation_status(ClientOperationState::Succeeded),
        published_generation: Some(generation()),
        semantic_operation: None,
        started_unix_ms: 1,
        peak_rss_bytes: 100,
        written_bytes: 2_048,
        files_examined: 5,
        bytes_examined: 512,
        index_stage: "complete".to_owned(),
        retry_after_ms: None,
        planning: Some(RepositoryOperationPlanning {
            build_strategy: ClientBuildStrategy::DependencyDirected,
            fallback_reason: None,
            estimated_analysis_units: 2,
            estimated_files: 1,
            estimated_facts: 12,
            estimated_cost_units: 24,
            estimated_durable_bytes: 2_048,
            dependency_keys: RepositoryPlanningDependencyKeys {
                total: 1,
                samples: vec![RepositoryPlanningDependencyKey::ResolverVersion],
                complete: true,
            },
        }),
        evidence: Some(RepositoryOperationEvidence {
            build_strategy: ClientBuildStrategy::DependencyDirected,
            fallback_reason: None,
            invalidated_units: 2,
            changed_inputs: 1,
            changed_files: 1,
            reused_files: 4,
            rebuilt_files: 1,
            reused_facts: 5,
            rebuilt_facts: 12,
            referenced_bytes: 1_024,
            newly_written_bytes: 2_048,
            reserved_memory_bytes: 4_096,
            owned_memory_bytes: 3_072,
            retained_durable_bytes: 1_536,
            invalidation_trace_json: Some(serde_json::to_vec(&trace).unwrap()),
            fact_work: Some(grouped_fact_work()),
        }),
    };
    let harness = Harness::new(FakeOutcome::OperationStatus(Ok(response)));
    let output: OperationStatusOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::OperationStatus,
            json!({"operation_id": operation()}),
        )
        .await
        .expect("operation evidence maps"),
    );

    let OperationStatusToolResponse::Success(output) = output else {
        panic!("expected operation status success");
    };
    let incremental = output
        .data
        .incremental
        .expect("incremental evidence is projected");
    assert_eq!(incremental.reused_files, 4);
    assert_eq!(incremental.reused_facts, 5);
    assert_eq!(incremental.rebuilt_facts, 12);
    let fact_work = incremental
        .fact_work
        .expect("grouped fact work is projected");
    assert_eq!(fact_work.planned.total_groups, 2);
    assert_eq!(fact_work.planned.groups[0].provider_pass, "lower");
    assert_eq!(
        fact_work.planned.groups[0].domain,
        OperationPlannedFactDomain::Body
    );
    assert_eq!(
        fact_work.planned.groups[1].disposition,
        OperationFactWorkDisposition::Reuse
    );
    assert_eq!(fact_work.normalized.groups[0].fact_count, 12);
    assert_eq!(fact_work.normalized.groups[1].fact_count, 5);
    assert_eq!(
        fact_work.normalized.groups[1].cause,
        OperationFactWorkCause::CompleteDependencyMatch
    );
    assert_eq!(
        fact_work.normalized.groups[1].affected_files.samples,
        [file()]
    );
    assert_eq!(
        fact_work.normalized.groups[1]
            .affected_analysis_units
            .samples,
        [analysis_unit()]
    );
    assert_eq!(
        serde_json::to_value(
            incremental
                .invalidation_trace
                .expect("invalidation trace is projected")
        )
        .unwrap(),
        trace
    );
    assert_eq!(output.data.operation.resources.referenced_bytes, 1_024);
    assert_eq!(output.data.operation.resources.newly_written_bytes, 2_048);
    assert_eq!(output.data.operation.resources.reserved_memory_bytes, 4_096);
    assert_eq!(output.data.operation.resources.owned_memory_bytes, 3_072);
    assert_eq!(
        output
            .data
            .planning
            .expect("terminal planning is projected")
            .estimated_facts,
        12
    );
}

#[tokio::test]
async fn maps_clean_rebuild_strategy_with_planned_user_cause_and_normalized_technical_cause() {
    let response = RepositoryOperationStatus {
        operation: operation_status(ClientOperationState::Succeeded),
        published_generation: Some(generation()),
        semantic_operation: None,
        started_unix_ms: 1,
        peak_rss_bytes: 100,
        written_bytes: 2_048,
        files_examined: 5,
        bytes_examined: 512,
        index_stage: "complete".to_owned(),
        retry_after_ms: None,
        planning: None,
        evidence: Some(RepositoryOperationEvidence {
            build_strategy: ClientBuildStrategy::CleanRebuild,
            fallback_reason: None,
            invalidated_units: 5,
            changed_inputs: 5,
            changed_files: 5,
            reused_files: 0,
            rebuilt_files: 5,
            reused_facts: 0,
            rebuilt_facts: 12,
            referenced_bytes: 0,
            newly_written_bytes: 2_048,
            reserved_memory_bytes: 4_096,
            owned_memory_bytes: 3_072,
            retained_durable_bytes: 1_536,
            invalidation_trace_json: None,
            fact_work: Some(clean_rebuild_fact_work()),
        }),
    };
    let harness = Harness::new(FakeOutcome::OperationStatus(Ok(response)));
    let encoded = execute(
        &harness.executor,
        VerticalTool::OperationStatus,
        json!({"operation_id": operation()}),
    )
    .await
    .expect("clean-rebuild operation evidence maps");

    assert_eq!(encoded["schema_version"], "1.6");
    assert_eq!(
        encoded["data"]["incremental"]["build_strategy"],
        "clean_rebuild"
    );
    assert_eq!(encoded["data"]["incremental"]["reused_files"], 0);
    assert_eq!(encoded["data"]["incremental"]["reused_facts"], 0);
    assert_eq!(
        encoded["data"]["incremental"]["fact_work"]["planned"]["groups"][0]["cause"],
        "user_requested_clean_rebuild"
    );
    assert_eq!(
        encoded["data"]["incremental"]["fact_work"]["normalized"]["groups"][0]["cause"],
        "generation_bound_lowering"
    );
}

#[test]
fn rejects_unknown_invalidation_input_kinds() {
    let evidence = RepositoryOperationEvidence {
        build_strategy: ClientBuildStrategy::DependencyDirected,
        fallback_reason: None,
        invalidated_units: 1,
        changed_inputs: 1,
        changed_files: 1,
        reused_files: 0,
        rebuilt_files: 1,
        reused_facts: 0,
        rebuilt_facts: 0,
        referenced_bytes: 0,
        newly_written_bytes: 0,
        reserved_memory_bytes: 0,
        owned_memory_bytes: 0,
        retained_durable_bytes: 0,
        invalidation_trace_json: Some(
            serde_json::to_vec(&json!({
                "version": "1.0",
                "entries": [{
                    "target": {"kind": "input", "value": {"kind": "unknown_input"}},
                    "action": "changed",
                    "reason": {"kind": "input_transition", "value": "added"},
                    "via": null
                }],
                "total_entries": 1,
                "complete": true
            }))
            .unwrap(),
        ),
        fact_work: None,
    };

    let error = map_operation_incremental_evidence(evidence)
        .expect_err("unknown trace inputs must remain invalid");
    assert_eq!(error.failure(), Some(ToolExecutionFailure::InvalidResponse));
}

#[test]
fn rejects_user_requested_clean_rebuild_as_a_normalized_fact_work_cause() {
    let mut fact_work = clean_rebuild_fact_work();
    fact_work.normalized.groups[0].cause = RepositoryFactWorkCause::UserRequestedCleanRebuild;
    let response = RepositoryOperationStatus {
        operation: operation_status(ClientOperationState::Succeeded),
        published_generation: Some(generation()),
        semantic_operation: None,
        started_unix_ms: 1,
        peak_rss_bytes: 100,
        written_bytes: 2_048,
        files_examined: 5,
        bytes_examined: 512,
        index_stage: "complete".to_owned(),
        retry_after_ms: None,
        planning: None,
        evidence: Some(RepositoryOperationEvidence {
            build_strategy: ClientBuildStrategy::CleanRebuild,
            fallback_reason: None,
            invalidated_units: 5,
            changed_inputs: 5,
            changed_files: 5,
            reused_files: 0,
            rebuilt_files: 5,
            reused_facts: 0,
            rebuilt_facts: 12,
            referenced_bytes: 0,
            newly_written_bytes: 2_048,
            reserved_memory_bytes: 4_096,
            owned_memory_bytes: 3_072,
            retained_durable_bytes: 1_536,
            invalidation_trace_json: None,
            fact_work: Some(fact_work),
        }),
    };

    assert!(map_operation_status(response, operation()).is_err());
}

#[test]
fn rejects_nonconserving_grouped_fact_work() {
    let response = RepositoryOperationStatus {
        operation: operation_status(ClientOperationState::Succeeded),
        published_generation: Some(generation()),
        semantic_operation: None,
        started_unix_ms: 1,
        peak_rss_bytes: 100,
        written_bytes: 2_048,
        files_examined: 5,
        bytes_examined: 512,
        index_stage: "complete".to_owned(),
        retry_after_ms: None,
        planning: None,
        evidence: Some(RepositoryOperationEvidence {
            build_strategy: ClientBuildStrategy::DependencyDirected,
            fallback_reason: None,
            invalidated_units: 2,
            changed_inputs: 1,
            changed_files: 1,
            reused_files: 4,
            rebuilt_files: 1,
            reused_facts: 6,
            rebuilt_facts: 12,
            referenced_bytes: 1_024,
            newly_written_bytes: 2_048,
            reserved_memory_bytes: 4_096,
            owned_memory_bytes: 3_072,
            retained_durable_bytes: 1_536,
            invalidation_trace_json: None,
            fact_work: Some(grouped_fact_work()),
        }),
    };

    assert!(map_operation_status(response, operation()).is_err());
}

#[tokio::test]
async fn maps_recovery_operation_status_without_index_projection() {
    let mut recovery = operation_status(ClientOperationState::Running);
    recovery.kind = OperationKind::Recovery;
    let response = RepositoryOperationStatus {
        operation: recovery,
        published_generation: None,
        semantic_operation: None,
        started_unix_ms: 1,
        peak_rss_bytes: 100,
        written_bytes: 200,
        files_examined: 3,
        bytes_examined: 300,
        index_stage: "persistence".to_owned(),
        retry_after_ms: None,
        planning: None,
        evidence: None,
    };
    let harness = Harness::new(FakeOutcome::OperationStatus(Ok(response)));
    let output: OperationStatusOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::OperationStatus,
            json!({"operation_id": operation()}),
        )
        .await
        .expect("recovery status maps"),
    );

    let OperationStatusToolResponse::Success(output) = output else {
        panic!("expected recovery operation status success");
    };
    assert_eq!(output.data.operation.kind, "recovery");
    assert_eq!(output.data.published_generation.0, None);
    assert_eq!(output.data.semantic_operation_id, None);
    assert_eq!(output.data.index_stage, None);
}

#[tokio::test]
async fn maps_interrupted_operation_status_to_typed_terminal_errors() {
    for (recovery_class, code, message) in [
        (
            RecoveryClass::InterruptedByRestart,
            ErrorCode::Busy,
            "operation was interrupted by restart",
        ),
        (
            RecoveryClass::DeadlineElapsed,
            ErrorCode::Busy,
            "operation deadline elapsed",
        ),
        (
            RecoveryClass::LeaseExpired,
            ErrorCode::Cancelled,
            "operation lease expired",
        ),
    ] {
        let mut operation_status = operation_status(ClientOperationState::Interrupted);
        operation_status.recovery_class = recovery_class;
        let response = RepositoryOperationStatus {
            operation: operation_status,
            published_generation: None,
            semantic_operation: None,
            started_unix_ms: 1,
            peak_rss_bytes: 100,
            written_bytes: 200,
            files_examined: 3,
            bytes_examined: 300,
            index_stage: "analysis".to_owned(),
            retry_after_ms: None,
            planning: None,
            evidence: None,
        };
        let harness = Harness::new(FakeOutcome::OperationStatus(Ok(response)));
        let output: OperationStatusOutput = decode(
            execute(
                &harness.executor,
                VerticalTool::OperationStatus,
                json!({"operation_id": operation()}),
            )
            .await
            .expect("interrupted operation status maps"),
        );

        let OperationStatusToolResponse::Success(output) = output else {
            panic!("expected interrupted operation status success");
        };
        let error = output
            .data
            .error
            .0
            .expect("interrupted operation retains a typed error");
        assert_eq!(output.data.operation.state, OperationState::Failed);
        assert_eq!(error.code(), code);
        assert_eq!(error.message(), message);
        assert!(error.retryable());
        assert_eq!(error.operation(), Some(operation()));
        assert_eq!(error.next_actions(), &[McpNextAction::Retry]);
    }
}

#[tokio::test]
async fn maps_code_locate_with_trust_generation_and_deterministic_output() {
    let response = locate_response();
    let response_debug = format!("{response:?}");
    assert!(!response_debug.contains("publish"));
    assert!(response_debug.contains("query_token_count: 1"));
    let harness = Harness::new(FakeOutcome::CodeLocate(Ok(response)));
    let arguments = json!({
        "repository": {"repository_id": repository()},
        "generation": "active",
        "query": "publish",
        "search_modes": ["exact"],
        "max_results": 10,
        "budget": {"max_results": 5},
        "response_profile": "compact"
    });
    let mut first = execute(
        &harness.executor,
        VerticalTool::CodeLocate,
        arguments.clone(),
    )
    .await
    .expect("first locate maps");
    let mut second = execute(&harness.executor, VerticalTool::CodeLocate, arguments)
        .await
        .expect("second locate maps");
    normalize_measured_usage(&mut first);
    normalize_measured_usage(&mut second);
    assert_eq!(first, second);

    let output: CodeLocateOutput = decode(first);
    let ToolResponse::Success(output) = output else {
        panic!("expected locate success");
    };
    assert_eq!(output.repository.repository_id, repository());
    assert_eq!(output.generation.generation_id, generation());
    assert_eq!(
        output.generation.parent_generation.0,
        Some(parent_generation())
    );
    assert_eq!(output.data.matches[0].symbol_id, Some(symbol()));
    assert_eq!(output.data.matches[0].kind, EntityKind::Struct);
    assert_eq!(
        output.data.matches[0].trust,
        TrustClassification::UntrustedRepositoryData
    );
    assert_eq!(output.trust, TrustClassification::UntrustedRepositoryData);
    assert_eq!(output.usage.wall_time_ms, 0);
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 2);
    let calls = harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned");
    let ObservedCall::CodeLocate(request) = &calls[0] else {
        panic!("expected locate request");
    };
    assert_eq!(request.mode, LocateMode::Exact);
    assert_eq!(request.maximum_results, 5);
    assert!(
        calls
            .iter()
            .all(|call| matches!(call, ObservedCall::CodeLocate(_))),
        "ordinary target retrieval must not add a repository-status preflight"
    );
    let request_debug = format!("{request:?}");
    assert!(!request_debug.contains("publish"));
    assert!(request_debug.contains("query_bytes: 7"));
    assert!(request_debug.contains("path_prefix_count: 0"));
}

#[test]
fn code_locate_request_debug_redacts_repository_relative_paths() {
    let request = CodeLocatePortRequest {
        kinds: None,
        repository: repository(),
        generation: ClientGenerationSelector::Active,
        query: "publish".to_owned(),
        mode: LocateMode::Text,
        languages: vec!["rust".to_owned()],
        path_prefixes: vec!["private/customer/billing".to_owned()],
        maximum_results: 3,
        page_offset: 0,
    };

    let debug = format!("{request:?}");

    assert!(!debug.contains("private"));
    assert!(!debug.contains("customer"));
    assert!(!debug.contains("billing"));
    assert!(debug.contains("path_prefix_count: 1"));
}

#[test]
fn locate_kind_groups_and_cursor_bindings_match_public_output_semantics() {
    let mut raw_union = BTreeSet::new();
    for label in [
        "file",
        "module",
        "type",
        "function",
        "method",
        "field",
        "constant",
        "variable",
        "import",
        "export",
        "configuration",
        "route",
        "external_symbol",
        "style_rule",
        "keyframes",
        "markup_element",
        "markup_attribute",
        "database_object",
        "event",
        "error_declaration",
        "modifier",
        "document_section",
        "link_definition",
    ] {
        let public: EntityKind = serde_json::from_value(json!(label)).unwrap();
        for raw in raw_entity_kinds(public) {
            assert_eq!(
                serde_json::to_value(entity_kind(raw).unwrap()).unwrap(),
                json!(raw)
            );
            assert!(
                raw_union.insert((*raw).to_owned()),
                "raw kind belongs to exactly one public group"
            );
        }
    }
    assert!(raw_union.len() <= 64);
    assert!(raw_union.iter().all(|kind| kind.len() <= 128));
    let base = json!({"repository": {"repository_id": repository()}, "query": "answer"});
    let context = |kinds: Option<Value>| {
        let mut arguments = base.clone();
        if let Some(kinds) = kinds {
            arguments["kinds"] = kinds;
        }
        pagination_cursor_context(
            VerticalTool::CodeLocate,
            arguments,
            ExposureProfile::Developer,
            7,
        )
    };
    let contexts = [
        context(None),
        context(Some(json!([]))),
        context(Some(json!(["file"]))),
        context(Some(json!(["function"]))),
    ];
    for (i, left) in contexts.iter().enumerate() {
        for right in contexts.iter().skip(i + 1) {
            assert_ne!(left.query_fingerprint, right.query_fingerprint);
            assert_ne!(left.plan_fingerprint, right.plan_fingerprint);
        }
    }
    assert_eq!(
        context(Some(json!(["file", "function"]))),
        context(Some(json!(["function", "file"])))
    );
}

#[tokio::test]
async fn locate_kind_filter_is_forwarded_and_rejects_wrong_backend_kinds() {
    let mut response = locate_response();
    response.result.hits[0].kind = "closure".to_owned();
    let harness = Harness::new(FakeOutcome::CodeLocate(Ok(response)));
    let output: CodeLocateOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::CodeLocate,
            json!({
                "repository": {"repository_id": repository()},
                "query": "publish",
                "kinds": ["function"]
            }),
        )
        .await
        .unwrap(),
    );
    let ToolResponse::Success(output) = output else {
        panic!("supported function filter");
    };
    assert_eq!(output.data.matches[0].kind, EntityKind::Closure);
    {
        let calls = harness.calls.lock().unwrap();
        let ObservedCall::CodeLocate(request) = &calls[0] else {
            panic!("locate forwarded");
        };
        assert_eq!(
            request.kinds(),
            Some(["closure".to_owned(), "function".to_owned()].as_slice())
        );
    }
    for kinds in [json!([]), json!(["function"])] {
        let harness = Harness::new(FakeOutcome::CodeLocate(Ok(locate_response())));
        assert!(
            execute(
                &harness.executor,
                VerticalTool::CodeLocate,
                json!({
                    "repository": {"repository_id": repository()},
                    "query": "publish",
                    "kinds": kinds
                }),
            )
            .await
            .is_err()
        );
    }
    let mut response = locate_response();
    response.result.hits.clear();
    response.result.truncated = true;
    let harness = Harness::new(FakeOutcome::CodeLocate(Ok(response)));
    assert!(
        execute(
            &harness.executor,
            VerticalTool::CodeLocate,
            json!({
                "repository": {"repository_id": repository()},
                "query": "publish",
                "kinds": []
            }),
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn locate_cursor_rejects_changed_or_removed_kind_filter_before_port_call() {
    let key = [0x31; 32];
    let signing_key = CursorSigningKey::deterministic(key).unwrap();
    let base = json!({"repository": {"repository_id": repository()}, "query": "publish", "kinds": ["function"]});
    let cursor = issue_pagination_cursor(
        VerticalTool::CodeLocate,
        base.clone(),
        ExposureProfile::Developer,
        signing_key,
        now_unix_ms(),
        false,
    );
    for replacement in [None, Some(json!([])), Some(json!(["file"]))] {
        let harness = Harness::with_cursor_key(FakeOutcome::CodeLocate(Ok(locate_response())), key);
        let mut arguments = base.clone();
        arguments.as_object_mut().unwrap().remove("kinds");
        if let Some(kinds) = replacement {
            arguments["kinds"] = kinds;
        }
        arguments["cursor"] = json!(cursor);
        assert!(
            execute(&harness.executor, VerticalTool::CodeLocate, arguments)
                .await
                .is_err()
        );
        assert_eq!(harness.call_count.load(Ordering::Relaxed), 0);
        assert_eq!(harness.prepare_count.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn maps_external_symbols_returned_by_semantic_locate() {
    let mut response = locate_response();
    response.result.hits[0].kind = "external_symbol".to_owned();
    let harness = Harness::new(FakeOutcome::CodeLocate(Ok(response)));
    let output: CodeLocateOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::CodeLocate,
            json!({
                "repository": {"repository_id": repository()},
                "query": "Publisher"
            }),
        )
        .await
        .expect("external semantic symbols map"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("successful mapping is expected");
    };

    assert_eq!(output.data.matches[0].kind, EntityKind::ExternalSymbol);
}

#[tokio::test]
async fn maps_source_structure_kinds_without_relabeling() {
    for kind in [
        "import",
        "export",
        "style_rule",
        "keyframes",
        "markup_element",
        "markup_attribute",
    ] {
        let mut response = locate_response();
        response.result.hits[0].kind = kind.to_owned();
        let harness = Harness::new(FakeOutcome::CodeLocate(Ok(response)));
        let output = execute(
            &harness.executor,
            VerticalTool::CodeLocate,
            json!({"repository": {"repository_id": repository()}, "query": "source"}),
        )
        .await
        .expect("source structure maps without losing its kind");
        assert_eq!(output["data"]["matches"][0]["kind"], kind);
        assert!(output["data"]["matches"][0]["source_ref"].is_object());
    }
}

#[tokio::test]
async fn maps_routes_returned_by_structural_locate() {
    let mut response = locate_response();
    response.result.hits[0].kind = "route".to_owned();
    let harness = Harness::new(FakeOutcome::CodeLocate(Ok(response)));
    let output: CodeLocateOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::CodeLocate,
            json!({
                "repository": {"repository_id": repository()},
                "query": "POST /reports/publish"
            }),
        )
        .await
        .expect("structural routes map"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("successful mapping is expected");
    };

    assert_eq!(output.data.matches[0].kind, EntityKind::Route);
}

#[tokio::test]
async fn source_entity_contracts_preserve_evidence_and_reject_lossy_downgrades() {
    for kind in [
        "import",
        "export",
        "style_rule",
        "keyframes",
        "markup_element",
        "markup_attribute",
        "database_object",
        "event",
        "error_declaration",
        "modifier",
        "document_section",
        "link_definition",
        "statement_label",
    ] {
        for tool in [VerticalTool::CodeLocate, VerticalTool::SymbolExplain] {
            let mut locate = locate_response();
            locate.result.hits[0].kind = kind.to_owned();
            locate.result.hits[0].source = Some(source_reference_without_lines(4, 12));
            let mut explain = explain_response(source_reference_without_lines(4, 12));
            explain.result.symbols[0].kind = kind.to_owned();
            explain.result.unresolved_symbols.clear();
            let outcome = if tool == VerticalTool::CodeLocate {
                FakeOutcome::CodeLocate(Ok(locate))
            } else {
                FakeOutcome::SymbolExplain(Ok(explain))
            };
            let harness = Harness::new(outcome);
            let router = ToolRouter::new(harness.executor, ExposureProfile::Developer)
                .expect("router compiles");
            let arguments = if tool == VerticalTool::CodeLocate {
                json!({"repository": {"repository_id": repository()}, "query": "source"})
            } else {
                json!({"repository": {"repository_id": repository()}, "symbol_ids": [symbol()]})
            };
            for version in [
                Some(tool.contract_version()),
                tool.pre_label_contract_version(),
                tool.recent_contract_version(),
                tool.previous_contract_version(),
                tool.legacy_contract_version(),
                tool.second_legacy_contract_version(),
                tool.third_legacy_contract_version(),
                tool.fourth_legacy_contract_version(),
                tool.fifth_legacy_contract_version(),
                tool.initial_contract_version(),
            ]
            .into_iter()
            .flatten()
            {
                let response = router
                    .handle(
                        operating_request(json!({
                            "name": tool.name(), "arguments": arguments,
                            "_meta": {"rootlight/toolContractVersion": version}
                        })),
                        cancellation(),
                    )
                    .await;
                let HandlerResponse::Success(result) = response else {
                    panic!("checked tool result for {tool:?} {kind} {version}: {response:?}");
                };
                let minimum = if kind == "statement_label" {
                    9
                } else if kind == "build_target" {
                    7
                } else {
                    (match kind {
                        "import" | "export" => 5,
                        "document_section" | "link_definition" => 4,
                        "event" | "error_declaration" | "modifier" => 3,
                        "database_object" => 2,
                        _ => 1,
                    }) + u32::from(tool == VerticalTool::SymbolExplain)
                };
                let minor: u32 = version.strip_prefix("1.").unwrap().parse().unwrap();
                let supported = minor >= minimum;
                assert_eq!(result["isError"], !supported, "{tool:?} {kind} {version}");
                let content = &result["structuredContent"];
                assert_eq!(content["schema_version"], version);
                let mirror: Value = serde_json::from_str(
                    result["content"][0]["text"].as_str().expect("JSON mirror"),
                )
                .expect("valid JSON");
                assert_eq!(&mirror, content);
                if supported {
                    let (field, evidence) = if tool == VerticalTool::CodeLocate {
                        ("matches", "source_ref")
                    } else {
                        ("symbols", "definition")
                    };
                    assert_eq!(content["data"][field][0]["kind"], kind);
                    assert_eq!(content["data"][field][0]["symbol_id"], json!(symbol()));
                    assert_source_reference_composes_with_read(
                        content["data"][field][0][evidence].clone(),
                        source_reference_without_lines(4, 12),
                    )
                    .await;
                } else {
                    assert_eq!(content["error"]["code"], "PROTOCOL_MISMATCH");
                    assert!(content.get("data").is_none());
                }
            }
        }
    }
}

#[tokio::test]
async fn query_batch_composes_locate_subtools_under_one_pinned_generation() {
    let harness = batch_harness();
    let arguments = json!({
        "repository": {"repository_id": repository()},
        "generation": "active",
        "budget": {"max_tokens": 16000},
        "operations": [
            {"id": "find_a", "tool": "code.locate", "arguments": {"query": "publish", "max_results": 5}},
            {"id": "find_b", "tool": "code.locate", "arguments": {"query": "stage", "max_results": 5}}
        ]
    });
    let output = execute(&harness.executor, VerticalTool::QueryBatch, arguments)
        .await
        .expect("batch executes");
    let output: QueryBatchOutput = decode(output);
    let ToolResponse::Success(output) = output else {
        panic!("expected batch success");
    };
    assert_eq!(output.data.batch_status, BatchStatus::Ok);
    assert_eq!(output.data.generation_id, generation());
    assert_eq!(output.generation.generation_id, generation());
    assert_eq!(output.data.operation_results.len(), 2);
    assert!(
        output
            .data
            .operation_results
            .iter()
            .all(|result| result.status == BatchOperationStatus::Ok)
    );
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn query_batch_excludes_client_preparation_from_the_aggregate_budget() {
    let preparation_delay = Duration::from_millis(1_500);
    let harness = Harness::with_prepare_delay(
        FakeOutcome::Batch {
            status: Box::new(Ok(repository_status_response())),
            locate: Ok(locate_response()),
        },
        preparation_delay,
    );
    let started_at = Instant::now();
    let output = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "budget": {"timeout_ms": 1_000},
            "operations": [{
                "id": "find",
                "tool": "code.locate",
                "arguments": {"query": "publish", "max_results": 5}
            }]
        }),
    )
    .await
    .expect("batch executes after delayed client preparation");
    let elapsed = started_at.elapsed();
    let output: QueryBatchOutput = decode(output);
    let ToolResponse::Success(output) = output else {
        panic!("expected batch success");
    };

    assert_eq!(output.data.batch_status, BatchStatus::Ok);
    assert_eq!(harness.prepare_count.load(Ordering::Relaxed), 2);
    assert!(elapsed >= preparation_delay);
    assert!(output.usage.wall_time_ms <= 1_000);
}

#[tokio::test]
async fn query_batch_public_profiles_preserve_child_semantics() {
    let mut semantics = Vec::new();

    for profile in ["compact", "standard", "evidence"] {
        let harness = batch_harness();
        let call_count = Arc::clone(&harness.call_count);
        let router = ToolRouter::new(
            harness.executor,
            rootlight_mcp_contract::ExposureProfile::Developer,
        )
        .expect("router compiles");
        let response = router
            .handle(
                operating_request(json!({
                    "name": "query.batch",
                    "arguments": {
                        "repository": {"repository_id": repository()},
                        "response_profile": profile,
                        "operations": [{
                            "id": "find",
                            "tool": "code.locate",
                            "arguments": {"query": "publish", "max_results": 5}
                        }]
                    }
                })),
                cancellation(),
            )
            .await;
        let HandlerResponse::Success(result) = response else {
            panic!("{profile} query.batch returns an MCP tool result");
        };

        assert_eq!(result["isError"], false, "{profile} profile is public");
        let content = &result["structuredContent"];
        assert_eq!(content["data"]["batch_status"], "ok");
        assert_eq!(content["data"]["generation_id"], json!(generation()));
        assert_eq!(content["data"]["operation_results"][0]["status"], "ok");
        assert_eq!(call_count.load(Ordering::Relaxed), 2);
        semantics.push((
            content["data"]["operation_results"][0]["id"].clone(),
            content["data"]["operation_results"][0]["tool"].clone(),
            content["data"]["operation_results"][0]["status"].clone(),
            content["data"]["operation_results"][0]["data"]["matches"][0]["symbol_id"].clone(),
        ));
    }

    assert!(
        semantics.windows(2).all(|pair| pair[0] == pair[1]),
        "representation profiles must not change child identity or status"
    );
}

#[tokio::test]
async fn batch_preserves_source_entity_kinds() {
    for kind in [
        "style_rule",
        "keyframes",
        "markup_element",
        "markup_attribute",
        "database_object",
        "event",
        "error_declaration",
        "modifier",
    ] {
        let mut locate = locate_response();
        locate.result.hits[0].kind = kind.to_owned();
        locate.result.hits[0].source = Some(source_reference_without_lines(4, 12));
        let harness = Harness::new(FakeOutcome::Batch {
            status: Box::new(Ok(repository_status_response())),
            locate: Ok(locate),
        });
        let router =
            ToolRouter::new(harness.executor, ExposureProfile::Developer).expect("router compiles");
        let response = router.handle(operating_request(json!({
            "name": "query.batch", "arguments": {
                "repository": {"repository_id": repository()},
                "operations": [{"id": "find", "tool": "code.locate", "arguments": {"query": "source"}}]
            }
        })), cancellation()).await;
        let HandlerResponse::Success(result) = response else {
            panic!("checked batch result");
        };
        assert_eq!(result["isError"], false);
        let child = &result["structuredContent"]["data"]["operation_results"][0];
        assert_eq!(child["status"], "ok");
        assert_eq!(child["data"]["matches"][0]["kind"], kind);
        assert_eq!(child["data"]["matches"][0]["symbol_id"], json!(symbol()));
        assert_source_reference_composes_with_read(
            child["data"]["matches"][0]["source_ref"].clone(),
            source_reference_without_lines(4, 12),
        )
        .await;
    }
}

#[tokio::test]
async fn query_batch_preserves_paginated_child_results_through_the_router() {
    let harness = Harness::new(FakeOutcome::Batch {
        status: Box::new(Ok(repository_status_response())),
        locate: Ok(locate_page(symbol(), "Publisher", Some(1))),
    });
    let router = ToolRouter::new(
        harness.executor,
        rootlight_mcp_contract::ExposureProfile::Developer,
    )
    .expect("router compiles");
    let response = router
        .handle(
            operating_request(json!({
                "name": "query.batch",
                "arguments": {
                    "repository": {"repository_id": repository()},
                    "response_profile": "compact",
                    "operations": [{
                        "id": "find", "tool": "code.locate",
                        "arguments": {"query": "Publisher", "max_results": 1}
                    }]
                }
            })),
            cancellation(),
        )
        .await;
    let HandlerResponse::Success(result) = response else {
        panic!("paginated child must remain a valid batch output: {response:?}");
    };
    assert_eq!(result["isError"], false);
    let child = &result["structuredContent"]["data"]["operation_results"][0];
    assert_eq!(child["status"], "ok");
    assert_eq!(child["truncated"], true);
    assert!(child["next_cursor"].is_string());
    assert_eq!(child["data"]["matches"][0]["symbol_id"], json!(symbol()));
}

#[tokio::test]
async fn query_batch_reports_child_warning_projection_without_transport_failure() {
    let mut locate = locate_response();
    locate.metadata.warnings = (0..40)
        .map(|ordinal| {
            serde_json::from_value(json!({
                "code": format!("coverage_gap_{ordinal}"),
                "message": "bounded coverage gap"
            }))
            .expect("source-free warning is valid")
        })
        .collect();
    let harness = Harness::new(FakeOutcome::Batch {
        status: Box::new(Ok(repository_status_response())),
        locate: Ok(locate),
    });
    let router = ToolRouter::new(
        harness.executor,
        rootlight_mcp_contract::ExposureProfile::Developer,
    )
    .expect("router compiles");
    let response = router
        .handle(
            operating_request(json!({
                "name": "query.batch",
                "arguments": {
                    "repository": {"repository_id": repository()},
                    "operations": [{"id": "find", "tool": "code.locate",
                        "arguments": {"query": "Publisher", "max_results": 1}}]
                }
            })),
            cancellation(),
        )
        .await;
    let HandlerResponse::Success(result) = response else {
        panic!("bounded child warnings must remain a valid batch output: {response:?}");
    };
    assert_eq!(result["isError"], false);
    let child = &result["structuredContent"]["data"]["operation_results"][0];
    assert_eq!(child["status"], "ok");
    assert_eq!(child["data"]["matches"][0]["symbol_id"], json!(symbol()));
    let warnings = child["warnings"].as_array().expect("warnings are present");
    assert_eq!(warnings.len(), 32);
    assert_eq!(warnings[31]["code"], "batch_warnings_omitted");
    assert_eq!(
        warnings[31]["message"],
        "9 warning records omitted from this batch projection - run the tool separately for full diagnostics"
    );
}

#[tokio::test]
async fn query_batch_identity_survives_active_generation_race() {
    let active_generation = Arc::new(Mutex::new(generation()));
    let locate_calls = Arc::new(AtomicUsize::new(0));
    let harness = Harness::new(FakeOutcome::BatchGenerationRace {
        status: Box::new(Ok(repository_status_response())),
        locate: Ok(locate_response()),
        active_generation: Arc::clone(&active_generation),
        locate_calls: Arc::clone(&locate_calls),
    });

    let output: QueryBatchOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::QueryBatch,
            json!({
                "repository": {"repository_id": repository()},
                "generation": "active",
                "operations": [
                    {"id": "before_publish", "tool": "code.locate", "arguments": {"query": "publish"}},
                    {"id": "after_publish", "tool": "code.locate", "arguments": {"query": "stage"}}
                ]
            }),
        )
        .await
        .expect("generation publication cannot move a pinned batch"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected batch success");
    };

    assert_eq!(output.data.batch_status, BatchStatus::Ok);
    assert_eq!(output.repository.repository_id, repository());
    assert_eq!(output.generation.generation_id, generation());
    assert_eq!(output.data.generation_id, generation());
    assert_eq!(
        *active_generation
            .lock()
            .expect("fake active generation is not poisoned"),
        alternate_generation(),
        "the fake publishes a new active generation during child execution"
    );
    assert_eq!(locate_calls.load(Ordering::SeqCst), 2);

    let calls = harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned");
    assert_eq!(
        calls
            .iter()
            .filter(|call| matches!(call, ObservedCall::RepositoryStatus(_)))
            .count(),
        1,
        "an accepted batch resolves repository and generation exactly once"
    );
    let child_generations: Vec<_> = calls
        .iter()
        .filter_map(|call| match call {
            ObservedCall::CodeLocate(request) => Some(request.generation()),
            _ => None,
        })
        .collect();
    assert_eq!(
        child_generations,
        vec![
            ClientGenerationSelector::Generation(generation()),
            ClientGenerationSelector::Generation(generation()),
        ],
        "every child receives the original exact generation"
    );
}

#[tokio::test]
async fn query_batch_identity_survives_first_operation_failure() {
    let harness = batch_harness();
    let output: QueryBatchOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::QueryBatch,
            json!({
                "repository": {"repository_id": repository()},
                "generation": "active",
                "operations": [
                    {
                        "id": "fails",
                        "tool": "symbol.relationships",
                        "arguments": {"symbol_ids": [symbol()], "relations": ["calls"]}
                    },
                    {
                        "id": "succeeds",
                        "tool": "code.locate",
                        "arguments": {"query": "publish"}
                    }
                ]
            }),
        )
        .await
        .expect("independent work continues after a child failure"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected pinned batch envelope");
    };

    assert_eq!(output.data.batch_status, BatchStatus::Partial);
    assert_eq!(output.repository.repository_id, repository());
    assert_eq!(output.generation.generation_id, generation());
    assert_eq!(output.data.generation_id, generation());
    assert_eq!(
        output.data.operation_results[0].status,
        BatchOperationStatus::Error
    );
    assert_eq!(
        output.data.operation_results[1].status,
        BatchOperationStatus::Ok
    );
    let calls = harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned");
    assert_eq!(
        calls
            .iter()
            .filter(|call| matches!(call, ObservedCall::RepositoryStatus(_)))
            .count(),
        1
    );
}

#[tokio::test]
async fn query_batch_identity_rejects_wrong_child_without_mixed_aggregate() {
    let mut wrong_repository = locate_response();
    wrong_repository.result.context.repository = alternate_repository();
    let mut wrong_generation = locate_response();
    wrong_generation.result.context.generation = alternate_generation();

    for wrong_response in [wrong_repository, wrong_generation] {
        let responses = Arc::new(Mutex::new(VecDeque::from([
            Ok(wrong_response),
            Ok(locate_response()),
        ])));
        let harness = Harness::new(FakeOutcome::BatchLocateSequence {
            status: Box::new(Ok(repository_status_response())),
            locate: Arc::clone(&responses),
        });
        let error = execute(
            &harness.executor,
            VerticalTool::QueryBatch,
            json!({
                "repository": {"repository_id": repository()},
                "operations": [
                    {"id": "wrong", "tool": "code.locate", "arguments": {"query": "publish"}},
                    {"id": "would_be_valid", "tool": "code.locate", "arguments": {"query": "stage"}}
                ]
            }),
        )
        .await
        .expect_err("a mismatched child identity fails the complete aggregate");

        assert_eq!(error.failure(), Some(ToolExecutionFailure::InvalidResponse));
        assert!(error.public_error().is_none());
        assert_eq!(
            responses
                .lock()
                .expect("fake batch locate sequence is not poisoned")
                .len(),
            1,
            "no later child is published after an identity-integrity failure"
        );
        let calls = harness
            .calls
            .lock()
            .expect("fake call recorder is not poisoned");
        assert_eq!(calls.len(), 2);
        assert!(matches!(calls[0], ObservedCall::RepositoryStatus(_)));
        assert!(matches!(calls[1], ObservedCall::CodeLocate(_)));
    }
}

#[tokio::test]
async fn query_batch_identity_preserves_retirement_and_corruption_errors() {
    for code in [ErrorCode::StaleGeneration, ErrorCode::IndexCorrupt] {
        let public = PublicError::builder(code, error_definition(code).message)
            .repository(repository())
            .generation(generation())
            .build()
            .expect("registered generation failure is a valid public error");
        let harness = Harness::new(FakeOutcome::Batch {
            status: Box::new(Ok(repository_status_response())),
            locate: Err(ClientPortError::Public(Box::new(public))),
        });
        let output: QueryBatchOutput = decode(
            execute(
                &harness.executor,
                VerticalTool::QueryBatch,
                json!({
                    "repository": {"repository_id": repository()},
                    "operations": [
                        {"id": "read", "tool": "code.locate", "arguments": {"query": "publish"}}
                    ]
                }),
            )
            .await
            .expect("a checked pinned-generation failure remains in the batch envelope"),
        );
        let ToolResponse::Success(output) = output else {
            panic!("expected checked batch envelope");
        };

        assert_eq!(output.data.batch_status, BatchStatus::Error);
        assert_eq!(output.repository.repository_id, repository());
        assert_eq!(output.generation.generation_id, generation());
        assert_eq!(
            output.data.operation_results[0]
                .error
                .as_ref()
                .map(PublicError::code),
            Some(code)
        );
        assert_eq!(harness.call_count.load(Ordering::Relaxed), 2);
    }

    let retired = PublicError::builder(
        ErrorCode::StaleGeneration,
        error_definition(ErrorCode::StaleGeneration).message,
    )
    .repository(repository())
    .generation(generation())
    .build()
    .expect("registered stale-generation failure is valid");
    let harness = Harness::new(FakeOutcome::Batch {
        status: Box::new(Err(ClientPortError::Public(Box::new(retired)))),
        locate: Ok(locate_response()),
    });
    let error = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "operations": [
                {"id": "not_run", "tool": "code.locate", "arguments": {"query": "publish"}}
            ]
        }),
    )
    .await
    .expect_err("a retired generation at preflight prevents child execution");
    assert_eq!(
        error.public_error().map(PublicError::code),
        Some(ErrorCode::StaleGeneration)
    );
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn query_batch_executes_plan_change_under_the_pinned_identity() {
    let harness = Harness::new(FakeOutcome::BatchPlanChange {
        status: Box::new(Ok(repository_status_response())),
        locate: Err(ClientPortError::Executor),
        plan_change: Box::new(Ok(batch_plan_change_response())),
    });
    let output: QueryBatchOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::QueryBatch,
            json!({
                "repository": {"repository_id": repository()},
                "generation": "active",
                "budget": {"max_tokens": 16000},
                "operations": [{
                    "id": "plan",
                    "tool": "plan.change",
                    "arguments": {
                        "objective": "bug_fix",
                        "objective_text": "fix the defect",
                        "targets": [{"symbol_id": symbol()}]
                    }
                }]
            }),
        )
        .await
        .expect("batch change planning succeeds"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected batch success");
    };

    assert_eq!(output.data.batch_status, BatchStatus::Ok);
    assert_eq!(output.data.operation_results.len(), 1);
    assert_eq!(
        output.data.operation_results[0].status,
        BatchOperationStatus::Ok
    );
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 6);
    let calls = harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned");
    assert!(matches!(calls[0], ObservedCall::RepositoryStatus(_)));
    assert!(matches!(calls[1], ObservedCall::ChangeImpact(_)));
    assert!(matches!(calls[2], ObservedCall::SymbolRelationships(_)));
    assert!(matches!(calls[3], ObservedCall::TestsSelect(_)));
    assert!(matches!(calls[4], ObservedCall::ArchitectureOverview(_)));
    let ObservedCall::PlanChange(request) = &calls[5] else {
        panic!("expected plan change call");
    };
    assert_eq!(
        request.generation(),
        &GenerationSelector::Explicit(generation())
    );
    assert_eq!(request.max_steps(), Some(100));
}

#[tokio::test]
async fn plan_change_preserves_public_failures_through_the_router() {
    for code in [
        ErrorCode::BudgetExceeded,
        ErrorCode::StaleGeneration,
        ErrorCode::IndexCorrupt,
        ErrorCode::UnsupportedCapability,
    ] {
        let public = PublicError::builder(code, error_definition(code).message)
            .repository(repository())
            .generation(generation())
            .build()
            .expect("registered failure is valid");
        let expected = serde_json::to_value(&public).expect("public error serializes");
        let harness = Harness::new(FakeOutcome::BatchPlanChange {
            status: Box::new(Ok(repository_status_response())),
            locate: Err(ClientPortError::Executor),
            plan_change: Box::new(Err(ClientPortError::Public(Box::new(public)))),
        });
        let calls = Arc::clone(&harness.calls);
        let router =
            ToolRouter::new(harness.executor, ExposureProfile::Developer).expect("router compiles");
        let response = router
            .handle(
                operating_request(json!({
                    "name": "plan.change",
                    "arguments": {
                        "repository": {"repository_id": repository()},
                        "generation": generation(),
                        "objective": "bug_fix",
                        "objective_text": "fix the defect",
                        "targets": [{"symbol_id": symbol()}],
                        "budget": {"max_tokens": 16000}
                    }
                })),
                cancellation(),
            )
            .await;
        assert!(
            calls
                .lock()
                .expect("call recorder is not poisoned")
                .iter()
                .any(|call| matches!(call, ObservedCall::PlanChange(_)))
        );
        let HandlerResponse::Success(result) = response else {
            panic!("{code:?} must remain a typed tool result: {response:?}");
        };
        assert_eq!(result["isError"], true);
        assert_eq!(result["structuredContent"]["error"], expected);
    }
}

#[tokio::test]
async fn plan_change_keeps_internal_failures_distinct_from_domain_errors() {
    for (error, message) in [
        (ClientPortError::Transport, "tool executor failed"),
        (ClientPortError::Executor, "tool executor failed"),
        (
            ClientPortError::InvalidResponse,
            "tool response mapping failed",
        ),
    ] {
        let harness = Harness::new(FakeOutcome::BatchPlanChange {
            status: Box::new(Ok(repository_status_response())),
            locate: Err(ClientPortError::Executor),
            plan_change: Box::new(Err(error)),
        });
        let calls = Arc::clone(&harness.calls);
        let router =
            ToolRouter::new(harness.executor, ExposureProfile::Developer).expect("router compiles");
        let response = router
            .handle(
                operating_request(json!({
                    "name": "plan.change",
                    "arguments": {
                        "repository": {"repository_id": repository()},
                        "generation": generation(),
                        "objective": "bug_fix",
                        "objective_text": "fix the defect",
                        "targets": [{"symbol_id": symbol()}],
                        "budget": {"max_tokens": 16000}
                    }
                })),
                cancellation(),
            )
            .await;
        assert!(
            calls
                .lock()
                .expect("call recorder is not poisoned")
                .iter()
                .any(|call| matches!(call, ObservedCall::PlanChange(_)))
        );
        let HandlerResponse::Error {
            code,
            message: actual,
        } = response
        else {
            panic!("internal failures must not become domain responses");
        };
        assert_eq!(code, -32603);
        assert_eq!(actual, message);
    }
}

#[tokio::test]
async fn plan_change_data_is_identical_in_standalone_and_batch_execution() {
    let standalone_harness =
        Harness::new(FakeOutcome::PlanChange(Ok(batch_plan_change_response())));
    let standalone: PlanChangeOutput = decode(
        execute(
            &standalone_harness.executor,
            VerticalTool::PlanChange,
            json!({
                "repository": {"repository_id": repository()},
                "generation": generation(),
                "objective": "bug_fix",
                "objective_text": "fix the defect",
                "targets": [{"symbol_id": symbol()}],
                "budget": {"max_tokens": 16000}
            }),
        )
        .await
        .expect("standalone change planning succeeds"),
    );
    let ToolResponse::Success(standalone) = standalone else {
        panic!("expected standalone plan success");
    };

    let batch_harness = Harness::new(FakeOutcome::BatchPlanChange {
        status: Box::new(Ok(repository_status_response())),
        locate: Err(ClientPortError::Executor),
        plan_change: Box::new(Ok(batch_plan_change_response())),
    });
    let batch: QueryBatchOutput = decode(
        execute(
            &batch_harness.executor,
            VerticalTool::QueryBatch,
            json!({
                "repository": {"repository_id": repository()},
                "generation": generation(),
                "budget": {"max_tokens": 16000},
                "operations": [{
                    "id": "plan",
                    "tool": "plan.change",
                    "arguments": {
                        "objective": "bug_fix",
                        "objective_text": "fix the defect",
                        "targets": [{"symbol_id": symbol()}]
                    }
                }]
            }),
        )
        .await
        .expect("batch change planning succeeds"),
    );
    let ToolResponse::Success(batch) = batch else {
        panic!("expected batch plan success");
    };

    assert_eq!(
        batch.data.operation_results[0].data,
        Some(serde_json::to_value(standalone.data).expect("standalone plan data serializes"))
    );
}

#[tokio::test]
async fn query_batch_context_pack_reuses_the_pinned_identity() {
    let harness = Harness::new(FakeOutcome::BatchContextPack {
        status: Box::new(Ok(repository_status_response())),
        explain: Ok(explain_response(source_reference(4, 12, 2, 2))),
    });
    let output: QueryBatchOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::QueryBatch,
            json!({
                "repository": {"repository_id": repository()},
                "generation": "active",
                "operations": [{
                    "id": "context",
                    "tool": "context.pack",
                    "arguments": {
                        "task": "fix the duplicate payment bug",
                        "seeds": {"symbols": [symbol()]},
                        "token_budget": 4_500
                    }
                }]
            }),
        )
        .await
        .expect("batch context assembly succeeds"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected batch success");
    };

    assert_eq!(output.data.batch_status, BatchStatus::Ok);
    assert_eq!(
        output.data.operation_results[0].status,
        BatchOperationStatus::Ok
    );
    let calls = harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned");
    assert_eq!(
        calls
            .iter()
            .filter(|call| matches!(call, ObservedCall::RepositoryStatus(_)))
            .count(),
        1,
        "the batch identity is resolved exactly once"
    );
    assert!(matches!(
        calls.first(),
        Some(ObservedCall::RepositoryStatus(_))
    ));
    assert!(
        calls
            .iter()
            .skip(1)
            .all(|call| !matches!(call, ObservedCall::RepositoryStatus(_))),
        "context evidence collection must not resolve identity again"
    );
    assert!(
        calls
            .iter()
            .any(|call| matches!(call, ObservedCall::SymbolExplain(_))),
        "context assembly retrieves symbol evidence"
    );
}

#[tokio::test]
async fn query_batch_preserves_child_page_continuations() {
    let harness = Harness::with_cursor_key(
        FakeOutcome::Batch {
            status: Box::new(Ok(repository_status_response())),
            locate: Ok(locate_page(symbol(), "publish", Some(1))),
        },
        [0x71; 32],
    );
    let output: QueryBatchOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::QueryBatch,
            json!({
                "repository": {"repository_id": repository()},
                "generation": "active",
                "operations": [
                    {
                        "id": "find",
                        "tool": "code.locate",
                        "arguments": {"query": "publish", "max_results": 1}
                    }
                ]
            }),
        )
        .await
        .expect("batch page succeeds"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected batch success");
    };
    let child = &output.data.operation_results[0];
    assert_eq!(child.status, BatchOperationStatus::Ok);
    assert!(child.truncated);
    assert!(
        child.next_cursor.0.is_some(),
        "batch shaping must preserve the child continuation"
    );

    let offsets: Vec<_> = harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned")
        .iter()
        .filter_map(|call| match call {
            ObservedCall::CodeLocate(request) => Some(request.page_offset()),
            _ => None,
        })
        .collect();
    assert_eq!(offsets, [0]);
}

#[tokio::test]
async fn every_retained_example_reaches_runtime_without_capability_rejection() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/mcp/1.0/tool-contracts.json"
    ))
    .expect("retained tool contracts are valid JSON");
    let examples = fixture["tools"]
        .as_array()
        .expect("retained tool contracts contain an array");
    let names: std::collections::BTreeSet<_> = examples
        .iter()
        .map(|example| example["tool"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        std::collections::BTreeSet::from([
            "repo.index",
            "repo.status",
            "repo.list",
            "operation.status",
            "code.locate",
            "symbol.explain",
            "symbol.relationships",
            "flow.trace",
            "change.impact",
            "tests.select",
            "architecture.overview",
            "architecture.cycles",
            "code.dead",
            "history.compare",
            "plan.change",
            "context.pack",
            "source.read",
            "query.advanced",
            "query.batch",
        ])
    );
    assert_eq!(examples.len(), names.len());

    for example in examples {
        let name = example["tool"].as_str().expect("tool name is a string");
        let tool = VerticalTool::ALL
            .into_iter()
            .find(|tool| tool.name() == name)
            .unwrap_or_else(|| panic!("retained tool is registered: {name}"));
        let harness = admission_harness(tool);
        let result = execute(&harness.executor, tool, example["input"].clone()).await;
        if let Err(error) = &result
            && let Some(public) = error.public_error()
        {
            assert!(
                !matches!(
                    public.code(),
                    ErrorCode::UnsupportedCapability
                        | ErrorCode::InvalidArgument
                        | ErrorCode::OperatorForbidden
                ),
                "{name} retained example failed admission: {public:?}"
            );
        }
        assert!(
            harness.call_count.load(Ordering::Relaxed) > 0,
            "{name} retained example did not reach the client port"
        );
    }
}

#[tokio::test]
async fn query_batch_enforces_aggregate_budget_across_the_app_boundary() {
    let harness = batch_harness();
    let error = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "generation": "active",
            "operations": [
                {"id": "find_a", "tool": "code.locate", "arguments": {"query": "publish"}},
                {"id": "find_b", "tool": "code.locate", "arguments": {"query": "stage"}}
            ],
            "budget": {"max_tokens": 100}
        }),
    )
    .await
    .expect_err("aggregate child usage exceeds the parent budget");

    assert_canonical_budget_error(
        error
            .public_error()
            .expect("aggregate budget exhaustion is a checked public error"),
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "identity is pinned before the minimum publish envelope rejects child dispatch"
    );
}

#[tokio::test]
async fn query_batch_admits_known_plan_minima_before_identity_resolution() {
    let harness = batch_harness();
    let error = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "operations": [
                {"id": "first", "tool": "context.pack", "arguments": {
                    "task": "first",
                    "seeds": {"symbols": [symbol()]},
                    "token_budget": 500
                }},
                {"id": "second", "tool": "context.pack", "arguments": {
                    "task": "second",
                    "seeds": {"symbols": [symbol()]},
                    "token_budget": 500
                }}
            ],
            "budget": {"max_tokens": 900}
        }),
    )
    .await
    .expect_err("known child minima exceed the shared static token ceiling");
    assert_canonical_budget_error(
        error
            .public_error()
            .expect("static plan admission returns a checked budget error"),
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        0,
        "static shared-budget rejection must precede identity resolution"
    );
}

#[tokio::test]
async fn query_batch_keeps_plan_failures_top_level() {
    let harness = batch_harness();
    let error = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "operations": [
                {"id": "first", "tool": "code.locate", "depends_on": ["second"], "arguments": {
                    "query": "publish"
                }},
                {"id": "second", "tool": "code.locate", "depends_on": ["first"], "arguments": {
                    "query": "stage"
                }}
            ]
        }),
    )
    .await
    .expect_err("a cyclic batch plan is rejected at the request boundary");
    let public = error
        .public_error()
        .expect("batch plan rejection is a checked public error");
    assert_eq!(public.code(), ErrorCode::InvalidArgument);
    assert_eq!(
        public.message(),
        error_definition(ErrorCode::InvalidArgument).message
    );
    assert_eq!(
        public.next_actions(),
        &[NextAction::CorrectField {
            field: DetailKey::parse("operations").expect("static detail key is valid"),
        }]
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        0,
        "invalid plans remain top-level and start no repository work"
    );
}

#[tokio::test]
async fn batch_adapter_propagates_cancellation_before_client_dispatch() {
    let harness = Harness::new(FakeOutcome::CodeLocate(Ok(locate_response())));
    let public = PublicError::builder(ErrorCode::InvalidArgument, "invalid batch")
        .build()
        .expect("static error is valid");
    let adapter = McpAgentToolPort {
        port: Arc::clone(&harness.executor.port),
        validator: Arc::new(
            MaterializedToolValidator::compile().expect("checked contracts compile"),
        ),
        unsupported: public.clone(),
        invalid_arguments: public,
        invalid_cursor: harness.executor.invalid_cursor.clone(),
        exposure_profile: ExposureProfile::Developer,
        cursor_key: harness.executor.cursor_key,
    };
    let (_sender, receiver) = watch::channel(true);
    let request = AgentToolRequest::new(BatchTool::CodeLocate, Map::new());
    let context = AgentCallContext::new(
        RequestCancellation { receiver },
        ResponseBudget {
            max_results: None,
            max_tokens: Some(100),
            max_source_bytes: None,
            max_traversal_facts: None,
            max_depth: None,
            max_paths: None,
            timeout_ms: Some(1_000),
            evidence_level: None,
        },
        None,
    );

    assert_eq!(
        adapter.execute(request, context).await,
        Err(AgentPortError::Cancelled)
    );
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn batch_adapter_rejects_unrepresentable_evidence_before_client_dispatch() {
    let harness = Harness::new(FakeOutcome::CodeLocate(Ok(locate_response())));
    let public = PublicError::builder(ErrorCode::InvalidArgument, "invalid batch")
        .build()
        .expect("static error is valid");
    let adapter = McpAgentToolPort {
        port: Arc::clone(&harness.executor.port),
        validator: Arc::new(
            MaterializedToolValidator::compile().expect("checked contracts compile"),
        ),
        unsupported: public.clone(),
        invalid_arguments: public,
        invalid_cursor: harness.executor.invalid_cursor.clone(),
        exposure_profile: ExposureProfile::Developer,
        cursor_key: harness.executor.cursor_key,
    };
    let (_sender, receiver) = watch::channel(false);
    let request = AgentToolRequest::new(
        BatchTool::CodeLocate,
        Map::from_iter([
            (
                "repository".to_owned(),
                json!({"repository_id": repository()}),
            ),
            ("generation".to_owned(), json!(generation())),
            ("query".to_owned(), json!("publish")),
        ]),
    );
    let local_budget = ResponseBudget {
        max_results: None,
        max_tokens: None,
        max_source_bytes: None,
        max_traversal_facts: None,
        max_depth: None,
        max_paths: None,
        timeout_ms: Some(1_000),
        evidence_level: Some(rootlight_mcp_contract::vertical::ProvenanceLevel::Compact),
    };
    let context = AgentCallContext::new(
        RequestCancellation { receiver },
        local_budget.clone(),
        Some(std::time::Instant::now() + std::time::Duration::from_secs(1)),
    )
    .with_local_budget(Some(local_budget))
    .with_pinned_identity(agent_identity_from_status(repository_status_response()));

    let error = adapter
        .execute(request, context)
        .await
        .expect_err("unsupported evidence fails before execution");
    let AgentPortError::Public(error) = error else {
        panic!("expected checked unsupported-capability error");
    };
    assert_eq!(error.code(), ErrorCode::UnsupportedCapability);
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn batch_adapter_accepts_semantically_inexact_complete_relationships() {
    let mut relationships = relationships_page(missing_symbol(), None);
    relationships.result.groups[0].total_count = 1;
    relationships.result.total_edges = 1;
    relationships.result.exact = false;
    let harness = Harness::new(FakeOutcome::SymbolRelationships(Ok(relationships)));
    let public = PublicError::builder(ErrorCode::InvalidArgument, "invalid batch")
        .build()
        .expect("static error is valid");
    let adapter = McpAgentToolPort {
        port: Arc::clone(&harness.executor.port),
        validator: Arc::new(
            MaterializedToolValidator::compile().expect("checked contracts compile"),
        ),
        unsupported: public.clone(),
        invalid_arguments: public,
        invalid_cursor: harness.executor.invalid_cursor.clone(),
        exposure_profile: ExposureProfile::Developer,
        cursor_key: harness.executor.cursor_key,
    };
    let request = AgentToolRequest::new(
        BatchTool::SymbolRelationships,
        Map::from_iter([
            (
                "repository".to_owned(),
                json!({"repository_id": repository()}),
            ),
            ("generation".to_owned(), json!(generation())),
            ("symbol_ids".to_owned(), json!([symbol()])),
            ("relations".to_owned(), json!(["calls"])),
        ]),
    );
    let context = AgentCallContext::new(
        cancellation(),
        ResponseBudget {
            max_results: None,
            max_tokens: Some(16_000),
            max_source_bytes: None,
            max_traversal_facts: None,
            max_depth: None,
            max_paths: None,
            timeout_ms: Some(1_000),
            evidence_level: None,
        },
        Some(std::time::Instant::now() + std::time::Duration::from_secs(1)),
    )
    .with_pinned_identity(agent_identity_from_status(repository_status_response()));

    let output = adapter
        .execute(request, context)
        .await
        .expect("semantic incompleteness remains a valid batch child response");

    assert!(!output.truncated);
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn batch_adapter_preserves_local_and_parent_deadline_provenance() {
    let registered: std::collections::BTreeSet<_> = accepted_field_evidence()
        .into_iter()
        .filter(|evidence| evidence.oracle == AcceptedFieldOracle::LocalTimeout)
        .flat_map(|evidence| {
            evidence
                .fields
                .iter()
                .copied()
                .map(move |field| (evidence.tool.name(), field))
        })
        .collect();
    assert_eq!(
        registered,
        std::collections::BTreeSet::from([("query.batch", "operations[].local_budget.timeout_ms")])
    );

    for (local, expected) in [
        (true, AgentPortError::LocalDeadlineExceeded),
        (false, AgentPortError::DeadlineExceeded),
    ] {
        let harness = Harness::new(FakeOutcome::PendingCodeLocate);
        let public = PublicError::builder(ErrorCode::InvalidArgument, "invalid batch")
            .build()
            .expect("static error is valid");
        let adapter = McpAgentToolPort {
            port: Arc::clone(&harness.executor.port),
            validator: Arc::new(
                MaterializedToolValidator::compile().expect("checked contracts compile"),
            ),
            unsupported: public.clone(),
            invalid_arguments: public,
            invalid_cursor: harness.executor.invalid_cursor.clone(),
            exposure_profile: ExposureProfile::Developer,
            cursor_key: harness.executor.cursor_key,
        };
        let request = AgentToolRequest::new(
            BatchTool::CodeLocate,
            Map::from_iter([
                (
                    "repository".to_owned(),
                    json!({"repository_id": repository()}),
                ),
                ("generation".to_owned(), json!(generation())),
                ("query".to_owned(), json!("publish")),
            ]),
        );
        let context = AgentCallContext::new(
            cancellation(),
            ResponseBudget {
                max_results: None,
                max_tokens: None,
                max_source_bytes: None,
                max_traversal_facts: None,
                max_depth: None,
                max_paths: None,
                timeout_ms: Some(1),
                evidence_level: None,
            },
            Some(std::time::Instant::now()),
        )
        .with_pinned_identity(agent_identity_from_status(repository_status_response()))
        .with_local_deadline(local);
        let error = adapter
            .execute(request, context)
            .await
            .expect_err("the pending child reaches its effective deadline");
        let (error, usage) = error.into_parts();
        assert_eq!(error, expected);
        assert!(
            usage
                .expect("deadline failures retain measured work")
                .wall_time_ms
                > 0
        );
    }
}

#[test]
fn production_batch_mapping_covers_every_canonical_eligible_tool() {
    let mapped = [
        (McpTool::CodeLocate, BatchTool::CodeLocate),
        (McpTool::SymbolExplain, BatchTool::SymbolExplain),
        (McpTool::SymbolRelationships, BatchTool::SymbolRelationships),
        (McpTool::FlowTrace, BatchTool::FlowTrace),
        (McpTool::ChangeImpact, BatchTool::ChangeImpact),
        (McpTool::TestsSelect, BatchTool::TestsSelect),
        (
            McpTool::ArchitectureOverview,
            BatchTool::ArchitectureOverview,
        ),
        (McpTool::ArchitectureCycles, BatchTool::ArchitectureCycles),
        (McpTool::CodeDead, BatchTool::CodeDead),
        (McpTool::PlanChange, BatchTool::PlanChange),
        (McpTool::ContextPack, BatchTool::ContextPack),
        (McpTool::SourceRead, BatchTool::SourceRead),
    ];
    assert_eq!(
        mapped.map(|(tool, _)| tool),
        rootlight_mcp_contract::capability::BATCH_ELIGIBLE
    );
    for (catalog, batch) in mapped {
        let vertical = vertical_tool_for_batch(batch).expect("eligible tool has a dispatch target");
        assert_eq!(vertical.name(), catalog.name());
    }
}

#[tokio::test]
async fn query_batch_defers_allowed_bindings_until_runtime_materialization() {
    let harness = Harness::new(FakeOutcome::BatchPlanChange {
        status: Box::new(Ok(repository_status_response())),
        locate: Ok(locate_response()),
        plan_change: Box::new(Ok(batch_plan_change_response())),
    });
    let arguments = json!({
        "repository": {"repository_id": repository()},
        "generation": "active",
        "budget": {"max_tokens": 16000},
        "operations": [
            {"id": "find", "tool": "code.locate", "arguments": {"query": "publish"}},
            {"id": "refine", "tool": "plan.change", "depends_on": ["find"], "arguments": {
                "objective": "bug_fix",
                "objective_text": "fix the defect",
                "targets": [{
                    "symbol_id": {"$from": "find", "source": "symbol_id", "index": 0}
                }]
            }}
        ]
    });
    let output = execute(&harness.executor, VerticalTool::QueryBatch, arguments)
        .await
        .expect("batch executes");
    let output: QueryBatchOutput = decode(output);
    let ToolResponse::Success(output) = output else {
        panic!("expected batch success");
    };
    // The dependent operation succeeds only if its binding resolved against the
    // completed dependency response.
    assert_eq!(output.data.batch_status, BatchStatus::Ok);
    assert!(
        output
            .data
            .operation_results
            .iter()
            .all(|result| result.status == BatchOperationStatus::Ok)
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        7,
        "identity, dependency, evidence, and plan calls prove deferred execution"
    );
    let calls = harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned");
    let ObservedCall::PlanChange(request) = calls.last().expect("plan call is recorded") else {
        panic!("expected the final call to plan the change");
    };
    assert_eq!(request.target_symbols(), &[symbol()]);
}

#[tokio::test]
async fn query_batch_skips_dependents_of_an_unavailable_subtool() {
    let harness = batch_harness();
    let arguments = json!({
        "repository": {"repository_id": repository()},
        "generation": "active",
        "operations": [
            {"id": "find", "tool": "code.locate", "arguments": {"query": "publish"}},
            {"id": "rels", "tool": "symbol.relationships", "arguments": {
                "symbol_ids": [symbol()],
                "relations": ["calls"]
            }},
            {"id": "after", "tool": "code.locate", "depends_on": ["rels"], "arguments": {"query": "stage"}}
        ]
    });
    let output = execute(&harness.executor, VerticalTool::QueryBatch, arguments)
        .await
        .expect("batch executes");
    let output: QueryBatchOutput = decode(output);
    let ToolResponse::Success(output) = output else {
        panic!("expected batch success");
    };
    assert_eq!(output.data.batch_status, BatchStatus::Partial);
    let by_id = |id: &str| {
        output
            .data
            .operation_results
            .iter()
            .find(|result| result.id == id)
            .map(|result| result.status)
    };
    assert_eq!(by_id("find"), Some(BatchOperationStatus::Ok));
    assert_eq!(by_id("rels"), Some(BatchOperationStatus::Error));
    assert_eq!(
        by_id("after"),
        Some(BatchOperationStatus::SkippedDependency)
    );
    // Identity and both scheduled children reach the port; the dependent does not.
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn query_batch_keeps_invalid_binding_inside_the_operation_result() {
    let harness = Harness::new(FakeOutcome::BatchPlanChange {
        status: Box::new(Ok(repository_status_response())),
        locate: Ok(locate_response()),
        plan_change: Box::new(Ok(batch_plan_change_response())),
    });
    let output = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "operations": [
                {"id": "find", "tool": "code.locate", "arguments": {"query": "publish"}},
                {"id": "refine", "tool": "plan.change", "depends_on": ["find"], "arguments": {
                    "objective": "bug_fix",
                    "objective_text": "fix the defect",
                    "targets": [{
                        "symbol_id": {"$from": "find", "source": "symbol_id", "index": 99}
                    }]
                }}
            ]
        }),
    )
    .await
    .expect("a runtime binding failure stays inside the batch envelope");
    let output: QueryBatchOutput = decode(output);
    let ToolResponse::Success(output) = output else {
        panic!("expected batch success envelope");
    };
    assert_eq!(output.data.batch_status, BatchStatus::Partial);
    assert_eq!(
        output.data.operation_results[1]
            .error
            .as_ref()
            .map(PublicError::code),
        Some(ErrorCode::BindingInvalid)
    );
}

#[tokio::test]
async fn query_batch_skips_target_dependents_after_runtime_binding_failure() {
    let harness = Harness::new(FakeOutcome::BatchPlanChange {
        status: Box::new(Ok(repository_status_response())),
        locate: Ok(locate_response()),
        plan_change: Box::new(Ok(batch_plan_change_response())),
    });
    let output = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "operations": [
                {"id": "find", "tool": "code.locate", "arguments": {"query": "publish"}},
                {"id": "refine", "tool": "plan.change", "depends_on": ["find"], "arguments": {
                    "objective": "bug_fix",
                    "objective_text": "fix the defect",
                    "targets": [{
                        "symbol_id": {
                            "$from": "find",
                            "source": "symbol_id",
                            "index": 99
                        }
                    }]
                }},
                {"id": "after", "tool": "code.locate", "depends_on": ["refine"], "arguments": {
                    "query": "stage"
                }}
            ]
        }),
    )
    .await
    .expect("runtime binding failure remains in the ordered batch envelope");
    let ToolResponse::Success(output) = decode::<QueryBatchOutput>(output) else {
        panic!("expected batch success envelope");
    };
    assert_eq!(
        output
            .data
            .operation_results
            .iter()
            .map(|result| (result.id.as_str(), result.status))
            .collect::<Vec<_>>(),
        [
            ("find", BatchOperationStatus::Ok),
            ("refine", BatchOperationStatus::Error),
            ("after", BatchOperationStatus::SkippedDependency),
        ]
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        2,
        "only identity and the binding source may reach the client port"
    );
}

#[tokio::test]
async fn query_batch_preserves_request_order_when_execution_order_differs() {
    let responses = Arc::new(Mutex::new(VecDeque::from([
        Ok(locate_response()),
        Ok(locate_response()),
    ])));
    let harness = Harness::new(FakeOutcome::BatchLocateSequence {
        status: Box::new(Ok(repository_status_response())),
        locate: Arc::clone(&responses),
    });
    let output = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "operations": [
                {"id": "requested_first", "tool": "code.locate", "depends_on": ["source"], "arguments": {
                    "query": "requested-first"
                }},
                {"id": "source", "tool": "code.locate", "arguments": {
                    "query": "executed-first"
                }}
            ]
        }),
    )
    .await
    .expect("reverse request and execution order is valid");
    let ToolResponse::Success(output) = decode::<QueryBatchOutput>(output) else {
        panic!("expected batch success envelope");
    };
    assert_eq!(
        output
            .data
            .operation_results
            .iter()
            .map(|result| result.id.as_str())
            .collect::<Vec<_>>(),
        ["requested_first", "source"]
    );
    let calls = harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned");
    let queries = calls
        .iter()
        .filter_map(|call| match call {
            ObservedCall::CodeLocate(call) => Some(call.request.query()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(queries, ["executed-first", "requested-first"]);
}

#[tokio::test]
async fn query_batch_rejects_incompatible_binding_types_during_static_preflight() {
    let harness = batch_harness();
    let error = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "operations": [
                {"id": "find", "tool": "code.locate", "arguments": {"query": "publish"}},
                {"id": "refine", "tool": "code.locate", "depends_on": ["find"], "arguments": {
                    "query": "publish",
                    "search_modes": {"$from": "find", "source": "symbol_id", "index": 0}
                }},
                {"id": "later", "tool": "code.locate", "depends_on": ["refine"], "arguments": {
                    "query": "stage"
                }}
            ]
        }),
    )
    .await
    .expect_err("an incompatible binding pair fails static preflight");
    assert_eq!(
        error.public_error().map(PublicError::code),
        Some(ErrorCode::InvalidArgument)
    );
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 0);
    assert!(
        harness
            .calls
            .lock()
            .expect("fake call recorder is not poisoned")
            .is_empty()
    );
}

#[tokio::test]
async fn query_batch_does_not_launder_malformed_limits_through_budget_lowering() {
    let overflow =
        serde_json::from_str::<Value>("18446744073709551616").expect("JSON number is valid");
    for malformed in [json!("bad"), json!(-1), json!(1.5), Value::Null, overflow] {
        let harness = batch_harness();
        let error = execute(
            &harness.executor,
            VerticalTool::QueryBatch,
            json!({
                "repository": {"repository_id": repository()},
                "operations": [{
                    "id": "invalid",
                    "tool": "code.locate",
                    "arguments": {"query": "publish", "max_results": malformed}
                }],
                "budget": {"max_results": 1}
            }),
        )
        .await
        .expect_err("deterministic child validation fails the complete static plan");
        assert_eq!(
            error.public_error().map(PublicError::code),
            Some(ErrorCode::InvalidArgument)
        );
        assert_eq!(
            harness.call_count.load(Ordering::Relaxed),
            0,
            "static child errors must fail before identity or child dispatch"
        );
    }
}

#[tokio::test]
async fn query_batch_rejects_later_static_arguments_before_any_call() {
    let harness = batch_harness();
    let error = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "operations": [
                {"id": "find", "tool": "code.locate", "arguments": {"query": "publish"}},
                {"id": "mixed", "tool": "plan.change", "depends_on": ["find"], "arguments": {
                    "objective": "not_an_objective",
                    "objective_text": "fix the defect",
                    "targets": [{
                        "symbol_id": {
                            "$from": "find",
                            "source": "symbol_id",
                            "index": 0
                        }
                    }]
                }}
            ]
        }),
    )
    .await
    .expect_err("a later deterministic child defect rejects the complete static plan");
    assert_eq!(
        error.public_error().map(PublicError::code),
        Some(ErrorCode::InvalidArgument)
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        0,
        "neither identity nor the harmless first operation may run"
    );
}

#[tokio::test]
async fn explicit_nonactive_generation_fails_before_child_retrieval() {
    let harness = batch_harness();
    let error = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "generation": parent_generation(),
            "operations": [
                {"id": "find", "tool": "code.locate", "arguments": {"query": "publish"}}
            ]
        }),
    )
    .await
    .expect_err("active-only status cannot prove an explicit historical generation");
    assert_eq!(
        error.public_error().map(PublicError::code),
        Some(ErrorCode::StaleGeneration)
    );
    let calls = harness
        .calls
        .lock()
        .expect("fake call recorder is available");
    assert_eq!(calls.len(), 1);
    assert!(matches!(calls[0], ObservedCall::RepositoryStatus(_)));
}

#[tokio::test]
async fn query_batch_rejects_static_child_capabilities_before_identity_resolution() {
    let harness = batch_harness();
    let error = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "operations": [
                {"id": "unsupported", "tool": "code.locate", "arguments": {
                    "query": "publish",
                    "min_confidence": 500
                }}
            ]
        }),
    )
    .await
    .expect_err("the batch is rejected before identity resolution");
    assert_capability_rejection(
        &error,
        ErrorCode::UnsupportedCapability,
        "operations.0.arguments.min_confidence",
        "unsupported_field",
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        0,
        "static rejection must not cross the client port"
    );
}

#[tokio::test]
async fn query_batch_forwards_source_context_fields() {
    let requested = source_reference(4, 12, 2, 2);
    let harness = Harness::new(FakeOutcome::BatchSourceRead {
        status: Box::new(Ok(repository_status_response())),
        source: Ok(source_read_response(requested.clone())),
    });
    let output: QueryBatchOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::QueryBatch,
            json!({
                "repository": {"repository_id": repository()},
                "operations": [{
                    "id": "read",
                    "tool": "source.read",
                    "arguments": {
                        "references": [{
                            "source_ref": wire_source_reference(4, 12, 2, 2)
                        }],
                        "context_lines_before": 2,
                        "context_lines_after": 3
                    }
                }]
            }),
        )
        .await
        .expect("source context fields are accepted inside a batch"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected batch success");
    };
    assert_eq!(output.data.batch_status, BatchStatus::Ok);
    assert_eq!(
        output.data.operation_results[0].status,
        BatchOperationStatus::Ok
    );
    let calls = harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned");
    let [
        ObservedCall::RepositoryStatus(_),
        ObservedCall::SourceRead(request),
    ] = calls.as_slice()
    else {
        panic!("batch pins identity once before the source read");
    };
    assert_eq!(request.context_lines_before(), 2);
    assert_eq!(request.context_lines_after(), 3);
    assert_eq!(
        request.encoding(),
        SourceEncodingRequest::Utf8LosslessWhenValid
    );
    assert_eq!(
        batch_descriptor(BatchTool::SourceRead).contract_version,
        "1.2"
    );
    assert_eq!(
        output.data.operation_results[0].data.as_ref().unwrap()["chunks"][0]["encoding"],
        "utf8"
    );
    assert!(
        output.data.operation_results[0]
            .data
            .as_ref()
            .unwrap()
            .get("total_text_bytes")
            .is_none()
    );
}

#[tokio::test]
async fn legacy_query_batch_rejects_lossless_text_before_any_client_work() {
    let harness = batch_harness();
    let error = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "operations": [{"id": "read", "tool": "source.read", "arguments": {
                "references": [{"source_ref": wire_source_reference(4, 12, 2, 2)}],
                "encoding": "lossless_text",
            }}],
        }),
    )
    .await
    .expect_err("published batch contract retains source.read 1.2");
    assert_eq!(
        error.public_error().map(PublicError::code),
        Some(ErrorCode::InvalidArgument)
    );
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn query_batch_rejects_unproven_restricted_bindings_before_dependencies() {
    let harness = batch_harness();
    let error = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "operations": [
                {"id": "find", "tool": "code.locate", "arguments": {
                    "query": "publish"
                }},
                {"id": "restricted", "tool": "code.locate", "depends_on": ["find"], "arguments": {
                    "query": "publish",
                    "search_modes": [{
                        "$from": "find",
                        "source": "symbol_id",
                        "index": 0
                    }]
                }}
            ]
        }),
    )
    .await
    .expect_err("an unproven value-restricted binding rejects the batch");
    assert_capability_rejection(
        &error,
        ErrorCode::UnsupportedCapability,
        "operations.1.arguments.search_modes.0",
        "unproven_bound_value",
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        0,
        "dependency and identity calls must not start"
    );
}

#[tokio::test]
async fn query_batch_rejects_legacy_child_profile_overrides_before_identity_resolution() {
    for (tool, arguments) in [
        (
            "change.impact",
            json!({
                "change": {"symbol_ids": [symbol()]},
                "profile": "standard"
            }),
        ),
        (
            "tests.select",
            json!({
                "seeds": {"symbols": [symbol()]},
                "profile": "evidence"
            }),
        ),
    ] {
        let harness = batch_harness();
        let error = execute(
            &harness.executor,
            VerticalTool::QueryBatch,
            json!({
                "repository": {"repository_id": repository()},
                "operations": [{
                    "id": "profile_override",
                    "tool": tool,
                    "arguments": arguments
                }]
            }),
        )
        .await
        .expect_err("a child response-profile override rejects the batch");

        assert_eq!(
            error.public_error().map(PublicError::code),
            Some(ErrorCode::InvalidArgument),
            "{tool} returned the wrong child-profile error"
        );
        assert_eq!(
            harness.call_count.load(Ordering::Relaxed),
            0,
            "{tool} resolved batch identity before rejecting its child profile"
        );
    }
}

#[tokio::test]
async fn query_batch_rejects_bound_unsupported_fields_before_dependencies() {
    let harness = batch_harness();
    let error = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "operations": [
                {"id": "find", "tool": "code.locate", "arguments": {
                    "query": "publish"
                }},
                {"id": "restricted", "tool": "code.locate", "depends_on": ["find"], "arguments": {
                    "query": "publish",
                    "min_confidence": {
                        "$from": "find",
                        "source": "symbol_id",
                        "index": 0
                    }
                }}
            ]
        }),
    )
    .await
    .expect_err("a bound unsupported field rejects the batch");
    assert_capability_rejection(
        &error,
        ErrorCode::UnsupportedCapability,
        "operations.1.arguments.min_confidence",
        "unsupported_field",
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        0,
        "dependency and identity calls must not start"
    );
}

#[tokio::test]
async fn query_batch_keeps_runtime_child_errors_inside_a_pinned_envelope() {
    let harness = batch_harness();
    let output = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "operations": [
                {"id": "unavailable", "tool": "symbol.relationships", "arguments": {
                    "symbol_ids": [symbol()],
                    "relations": ["calls"]
                }}
            ]
        }),
    )
    .await
    .expect("runtime child failures still produce a batch envelope");
    let ToolResponse::Success(output) = decode::<QueryBatchOutput>(output) else {
        panic!("expected batch success envelope");
    };
    assert_eq!(output.data.batch_status, BatchStatus::Error);
    assert_eq!(output.data.generation_id, generation());
    assert_eq!(
        output.data.operation_results[0]
            .error
            .as_ref()
            .map(PublicError::code),
        Some(ErrorCode::Internal)
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        2,
        "identity and the runtime child both cross the client port"
    );
}

#[tokio::test]
async fn query_batch_keeps_local_deadline_budget_error_inside_the_operation_result() {
    let harness = Harness::new(FakeOutcome::BatchPendingLocate {
        status: Box::new(Ok(repository_status_response())),
    });
    let output = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "operations": [
                {"id": "timed", "tool": "code.locate", "arguments": {
                    "query": "publish"
                }, "local_budget": {"timeout_ms": 1}}
            ]
        }),
    )
    .await
    .expect("a local child deadline remains inside the batch envelope");
    let ToolResponse::Success(output) = decode::<QueryBatchOutput>(output) else {
        panic!("expected batch success envelope");
    };
    assert_eq!(output.data.batch_status, BatchStatus::Error);
    assert_eq!(output.data.generation_id, generation());
    assert_eq!(
        output.data.operation_results[0].status,
        BatchOperationStatus::Error
    );
    assert_canonical_budget_error(
        output.data.operation_results[0]
            .error
            .as_ref()
            .expect("local deadline records a child budget error"),
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        2,
        "identity and the pending child cross the client port"
    );
}

#[tokio::test]
async fn query_batch_root_gate_enforces_parent_budget_dimensions() {
    let timeout_harness = batch_harness();
    let timeout_calls = Arc::clone(&timeout_harness.call_count);
    let timeout_router = ToolRouter::new(
        timeout_harness.executor,
        rootlight_mcp_contract::ExposureProfile::Developer,
    )
    .expect("router compiles");
    let timeout_response = timeout_router
        .handle(
            operating_request(json!({
                "name": "query.batch",
                "arguments": {
                    "repository": {"repository_id": repository()},
                    "operations": [{
                        "id": "unsupported",
                        "tool": "code.locate",
                        "arguments": {
                            "query": "publish",
                            "min_confidence": 500
                        },
                        "local_budget": {"timeout_ms": 50}
                    }]
                }
            })),
            cancellation(),
        )
        .await;
    let HandlerResponse::Success(timeout_result) = timeout_response else {
        panic!("timeout case returns an MCP tool result");
    };
    assert_eq!(timeout_result["isError"], true);
    assert_eq!(
        timeout_result["structuredContent"]["error"]["details"]["field_path"]["value"],
        "operations.0.arguments.min_confidence",
        "the implemented timeout descendant must reach child preflight"
    );
    assert_eq!(timeout_calls.load(Ordering::Relaxed), 0);

    let token_harness = batch_harness();
    let token_calls = Arc::clone(&token_harness.call_count);
    let token_router = ToolRouter::new(
        token_harness.executor,
        rootlight_mcp_contract::ExposureProfile::Developer,
    )
    .expect("router compiles");
    let batch_request = |max_tokens| {
        operating_request(json!({
            "name": "query.batch",
            "arguments": {
                "repository": {"repository_id": repository()},
                "budget": {"max_tokens": max_tokens},
                "operations": [{
                    "id": "bounded",
                    "tool": "code.locate",
                    "arguments": {"query": "publish"},
                    "local_budget": {"max_tokens": 500}
                }]
            }
        }))
    };
    let baseline_response = token_router
        .handle(batch_request(16_000), cancellation())
        .await;
    let HandlerResponse::Success(baseline_result) = baseline_response else {
        panic!("baseline max_tokens case returns an MCP tool result");
    };
    assert_eq!(baseline_result["isError"], false);
    let baseline = &baseline_result["structuredContent"];
    let baseline_bytes = serde_json::to_vec(baseline).expect("batch response serializes");
    assert!(baseline_bytes.len() > 1_000);
    assert!(
        rootlight_mcp_contract::accounting::estimate_tokens(baseline_bytes.len()) <= 1_000,
        "the regression fixture must distinguish the estimate from the conservative byte ceiling"
    );

    let token_response = token_router
        .handle(batch_request(1_000), cancellation())
        .await;
    let HandlerResponse::Success(token_result) = token_response else {
        panic!("max_tokens case returns an MCP tool result");
    };
    assert_eq!(token_result["isError"], true);
    assert_eq!(
        token_result["structuredContent"]["error"]["code"],
        "BUDGET_EXCEEDED"
    );
    assert_eq!(token_calls.load(Ordering::Relaxed), 4);
}

#[tokio::test]
async fn locate_source_reference_without_line_hint_composes_with_source_read() {
    let source = source_reference_without_lines(4, 12);
    let mut response = locate_response();
    response.result.hits[0].source = Some(source.clone());
    let harness = Harness::new(FakeOutcome::CodeLocate(Ok(response)));
    let output = Value::Object(
        execute(
            &harness.executor,
            VerticalTool::CodeLocate,
            json!({
                "repository": {"repository_id": repository()},
                "query": "publish"
            }),
        )
        .await
        .expect("locate source reference maps"),
    );
    let source_ref = output
        .pointer("/data/matches/0/source_ref")
        .expect("locate returns exact source evidence")
        .clone();

    assert_source_reference_composes_with_read(source_ref, source).await;
}

#[tokio::test]
async fn active_generation_preserves_independently_observed_stale_freshness() {
    let mut response = locate_response();
    response.metadata.structural_freshness = Freshness::Stale;
    response.metadata.semantic_freshness = Freshness::Stale;
    let harness = Harness::new(FakeOutcome::CodeLocate(Ok(response)));

    let output: CodeLocateOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::CodeLocate,
            json!({
                "repository": {"repository_id": repository()},
                "query": "publish"
            }),
        )
        .await
        .expect("active but stale generation maps"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("successful mapping is expected");
    };

    assert_eq!(output.generation.structural_freshness, Freshness::Stale);
    assert_eq!(output.generation.semantic_freshness, Freshness::Stale);
}

#[tokio::test]
async fn non_defining_source_is_explicit_in_symbol_uncertainty() {
    for profile in ["compact", "evidence"] {
        let mut response = explain_response(source_reference(4, 12, 2, 2));
        response.result.symbols[0]
            .section_gaps
            .push("definition_is_declaration".to_owned());
        let harness = Harness::new(FakeOutcome::SymbolExplain(Ok(response)));
        let output: SymbolExplainOutput = decode(
            execute(
                &harness.executor,
                VerticalTool::SymbolExplain,
                json!({"repository": {"repository_id": repository()},
            "symbol_ids": [symbol(), missing_symbol()], "response_profile": profile}),
            )
            .await
            .unwrap(),
        );
        let ToolResponse::Success(output) = output else {
            panic!("expected symbol explanation success");
        };
        let notes = &output.data.symbols[0].uncertainty;
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].code.as_str(), "definition_is_declaration");
        assert_eq!(
            notes[0].message.as_str(),
            "definition reference points to a non-defining declaration"
        );
    }
}

#[tokio::test]
async fn maps_symbol_explain_with_compact_provenance_and_unresolved_ids() {
    let response = explain_response(source_reference(4, 12, 2, 2));
    let harness = Harness::new(FakeOutcome::SymbolExplain(Ok(response)));
    let output: SymbolExplainOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::SymbolExplain,
            json!({
                "repository": {"repository_id": repository()},
                "symbol_ids": [symbol(), missing_symbol()],
                "include_provenance": "compact",
                "response_profile": "compact"
            }),
        )
        .await
        .expect("symbol explanation maps"),
    );

    let ToolResponse::Success(output) = output else {
        panic!("expected symbol explanation success");
    };
    assert_eq!(output.data.symbols[0].symbol_id, symbol());
    assert_eq!(output.data.symbols[0].kind, EntityKind::Function);
    assert!(output.data.symbols[0].uncertainty.is_empty());
    assert_eq!(
        output.data.symbols[0].provenance[0].provider,
        "treesitter-rust"
    );
    assert_eq!(output.data.symbols[0].provenance[0].confidence, 950);
    assert_eq!(output.data.unresolved_ids, [missing_symbol()]);
    assert_eq!(
        output.data.symbols[0].trust,
        TrustClassification::UntrustedRepositoryData
    );
    let ObservedCall::SymbolExplain(request) = harness.only_call() else {
        panic!("expected symbol explain request");
    };
    assert!(request.include_provenance());
    assert_eq!(request.provenance_level(), ProvenanceLevel::Compact);
    assert_eq!(request.symbols, [symbol(), missing_symbol()]);
}

#[tokio::test]
async fn symbol_explain_forwards_all_sections_samples_preview_and_full_provenance() {
    let harness = Harness::new(FakeOutcome::SymbolExplain(Err(ClientPortError::Executor)));
    let sections = [
        "signature",
        "docs",
        "containment",
        "types",
        "calls_summary",
        "references_summary",
        "history",
        "ownership",
        "diagnostics",
        "source_preview",
    ];
    execute(
        &harness.executor,
        VerticalTool::SymbolExplain,
        json!({
            "repository": {"repository_id": repository()},
            "symbol_ids": [symbol()],
            "sections": sections,
            "relation_sample_limit": 7,
            "source_preview_lines": 19,
            "include_provenance": "full"
        }),
    )
    .await
    .expect_err("the fixture port returns an executor error after observing the request");
    let ObservedCall::SymbolExplain(request) = harness.only_call() else {
        panic!("expected symbol explain request");
    };
    assert_eq!(request.sections(), sections);
    assert_eq!(request.relation_sample_limit(), Some(7));
    assert_eq!(request.source_preview_lines(), Some(19));
    assert_eq!(request.provenance_level(), ProvenanceLevel::Full);
}

#[tokio::test]
async fn maps_truncated_symbol_explain_without_reclassifying_omitted_ids() {
    let mut response = explain_response(source_reference(4, 12, 2, 2));
    response.result.unresolved_symbols.clear();
    response.result.truncated = true;
    response.result.execution_completeness = truncated_execution(
        client::LimitingResourceKind::Results,
        client::ContinuationGuidance::SplitRequest,
    );
    let harness = Harness::new(FakeOutcome::SymbolExplain(Ok(response)));
    let output: SymbolExplainOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::SymbolExplain,
            json!({
                "repository": {"repository_id": repository()},
                "symbol_ids": [symbol(), missing_symbol()]
            }),
        )
        .await
        .expect("bounded symbol explanation maps"),
    );

    let ToolResponse::Success(output) = output else {
        panic!("expected bounded symbol explanation success");
    };
    assert!(output.truncated);
    assert_eq!(output.data.symbols.len(), 1);
    assert!(output.data.unresolved_ids.is_empty());
    assert_eq!(output.completeness.state, CompletenessState::Truncated);
}

fn first_stage_source_invocation() -> EvidenceProviderInvocation {
    let input: ContextPackInput = serde_json::from_value(json!({
        "repository": {"repository_id": repository()},
        "task": "explain the selected source symbol",
        "seeds": {"paths": ["src/lib.rs"]},
        "sections": ["source"], "source_policy": "references_only", "token_budget": 4000,
    }))
    .unwrap();
    let request = CanonicalContextPackRequest::new(&input, repository(), generation()).unwrap();
    rootlight_agent::context_evidence::ContextEvidenceProviderRegistry
        .plan(&request)
        .unwrap()
        .invocations()
        .iter()
        .find(|invocation| invocation.provider() == EvidenceProvider::Implementation)
        .expect("source section schedules the implementation provider")
        .clone()
}

async fn first_stage_source_retrieve(
    harness: &Harness,
    cancellation: RequestCancellation,
) -> Result<EvidenceProviderOutput, ContextEvidencePortError> {
    let invocation = first_stage_source_invocation();
    let reservation = invocation.reservation();
    let options = context_evidence::source_evidence_options(reservation, 1).unwrap();
    context_evidence::retrieve_source_evidence(
        Arc::clone(&harness.executor.port),
        invocation,
        reservation,
        options,
        cancellation,
    )
    .await
}

async fn first_stage_source_adapter_retrieve(
    harness: &Harness,
) -> Result<EvidenceProviderOutput, ContextEvidencePortError> {
    let adapter = McpAgentToolPort {
        port: Arc::clone(&harness.executor.port),
        validator: Arc::clone(&harness.executor.batch_validator),
        unsupported: harness.executor.unsupported.clone(),
        invalid_arguments: harness.executor.invalid_arguments.clone(),
        invalid_cursor: harness.executor.invalid_cursor.clone(),
        exposure_profile: ExposureProfile::Developer,
        cursor_key: harness.executor.cursor_key,
    };
    let invocation = first_stage_source_invocation();
    let context = ContextEvidenceCallContext::new(
        cancellation(),
        Instant::now() + Duration::from_secs(10),
        invocation.reservation(),
    );
    adapter.retrieve(invocation, context).await
}

fn first_stage_source_harness(
    locate: CodeLocatePortResponse,
    explanations: Vec<Result<SymbolExplainPortResponse, ClientPortError>>,
    source: Result<SourceReadLosslessPortResponse, ClientPortError>,
    cancel_on_source: Option<watch::Sender<bool>>,
) -> Harness {
    Harness::new(FakeOutcome::ContextSourceTrajectory {
        locate,
        explanations: Arc::new(Mutex::new(explanations.into())),
        source: Box::new(source),
        cancel_on_source,
    })
}

fn first_stage_source_fixture(
    encoding: client::SourceTextEncoding,
) -> (
    CodeLocatePortResponse,
    SymbolExplainPortResponse,
    SourceReadLosslessPortResponse,
) {
    let content = "\u{2603}\u{1f642}\r\n";
    let raw: Vec<u8> = std::iter::once(0xfeff)
        .chain(content.encode_utf16())
        .flat_map(|unit| match encoding {
            client::SourceTextEncoding::Utf16Le => unit.to_le_bytes(),
            client::SourceTextEncoding::Utf16Be => unit.to_be_bytes(),
            client::SourceTextEncoding::Utf8 => panic!("encoded fixture requires UTF-16"),
        })
        .collect();
    let hash = rootlight_ids::content_hash(&raw);
    let reference = client::SourceReference::new(
        repository(),
        generation(),
        file(),
        2..u64::try_from(raw.len()).unwrap(),
        hash,
        None,
    )
    .unwrap();
    let mut locate = locate_response();
    locate.result.hits[0].source = Some(reference.clone());
    let mut explanation = explain_response(reference.clone());
    explanation.result.unresolved_symbols.clear();
    explanation.result.context.usage.results = 1;
    let source = SourceReadLosslessPortResponse::new(
        client::SourceTextReadResult {
            source_recovery: None,
            context: context(1, 10),
            chunks: vec![client::SourceTextChunk {
                extracted_from: None,
                source: reference,
                path: "src/lib.rs".into(),
                start_byte: 2,
                end_byte: 12,
                start_line: Some(1),
                end_line: Some(2),
                content: content.into(),
                physical_encoding: encoding,
                content_hash: hash,
                language: "rust".into(),
                tier: ClientTier::TierB,
                generated: false,
            }],
            total_source_bytes: 10,
            total_text_bytes: 9,
            truncated: false,
            execution_completeness: complete_execution(),
            conditional_activity: Vec::new(),
        },
        metadata("trace-first-stage-source"),
        Vec::new(),
        Vec::new(),
    );
    (locate, explanation, source)
}

fn first_stage_known_work(contexts: &[&QueryContext]) -> BudgetCharge {
    let mut work = BudgetCharge::default();
    for context in contexts {
        let usage = &context.usage;
        work.rows += usage.rows;
        work.results += usage.results;
        work.tokens += usage.estimated_tokens;
        work.source_bytes += usage.source_bytes;
        work.traversal_facts += usage.edges;
        work.json_bytes += usage.json_bytes;
        work.memory_bytes += usage.memory_bytes.unwrap_or(0);
        work.time_ms = work.time_ms.max(usage.elapsed_micros.div_ceil(1_000));
    }
    work
}

#[tokio::test]
async fn first_stage_source_retrieves_lossless_utf16_with_exact_physical_accounting() {
    for encoding in [
        client::SourceTextEncoding::Utf16Le,
        client::SourceTextEncoding::Utf16Be,
    ] {
        let (locate, explanation, source) = first_stage_source_fixture(encoding);
        let expected_source = client_source_ref(&source.result.chunks[0].source).unwrap();
        let mut expected_usage = first_stage_known_work(&[
            &locate.result.context,
            &explanation.result.context,
            &source.result.context,
        ]);
        expected_usage.results = 1;
        expected_usage.tokens = rootlight_mcp_contract::accounting::estimate_tokens(9);
        let harness = first_stage_source_harness(locate, vec![Ok(explanation)], Ok(source), None);
        let adapter = McpAgentToolPort {
            port: Arc::clone(&harness.executor.port),
            validator: Arc::clone(&harness.executor.batch_validator),
            unsupported: harness.executor.unsupported.clone(),
            invalid_arguments: harness.executor.invalid_arguments.clone(),
            invalid_cursor: harness.executor.invalid_cursor.clone(),
            exposure_profile: ExposureProfile::Developer,
            cursor_key: harness.executor.cursor_key,
        };
        let invocation = first_stage_source_invocation();
        let context = ContextEvidenceCallContext::new(
            cancellation(),
            Instant::now() + Duration::from_secs(10),
            invocation.reservation(),
        );
        let output = adapter.retrieve(invocation, context).await.unwrap();
        assert_eq!(output.repository, repository());
        assert_eq!(output.generation, generation());
        assert_eq!(output.completeness.state, CompletenessState::Complete);
        assert_eq!(output.usage, expected_usage);
        assert_eq!(output.observations.len(), 1);
        let observation = &output.observations[0];
        assert_eq!(observation.symbol_id, Some(symbol()));
        assert_eq!(observation.source_refs, [expected_source]);
        assert_eq!(observation.source_bytes, 10);
        assert_eq!(
            observation.estimated_tokens,
            rootlight_mcp_contract::accounting::estimate_tokens(9)
        );
        let calls = harness.calls.lock().unwrap();
        let [
            ObservedCall::CodeLocate(_),
            ObservedCall::SymbolExplain(_),
            ObservedCall::SourceReadLossless(read),
        ] = calls.as_slice()
        else {
            panic!(
                "first-stage source retrieval uses the lossless call after anchor and definition lookup"
            );
        };
        assert_eq!(read.references().len(), 1);
        assert_eq!(read.references()[0].byte_range(), 2..12);
        assert_eq!(read.context_lines_before(), 0);
        assert_eq!(read.context_lines_after(), 0);
        assert!(!read.merge_overlaps());
        assert!(read.include_line_numbers());
    }
}

#[tokio::test]
async fn first_stage_source_rejects_correlation_completeness_and_total_contradictions() {
    for encoding in [
        client::SourceTextEncoding::Utf16Le,
        client::SourceTextEncoding::Utf16Be,
    ] {
        for mutation in 0..13 {
            let (locate, explanation, mut source) = first_stage_source_fixture(encoding);
            match mutation {
                0 => source.result.chunks[0].source = source_reference_without_lines(4, 12),
                1 => source.result.chunks[0].start_byte = 3,
                2 => source.result.chunks[0].content_hash = content_hash(),
                3 => source.result.total_source_bytes -= 1,
                4 => source.result.total_text_bytes -= 1,
                5 => source.result.context.usage.source_bytes -= 1,
                6 => source.result.context.usage.results = 0,
                7 => {
                    source.result.chunks.clear();
                    source.result.total_source_bytes = 0;
                    source.result.total_text_bytes = 0;
                    source.result.context.usage.results = 0;
                    source.result.context.usage.source_bytes = 0;
                }
                8 => source.result.chunks[0].physical_encoding = client::SourceTextEncoding::Utf8,
                9 => source.result.truncated = true,
                10 => {
                    source.result.execution_completeness = truncated_execution(
                        client::LimitingResourceKind::Results,
                        client::ContinuationGuidance::SplitRequest,
                    )
                }
                11 => source.result.context.generation = alternate_generation(),
                _ => source.result.chunks[0].content.push('\0'),
            }
            let expected_usage = first_stage_known_work(&[
                &locate.result.context,
                &explanation.result.context,
                &source.result.context,
            ]);
            let harness =
                first_stage_source_harness(locate, vec![Ok(explanation)], Ok(source), None);
            let error = first_stage_source_retrieve(&harness, cancellation())
                .await
                .expect_err("contradictory first-stage source response fails closed");
            assert_eq!(
                error.kind,
                ContextEvidencePortErrorKind::InvalidResponse,
                "mutation {mutation}"
            );
            assert_eq!(error.usage, expected_usage, "mutation {mutation}");
            assert_eq!(harness.call_count.load(Ordering::Relaxed), 3);
        }
    }
}

#[tokio::test]
async fn first_stage_source_adapter_failure_keeps_work_without_candidate_charge() {
    use rootlight_agent::policy::{BudgetLedger, BudgetResource, ExecutionPolicyError};

    for encoding in [
        client::SourceTextEncoding::Utf16Le,
        client::SourceTextEncoding::Utf16Be,
    ] {
        let (mut locate, mut explanation, _) = first_stage_source_fixture(encoding);
        locate.result.context.usage.source_bytes = 2;
        explanation.result.context.usage.source_bytes = 10;
        explanation.result.context.usage.estimated_tokens = 2_914;
        explanation.result.context.usage.json_bytes = 2_914;
        explanation.result.context.usage.memory_bytes = Some(2_050);
        explanation.result.context.usage.elapsed_micros = 5_001;
        let known = first_stage_known_work(&[&locate.result.context, &explanation.result.context]);
        let expected = BudgetCharge {
            results: 0,
            tokens: 0,
            ..known
        };
        for client_error in [ClientPortError::Transport, ClientPortError::InvalidResponse] {
            let make_harness = || {
                first_stage_source_harness(
                    locate.clone(),
                    vec![Ok(explanation.clone())],
                    Err(client_error.clone()),
                    None,
                )
            };
            let direct_harness = make_harness();
            let direct = first_stage_source_retrieve(&direct_harness, cancellation())
                .await
                .unwrap_err();
            assert_eq!(direct.usage, known);
            let reservation = first_stage_source_invocation().reservation();
            let mut raw_ledger = BudgetLedger::with_token_limit(4_000);
            assert_eq!(
                raw_ledger
                    .reserve(reservation)
                    .unwrap()
                    .commit(direct.usage),
                Err(ExecutionPolicyError::BudgetExceeded {
                    resource: BudgetResource::Tokens
                })
            );
            let harness = make_harness();
            let error = first_stage_source_adapter_retrieve(&harness)
                .await
                .unwrap_err();
            assert_eq!(error.kind, direct.kind);
            assert_eq!(error.usage, expected);
            let mut projected_ledger = BudgetLedger::with_token_limit(4_000);
            projected_ledger
                .reserve(reservation)
                .unwrap()
                .commit(error.usage)
                .unwrap();
            assert_eq!(projected_ledger.consumed(), expected);
            assert_eq!(harness.call_count.load(Ordering::Relaxed), 3);
            assert!(matches!(
                harness.calls.lock().unwrap().last(),
                Some(ObservedCall::SourceReadLossless(_))
            ));
        }
    }
}

#[tokio::test]
async fn first_stage_source_adapter_later_explanation_failure_keeps_known_work() {
    let (mut locate, mut explanation, _) =
        first_stage_source_fixture(client::SourceTextEncoding::Utf16Be);
    let mut second_hit = locate.result.hits[0].clone();
    second_hit.symbol = Some(missing_symbol());
    locate.result.hits.push(second_hit);
    locate.result.context.usage.results = 2;
    locate.result.context.usage.source_bytes = 2;
    explanation.result.context.usage.source_bytes = 10;
    explanation.result.context.usage.estimated_tokens = 2_914;
    explanation.result.context.usage.json_bytes = 2_914;
    explanation.result.context.usage.memory_bytes = Some(2_050);
    explanation.result.context.usage.elapsed_micros = 5_001;
    let known = first_stage_known_work(&[&locate.result.context, &explanation.result.context]);
    let expected = BudgetCharge {
        results: 0,
        tokens: 0,
        ..known
    };
    for client_error in [ClientPortError::Transport, ClientPortError::InvalidResponse] {
        let make_harness = || {
            first_stage_source_harness(
                locate.clone(),
                vec![Ok(explanation.clone()), Err(client_error.clone())],
                Err(ClientPortError::Executor),
                None,
            )
        };
        let direct_harness = make_harness();
        let direct = first_stage_source_retrieve(&direct_harness, cancellation())
            .await
            .unwrap_err();
        assert_eq!(direct.usage, known);
        let harness = make_harness();
        let error = first_stage_source_adapter_retrieve(&harness)
            .await
            .unwrap_err();
        assert_eq!(error.kind, direct.kind);
        assert_eq!(error.usage, expected);
        assert_eq!(harness.call_count.load(Ordering::Relaxed), 3);
        let calls = harness.calls.lock().unwrap();
        let [
            ObservedCall::CodeLocate(_),
            ObservedCall::SymbolExplain(first),
            ObservedCall::SymbolExplain(second),
        ] = calls.as_slice()
        else {
            panic!("a failed second explanation starts no source read");
        };
        assert_eq!(first.symbols(), [symbol()]);
        assert_eq!(second.symbols(), [missing_symbol()]);
    }
}

#[tokio::test]
async fn first_stage_source_failure_preserves_resolved_and_explained_work() {
    let (locate, explanation, _) = first_stage_source_fixture(client::SourceTextEncoding::Utf16Le);
    let expected_usage =
        first_stage_known_work(&[&locate.result.context, &explanation.result.context]);
    for error in [ClientPortError::Transport, ClientPortError::InvalidResponse] {
        let harness = first_stage_source_harness(
            locate.clone(),
            vec![Ok(explanation.clone())],
            Err(error.clone()),
            None,
        );
        let mapped = first_stage_source_retrieve(&harness, cancellation())
            .await
            .unwrap_err();
        let expected_kind = if error == ClientPortError::InvalidResponse {
            ContextEvidencePortErrorKind::InvalidResponse
        } else {
            ContextEvidencePortErrorKind::Unavailable
        };
        assert_eq!(mapped.kind, expected_kind);
        assert_eq!(mapped.usage, expected_usage);
        assert_eq!(harness.call_count.load(Ordering::Relaxed), 3);
    }
}

#[tokio::test]
async fn first_stage_source_second_explanation_failure_preserves_earlier_work() {
    let (mut locate, explanation, _) =
        first_stage_source_fixture(client::SourceTextEncoding::Utf16Le);
    let mut second_hit = locate.result.hits[0].clone();
    second_hit.symbol = Some(missing_symbol());
    locate.result.hits.push(second_hit);
    locate.result.context.usage.results = 2;
    let expected_usage =
        first_stage_known_work(&[&locate.result.context, &explanation.result.context]);
    let harness = first_stage_source_harness(
        locate,
        vec![Ok(explanation), Err(ClientPortError::Transport)],
        Err(ClientPortError::Executor),
        None,
    );
    let error = first_stage_source_retrieve(&harness, cancellation())
        .await
        .unwrap_err();
    assert_eq!(error.kind, ContextEvidencePortErrorKind::Unavailable);
    assert_eq!(error.usage, expected_usage);
    let calls = harness.calls.lock().unwrap();
    let [
        ObservedCall::CodeLocate(_),
        ObservedCall::SymbolExplain(first),
        ObservedCall::SymbolExplain(second),
    ] = calls.as_slice()
    else {
        panic!("failed second explanation starts no source read");
    };
    assert_eq!(first.symbols(), [symbol()]);
    assert_eq!(second.symbols(), [missing_symbol()]);
}

#[tokio::test]
async fn first_stage_source_invalid_explanation_preserves_received_work() {
    for invalid_identity in [true, false] {
        let (locate, mut explanation, _) =
            first_stage_source_fixture(client::SourceTextEncoding::Utf16Be);
        if invalid_identity {
            explanation.result.context.generation = alternate_generation();
        } else {
            explanation.result.execution_completeness.state =
                ClientResultCompletenessState::Truncated;
        }
        let expected_usage =
            first_stage_known_work(&[&locate.result.context, &explanation.result.context]);
        let harness = first_stage_source_harness(
            locate,
            vec![Ok(explanation)],
            Err(ClientPortError::Executor),
            None,
        );
        let error = first_stage_source_retrieve(&harness, cancellation())
            .await
            .unwrap_err();
        assert_eq!(error.kind, ContextEvidencePortErrorKind::InvalidResponse);
        assert_eq!(error.usage, expected_usage);
        assert_eq!(harness.call_count.load(Ordering::Relaxed), 2);
    }
}

#[tokio::test]
async fn first_stage_source_empty_truncation_preserves_work_and_cancellation() {
    for cancel_on_return in [false, true] {
        let (locate, explanation, mut source) =
            first_stage_source_fixture(client::SourceTextEncoding::Utf16Le);
        source.result.chunks.clear();
        source.result.total_source_bytes = 0;
        source.result.total_text_bytes = 0;
        source.result.context.usage.results = 0;
        source.result.context.usage.source_bytes = 0;
        source.result.truncated = true;
        source.result.execution_completeness = truncated_execution(
            client::LimitingResourceKind::Results,
            client::ContinuationGuidance::SplitRequest,
        );
        let mut expected_usage = first_stage_known_work(&[
            &locate.result.context,
            &explanation.result.context,
            &source.result.context,
        ]);
        let (sender, receiver) = watch::channel(false);
        let harness = first_stage_source_harness(
            locate,
            vec![Ok(explanation)],
            Ok(source),
            cancel_on_return.then(|| sender.clone()),
        );
        let result = first_stage_source_retrieve(&harness, RequestCancellation { receiver }).await;
        if cancel_on_return {
            let error = result.expect_err(
                "cancellation after source response retains measured work even without chunks",
            );
            assert_eq!(error.kind, ContextEvidencePortErrorKind::Cancelled);
            assert_eq!(error.usage, expected_usage);
        } else {
            let output = result.expect("declared empty truncation is not false completeness");
            expected_usage.results = 0;
            expected_usage.tokens = 0;
            assert_eq!(output.usage, expected_usage);
            assert!(output.observations.is_empty());
            assert_eq!(output.completeness.state, CompletenessState::Truncated);
        }
        assert_eq!(harness.call_count.load(Ordering::Relaxed), 3);
    }
}

#[tokio::test]
async fn first_stage_source_preserves_order_and_admits_only_declared_prefix_subsets() {
    for mode in 0..3 {
        let (mut locate, first, mut source) =
            first_stage_source_fixture(client::SourceTextEncoding::Utf16Be);
        let first_chunk = source.result.chunks[0].clone();
        let second_reference = client::SourceReference::new(
            repository(),
            generation(),
            file(),
            4..8,
            first_chunk.content_hash,
            None,
        )
        .unwrap();
        let mut second = first.clone();
        second.result.symbols[0].symbol = missing_symbol();
        second.result.symbols[0].definition = second_reference.clone();
        let mut second_hit = locate.result.hits[0].clone();
        second_hit.symbol = Some(missing_symbol());
        second_hit.source = Some(second_reference.clone());
        locate.result.hits.push(second_hit);
        locate.result.context.usage.results = 2;
        let mut second_chunk = first_chunk.clone();
        second_chunk.source = second_reference.clone();
        second_chunk.start_byte = 4;
        second_chunk.end_byte = 8;
        second_chunk.end_line = Some(1);
        second_chunk.content = "\u{1f642}".into();
        source.result.chunks.push(second_chunk);
        source.result.context.usage.results = 2;
        source.result.context.usage.source_bytes = 14;
        source.result.total_source_bytes = 14;
        source.result.total_text_bytes = 13;
        if mode == 1 {
            source.result.chunks.reverse();
        }
        if mode == 2 {
            source.result.chunks.truncate(1);
            source.result.context.usage.results = 1;
            source.result.context.usage.source_bytes = 10;
            source.result.total_source_bytes = 10;
            source.result.total_text_bytes = 9;
            source.result.truncated = true;
            source.result.execution_completeness = truncated_execution(
                client::LimitingResourceKind::Results,
                client::ContinuationGuidance::SplitRequest,
            );
        }
        let mut expected_usage = first_stage_known_work(&[
            &locate.result.context,
            &first.result.context,
            &second.result.context,
            &source.result.context,
        ]);
        let harness =
            first_stage_source_harness(locate, vec![Ok(first), Ok(second)], Ok(source), None);
        let result = first_stage_source_retrieve(&harness, cancellation()).await;
        if mode == 1 {
            let error =
                result.expect_err("reordered chunks cannot be relabeled as requested definitions");
            assert_eq!(error.kind, ContextEvidencePortErrorKind::InvalidResponse);
            assert_eq!(error.usage, expected_usage);
        } else {
            let output = result.unwrap();
            let count = if mode == 2 { 1 } else { 2 };
            expected_usage.results = count;
            expected_usage.tokens = rootlight_mcp_contract::accounting::estimate_tokens(9)
                + if mode == 2 {
                    0
                } else {
                    rootlight_mcp_contract::accounting::estimate_tokens(4)
                };
            assert_eq!(output.usage, expected_usage);
            assert_eq!(
                output.observations[0].source_refs,
                [client_source_ref(&first_chunk.source).unwrap()]
            );
            if mode == 0 {
                assert_eq!(
                    output.observations[1].source_refs,
                    [client_source_ref(&second_reference).unwrap()]
                );
                assert_eq!(output.observations[1].symbol_id, Some(missing_symbol()));
            }
            assert_eq!(
                output.completeness.state,
                if mode == 2 {
                    CompletenessState::Truncated
                } else {
                    CompletenessState::Complete
                }
            );
        }
        assert_eq!(harness.call_count.load(Ordering::Relaxed), 4);
    }
}

fn context_source_harness(content: Vec<u8>) -> Harness {
    let bytes = content.len();
    let end = 4 + u64::try_from(bytes).expect("fixture length fits u64");
    let reference = source_reference(4, end, 2, 2);
    let mut explain = explain_response(reference.clone());
    explain.result.unresolved_symbols.clear();
    let mut source = source_read_response(source_reference(4, 12, 2, 2));
    source.result.context.usage.source_bytes = u64::try_from(bytes).unwrap();
    source.result.total_source_bytes = u64::try_from(bytes).unwrap();
    let chunk = &mut source.result.chunks[0];
    chunk.source = reference.clone();
    chunk.end_byte = end;
    chunk.content = content;
    Harness::new(FakeOutcome::SourceReadSymbolResolution {
        explain: Ok(explain),
        source: Box::new(Ok(source)),
    })
}

#[tokio::test]
async fn context_pack_accepts_source_within_its_provider_byte_reservation() {
    for bytes in [512_usize, 513, 2_048] {
        let end = 4 + u64::try_from(bytes).expect("fixture length fits u64");
        let harness = context_source_harness(vec![b'x'; bytes]);
        let result = execute(
            &harness.executor,
            VerticalTool::ContextPack,
            json!({
                "repository": {"repository_id": repository()},
                "task": "explain the selected source symbol",
                "seeds": {"symbols": [symbol()]},
                "sections": ["definitions", "source"],
                "source_policy": "references_only",
                "response_profile": "compact",
                "token_budget": 4000
            }),
        )
        .await
        .unwrap_or_else(|error| panic!("{bytes} source bytes must fit: {error:?}"));
        let ToolResponse::Success(pack) = decode::<ContextPackOutput>(result) else {
            panic!("expected a source-backed pack for {bytes} bytes");
        };
        assert_eq!(pack.generation.generation_id, generation());
        assert!(pack.data.items.iter().any(|item| {
            item.symbol_id == Some(symbol())
                && item.source_ref.as_ref().is_some_and(|source| {
                    source.span().start_byte() == 4 && source.span().end_byte() == end
                })
        }));
        assert!(pack.data.omitted.iter().any(|omission| {
            omission.role == Some(rootlight_mcp_contract::context::EvidenceRole::Implementation)
                && omission.reason.as_str() == "selection_diversity"
                && omission.count == 1
                && omission.resumable
                && omission.continuation.is_none()
        }));
        let cursor = pack.next_cursor.0.as_ref().expect("omitted source resumes");
        assert!(pack.data.followups.iter().any(|followup| {
            followup.tool == "context.pack" && followup.continuation.as_ref() == Some(cursor)
        }));
        assert_eq!(pack.usage.source_bytes, u64::try_from(bytes).unwrap());
        assert!(pack.usage.estimated_tokens <= 4000);
    }
}

#[tokio::test]
async fn context_pack_source_accounting_preserves_utf8_and_byte_limits() {
    for content in ["λ".repeat(513).into_bytes(), vec![b'x'; 2_049]] {
        let bytes = content.len();
        let harness = context_source_harness(content);
        let result = execute(
            &harness.executor,
            VerticalTool::ContextPack,
            json!({
                "repository": {"repository_id": repository()},
                "task": "explain the selected source symbol",
                "seeds": {"symbols": [symbol()]},
                "sections": ["source"],
                "source_policy": "references_only",
                "token_budget": 4000
            }),
        )
        .await;
        if bytes > 2_048 {
            let error = result.expect_err("the exact provider source-byte ceiling is unchanged");
            assert_canonical_budget_error(error.public_error().expect("a typed budget error"));
        } else {
            let ToolResponse::Success(pack) = decode::<ContextPackOutput>(
                result.expect("multibyte source within the byte ceiling fits"),
            ) else {
                panic!("expected a source-backed pack");
            };
            assert_eq!(pack.usage.source_bytes, u64::try_from(bytes).unwrap());
            assert!(pack.data.items.iter().any(|item| {
                item.role == rootlight_mcp_contract::context::EvidenceRole::Implementation
                    && item.source_ref.as_ref().is_some_and(|source| {
                        source.generation() == generation()
                            && source.span().end_byte() == 4 + u64::try_from(bytes).unwrap()
                    })
            }));
        }
    }
}

#[tokio::test]
async fn context_pack_assembles_definition_evidence_under_budget() {
    let mut response = explain_response(source_reference(4, 12, 2, 2));
    // The daemon's rich response can exceed the compact pack reservation even
    // when its projected definition is small enough for the caller's budget.
    response.result.context.usage.estimated_tokens = 2_914;
    response.result.context.usage.json_bytes = 2_914;
    response.result.context.usage.memory_bytes = Some(2_050);
    let harness = Harness::new(FakeOutcome::SymbolExplain(Ok(response)));
    let arguments = json!({
        "repository": {"repository_id": repository()},
        "task": "fix the duplicate payment bug",
        "seeds": {"symbols": [symbol()]},
        "token_budget": 4500
    });
    let first: ContextPackOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::ContextPack,
            arguments.clone(),
        )
        .await
        .expect("context pack maps"),
    );
    let second: ContextPackOutput = decode(
        execute(&harness.executor, VerticalTool::ContextPack, arguments)
            .await
            .expect("context pack maps again"),
    );

    let ToolResponse::Success(pack) = first else {
        panic!("expected context pack success");
    };
    assert_eq!(pack.generation.generation_id, generation());
    assert!(
        !pack.data.items.is_empty(),
        "pack includes definition evidence"
    );
    assert_eq!(pack.data.items[0].symbol_id, Some(symbol()));
    assert!(pack.data.pack_id.as_str().starts_with("pack1_"));
    assert!(!pack.data.followups.is_empty());

    // The pack identity is deterministic for the same generation and request.
    let ToolResponse::Success(second) = second else {
        panic!("expected context pack success");
    };
    assert_eq!(pack.data.pack_id, second.data.pack_id);
}

#[tokio::test]
async fn repo_list_maps_registered_repositories() {
    let harness = Harness::new(FakeOutcome::RepositoryList(Ok(RepositoryList {
        repositories: vec![RepositoryListEntry {
            repository_id: repository(),
            active_generation: generation(),
            languages: vec!["rust".to_owned()],
            structural_freshness: "current".to_owned(),
            semantic_freshness: "current".to_owned(),
            state: "ready".to_owned(),
        }],
    })));
    let output: RepoListOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoList,
            json!({"max_results": 10}),
        )
        .await
        .expect("repo list maps"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected repo list success");
    };
    assert_eq!(output.data.total_count, 1);
    assert_eq!(output.data.repositories.len(), 1);
    assert_eq!(output.data.repositories[0].repository_id, repository());
    assert_eq!(output.data.repositories[0].state, RepositoryState::Ready);
    assert_eq!(
        output.data.repositories[0].active_generation.0,
        Some(generation())
    );
    assert_eq!(output.data.repositories[0].display_name, "repository");
    assert_eq!(output.data.repositories[0].generation_count, 1);
    assert_eq!(output.usage.rows, 1);
    assert!(output.snapshot_id.as_str().starts_with("catalog1_"));
}

#[tokio::test]
async fn repo_list_empty_catalog_is_a_success_with_exact_accounting() {
    let harness = Harness::new(FakeOutcome::RepositoryList(Ok(RepositoryList {
        repositories: Vec::new(),
    })));
    let output = execute(
        &harness.executor,
        VerticalTool::RepoList,
        json!({"max_results": 200}),
    )
    .await
    .expect("an empty catalog is a successful page");
    let serialized =
        serde_json::to_vec(&Value::Object(output.clone())).expect("catalog response serializes");
    let json_bytes = output["usage"]["json_bytes"]
        .as_u64()
        .expect("json byte count is numeric");
    let estimated_tokens = output["usage"]["estimated_tokens"]
        .as_u64()
        .expect("token estimate is numeric");

    assert_eq!(output["schema_version"], "2.0");
    assert_eq!(output["data"]["repositories"], json!([]));
    assert_eq!(output["data"]["total_count"], 0);
    assert_eq!(output["truncated"], false);
    assert!(output["next_cursor"].is_null());
    assert_eq!(output["usage"]["rows"], 0);
    assert!(
        output["usage"]["wall_time_ms"]
            .as_u64()
            .is_some_and(|elapsed| elapsed >= 1),
        "elapsed time is measured through mapping and accounting stabilization"
    );
    assert_eq!(
        json_bytes,
        u64::try_from(serialized.len()).expect("test response size fits u64")
    );
    assert!(
        json_bytes >= 100,
        "the fixed point must cross the one-to-three digit byte boundary"
    );
    assert_eq!(
        estimated_tokens,
        rootlight_mcp_contract::accounting::estimate_tokens(serialized.len())
    );
    assert!(output.get("repository").is_none());
    assert!(output.get("generation").is_none());
    assert!(output.get("coverage").is_none());
    assert_eq!(output["usage"]["trace_id"], "catalog-page");
    assert!(!String::from_utf8_lossy(&serialized).contains("C:\\"));
    assert!(!String::from_utf8_lossy(&serialized).contains("/Users/"));
}

#[test]
fn repo_list_transport_wait_preserves_elapsed_and_resource_limits() {
    let output = CatalogEnvelope {
        schema_version: RepoListSchemaVersion::V2_0,
        snapshot_id: CatalogSnapshotId::parse("catalog1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .expect("test snapshot identity is valid"),
        data: RepoListData {
            repositories: vec![
                map_catalog_entry(catalog_entry(1, "catalog elapsed fixture")).unwrap(),
            ],
            total_count: 1,
            explanation: None,
        },
        truncated: false,
        next_cursor: RequiredNullable(None),
        usage: UsageSummary {
            rows: 1,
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
    let limits = BudgetLimits::server_ceiling();
    let elapsed = Duration::from_millis(limits.maximums().time_ms + 1);
    let started = Instant::now().checked_sub(elapsed).unwrap();
    let response = serialize_catalog_success(output.clone(), started)
        .expect("catalog transport waiting is not an analytical execution deadline");
    let serialized = serde_json::to_vec(&Value::Object(response.clone())).unwrap();
    assert_eq!(
        response["data"]["repositories"].as_array().unwrap().len(),
        1
    );
    assert_eq!(response["data"]["total_count"], 1);
    assert_eq!(response["usage"]["rows"], 1);
    assert!(
        response["usage"]["wall_time_ms"].as_u64().unwrap()
            >= u64::try_from(elapsed.as_millis()).unwrap()
    );
    assert_eq!(response["usage"]["json_bytes"], serialized.len());
    assert_eq!(
        response["usage"]["estimated_tokens"],
        rootlight_mcp_contract::accounting::estimate_tokens(serialized.len())
    );
    assert!(
        serialize_measured_success(output.clone(), started, limits, |value| &mut value.usage)
            .is_err(),
        "budget-bearing analytical responses retain their existing time ceiling"
    );
    let mut over_limit = output;
    over_limit.usage.rows = limits.maximums().rows + 1;
    assert!(serialize_catalog_success(over_limit, Instant::now()).is_err());
}

#[tokio::test]
async fn repo_list_exact_page_boundary_has_no_continuation() {
    let entries = (1..=2)
        .map(|marker| RepositoryListEntry {
            repository_id: RepositoryId::from_bytes([marker; 16]),
            active_generation: generation(),
            languages: vec!["rust".to_owned()],
            structural_freshness: "current".to_owned(),
            semantic_freshness: "current".to_owned(),
            state: "ready".to_owned(),
        })
        .collect();
    let harness = Harness::new(FakeOutcome::RepositoryList(Ok(RepositoryList {
        repositories: entries,
    })));
    let output: RepoListOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoList,
            json!({"max_results": 2}),
        )
        .await
        .expect("exact-boundary page maps"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected repo list success");
    };
    assert_eq!(output.data.repositories.len(), 2);
    assert_eq!(output.data.total_count, 2);
    assert!(!output.truncated);
    assert!(output.next_cursor.0.is_none());
    assert_eq!(output.usage.rows, 2);
}

#[tokio::test]
async fn repo_list_paginates_with_authenticated_cursor() {
    let registered: std::collections::BTreeSet<_> = accepted_field_evidence()
        .into_iter()
        .filter(|evidence| evidence.oracle == AcceptedFieldOracle::OutputSelection)
        .flat_map(|evidence| {
            evidence
                .fields
                .iter()
                .copied()
                .map(move |field| (evidence.tool.name(), field))
        })
        .collect();
    assert_eq!(
        registered,
        std::collections::BTreeSet::from([
            ("repo.list", "cursor"),
            ("repo.list", "max_results"),
            ("repo.list", "query"),
            ("repo.list", "states")
        ])
    );

    let entries: Vec<RepositoryListEntry> = (0..3u8)
        .map(|i| RepositoryListEntry {
            repository_id: RepositoryId::from_bytes([i + 1; 16]),
            active_generation: generation(),
            languages: vec!["rust".to_owned()],
            structural_freshness: "current".to_owned(),
            semantic_freshness: "current".to_owned(),
            state: "ready".to_owned(),
        })
        .collect();
    let harness = Harness::new(FakeOutcome::RepositoryList(Ok(RepositoryList {
        repositories: entries,
    })));
    let first: RepoListOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoList,
            json!({"max_results": 2}),
        )
        .await
        .expect("first page maps"),
    );
    let ToolResponse::Success(first) = first else {
        panic!("expected first page success");
    };
    assert_eq!(first.data.total_count, 3);
    assert_eq!(first.data.repositories.len(), 2);
    assert!(first.truncated);
    let cursor = first
        .next_cursor
        .0
        .expect("first page has a continuation cursor");

    let second: RepoListOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoList,
            json!({"max_results": 2, "cursor": cursor.as_str()}),
        )
        .await
        .expect("second page maps"),
    );
    let ToolResponse::Success(second) = second else {
        panic!("expected second page success");
    };
    assert_eq!(second.data.repositories.len(), 1);
    assert_ne!(
        first.data.repositories[0].repository_id,
        second.data.repositories[0].repository_id
    );
    assert!(!second.truncated);
    assert!(second.next_cursor.0.is_none());
    assert_eq!(second.usage.rows, 1);
}

#[tokio::test]
async fn pinned_catalog_continuation_ignores_a_new_live_order() {
    let snapshot = [17; 32];
    let responses = VecDeque::from([
        Ok(catalog_page(
            snapshot,
            vec![catalog_entry(1, "same"), catalog_entry(2, "same")],
            3,
            true,
        )),
        // A newly inserted live entry that sorts before marker 3 is absent:
        // the daemon responds from the snapshot pinned by page one.
        Ok(catalog_page(
            snapshot,
            vec![catalog_entry(3, "same")],
            3,
            false,
        )),
    ]);
    let harness = Harness::with_cursor_key(
        FakeOutcome::RepositoryCatalogPageSequence(Arc::new(Mutex::new(responses))),
        [7; 32],
    );
    let first: RepoListOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoList,
            json!({"max_results": 2}),
        )
        .await
        .expect("first snapshot page maps"),
    );
    let ToolResponse::Success(first) = first else {
        panic!("expected first page success");
    };
    let cursor = first.next_cursor.0.expect("first page continues");
    let second: RepoListOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoList,
            json!({"max_results": 2, "cursor": cursor.as_str()}),
        )
        .await
        .expect("pinned continuation maps"),
    );
    let ToolResponse::Success(second) = second else {
        panic!("expected final page success");
    };
    let ids: Vec<_> = first
        .data
        .repositories
        .iter()
        .chain(&second.data.repositories)
        .map(|entry| entry.repository_id)
        .collect();
    assert_eq!(
        ids,
        vec![
            RepositoryId::from_bytes([1; 16]),
            RepositoryId::from_bytes([2; 16]),
            RepositoryId::from_bytes([3; 16])
        ],
        "equal display names remain ordered by repository identity without duplicates"
    );
    assert_eq!(first.snapshot_id, second.snapshot_id);

    let calls = harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned");
    let Some(ObservedCall::RepositoryList(continuation)) = calls.get(1) else {
        panic!("second call is a catalog continuation");
    };
    assert_eq!(
        continuation.snapshot_id(),
        Some(RepositoryCatalogSnapshotId::from_bytes(snapshot))
    );
    assert!(continuation.after().is_some());
}

#[test]
fn repo_list_query_normalization_is_case_folded_and_canonical() {
    let normalized = |query: Option<&str>| {
        RepositoryCatalogPageRequest::new(20, query, None, None, None)
            .expect("test query is valid")
            .normalized_query()
            .map(str::to_owned)
    };
    assert_eq!(normalized(Some("Straße")), Some("strasse".to_owned()));
    assert_eq!(normalized(Some("STRASSE")), Some("strasse".to_owned()));
    assert_eq!(normalized(Some("e\u{301}")), normalized(Some("é")));
    assert_eq!(normalized(Some("")), None);
    assert_eq!(normalized(None), None);
}

#[tokio::test]
async fn repo_list_forwards_canonical_query_and_state_filters() {
    let harness = Harness::new(FakeOutcome::RepositoryList(Ok(RepositoryList {
        repositories: vec![
            RepositoryListEntry {
                repository_id: RepositoryId::from_bytes([1; 16]),
                active_generation: generation(),
                languages: vec!["rust".to_owned()],
                structural_freshness: "current".to_owned(),
                semantic_freshness: "current".to_owned(),
                state: "ready".to_owned(),
            },
            RepositoryListEntry {
                repository_id: RepositoryId::from_bytes([2; 16]),
                active_generation: generation(),
                languages: vec!["rust".to_owned()],
                structural_freshness: "current".to_owned(),
                semantic_freshness: "stale".to_owned(),
                state: "degraded".to_owned(),
            },
        ],
    })));
    let output: RepoListOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoList,
            json!({
                "query": "Straße",
                "states": ["ready", "ready"],
                "max_results": 10
            }),
        )
        .await
        .expect("filtered catalog page maps"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected catalog success");
    };
    assert_eq!(output.data.total_count, 1);
    assert_eq!(output.data.repositories.len(), 1);
    assert_eq!(output.data.repositories[0].state, RepositoryState::Ready);
    assert_eq!(output.data.repositories[0].display_name, "strasse");
    let ObservedCall::RepositoryList(request) = harness.only_call() else {
        panic!("expected one catalog page call");
    };
    assert_eq!(request.normalized_query(), Some("strasse"));
    assert_eq!(
        request.states(),
        Some([RepositoryCatalogState::Ready].as_slice())
    );
}

#[tokio::test]
async fn repo_list_cursor_accepts_equivalent_normalized_query() {
    let entries: Vec<RepositoryListEntry> = (0..3_u8)
        .map(|index| RepositoryListEntry {
            repository_id: RepositoryId::from_bytes([index + 1; 16]),
            active_generation: generation(),
            languages: vec!["rust".to_owned()],
            structural_freshness: "current".to_owned(),
            semantic_freshness: "current".to_owned(),
            state: "ready".to_owned(),
        })
        .collect();
    let harness = Harness::with_cursor_key(
        FakeOutcome::RepositoryList(Ok(RepositoryList {
            repositories: entries,
        })),
        [7; 32],
    );
    let first: RepoListOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoList,
            json!({"query": "Straße", "max_results": 2}),
        )
        .await
        .expect("first page maps"),
    );
    let ToolResponse::Success(first) = first else {
        panic!("expected first page success");
    };
    let cursor = first
        .next_cursor
        .0
        .expect("first page has a continuation cursor");

    let second: RepoListOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoList,
            json!({"query": "STRASSE", "max_results": 2, "cursor": cursor.as_str()}),
        )
        .await
        .expect("equivalent query resumes the cursor"),
    );
    let ToolResponse::Success(second) = second else {
        panic!("expected second page success");
    };
    assert_eq!(second.data.repositories.len(), 1);

    let calls = harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned");
    assert_eq!(calls.len(), 2);
    for call in calls.iter() {
        let ObservedCall::RepositoryList(request) = call else {
            panic!("expected only repository list calls");
        };
        assert_eq!(request.normalized_query(), Some("strasse"));
    }
}

#[tokio::test]
async fn repo_list_cursor_binds_query_and_state_presence_before_daemon_work() {
    let entries: Vec<_> = (1..=3)
        .map(|marker| RepositoryListEntry {
            repository_id: RepositoryId::from_bytes([marker; 16]),
            active_generation: generation(),
            languages: vec!["rust".to_owned()],
            structural_freshness: "current".to_owned(),
            semantic_freshness: "current".to_owned(),
            state: "ready".to_owned(),
        })
        .collect();
    let harness = Harness::with_cursor_key(
        FakeOutcome::RepositoryList(Ok(RepositoryList {
            repositories: entries,
        })),
        [7; 32],
    );
    let first: RepoListOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoList,
            json!({"max_results": 2}),
        )
        .await
        .expect("first page maps"),
    );
    let ToolResponse::Success(first) = first else {
        panic!("expected first page success");
    };
    let cursor = first.next_cursor.0.expect("first page continues");

    for (label, changed) in [
        (
            "query",
            json!({"max_results": 2, "query": "other", "cursor": cursor.as_str()}),
        ),
        (
            "explicit empty states",
            json!({"max_results": 2, "states": [], "cursor": cursor.as_str()}),
        ),
        (
            "state filter",
            json!({"max_results": 2, "states": ["ready"], "cursor": cursor.as_str()}),
        ),
        (
            "page size",
            json!({"max_results": 3, "cursor": cursor.as_str()}),
        ),
    ] {
        let error = execute(&harness.executor, VerticalTool::RepoList, changed)
            .await
            .expect_err(label);
        let public = error
            .public_error()
            .expect("cursor context failure is public");
        assert_eq!(public.code(), ErrorCode::InvalidCursor, "{label}");
        assert!(
            public
                .next_actions()
                .contains(&NextAction::RestartEnumeration),
            "{label}"
        );
    }
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "context mismatches are authenticated before daemon lookup"
    );
    assert_eq!(
        harness.prepare_count.load(Ordering::Relaxed),
        1,
        "context mismatches are authenticated before daemon readiness"
    );
}

#[tokio::test]
async fn cursor_signed_with_one_key_is_rejected_under_another() {
    let entries: Vec<RepositoryListEntry> = (0..3u8)
        .map(|i| RepositoryListEntry {
            repository_id: RepositoryId::from_bytes([i + 1; 16]),
            active_generation: generation(),
            languages: vec!["rust".to_owned()],
            structural_freshness: "current".to_owned(),
            semantic_freshness: "current".to_owned(),
            state: "ready".to_owned(),
        })
        .collect();
    let list = || {
        FakeOutcome::RepositoryList(Ok(RepositoryList {
            repositories: entries.clone(),
        }))
    };
    let first: RepoListOutput = decode(
        execute(
            &Harness::with_cursor_key(list(), [7_u8; 32]).executor,
            VerticalTool::RepoList,
            json!({"max_results": 2}),
        )
        .await
        .expect("first page maps"),
    );
    let ToolResponse::Success(first) = first else {
        panic!("expected first page success");
    };
    let cursor = first
        .next_cursor
        .0
        .expect("first page has a continuation cursor");

    // The same cursor under a different signing key must fail as invalid.
    let error = execute(
        &Harness::with_cursor_key(list(), [9_u8; 32]).executor,
        VerticalTool::RepoList,
        json!({"max_results": 2, "cursor": cursor.as_str()}),
    )
    .await
    .expect_err("cursor signed under another key is rejected");
    let public = error
        .public_error()
        .expect("cursor failure is a checked public error");
    assert_eq!(public.code(), ErrorCode::InvalidCursor);
}

#[tokio::test]
async fn cursor_is_rejected_after_executor_process_restart() {
    const CHILD_MODE: &str = "ROOTLIGHT_CURSOR_RESTART_CHILD";
    const FIXTURE_PATH: &str = "ROOTLIGHT_CURSOR_RESTART_FIXTURE";
    const TEST_NAME: &str = "executor::tests::cursor_is_rejected_after_executor_process_restart";

    let entries = || {
        (0..3_u8)
            .map(|index| RepositoryListEntry {
                repository_id: RepositoryId::from_bytes([index + 1; 16]),
                active_generation: generation(),
                languages: vec!["rust".to_owned()],
                structural_freshness: "current".to_owned(),
                semantic_freshness: "current".to_owned(),
                state: "ready".to_owned(),
            })
            .collect()
    };

    if let Some(mode) = std::env::var_os(CHILD_MODE) {
        let fixture = std::env::var_os(FIXTURE_PATH)
            .map(std::path::PathBuf::from)
            .expect("child fixture path is present");
        let harness = Harness::new(FakeOutcome::RepositoryList(Ok(RepositoryList {
            repositories: entries(),
        })));
        if mode == "issue" {
            let output: RepoListOutput = decode(
                execute(
                    &harness.executor,
                    VerticalTool::RepoList,
                    json!({"max_results": 2}),
                )
                .await
                .expect("issuing process returns a first page"),
            );
            let ToolResponse::Success(output) = output else {
                panic!("expected first page success");
            };
            let cursor = output
                .next_cursor
                .0
                .expect("issuing process returns a continuation");
            std::fs::write(fixture, cursor.as_str()).expect("child writes cursor fixture");
            return;
        }

        let cursor = std::fs::read_to_string(&fixture).expect("restart process reads cursor");
        let error = execute(
            &harness.executor,
            VerticalTool::RepoList,
            json!({"max_results": 2, "cursor": cursor}),
        )
        .await
        .expect_err("a restarted executor rejects the retired process key");
        let public = error
            .public_error()
            .expect("restart failure is a checked public error");
        assert_eq!(public.code(), ErrorCode::InvalidCursor);
        assert!(
            public
                .next_actions()
                .contains(&NextAction::RestartEnumeration)
        );
        std::fs::write(fixture, "invalid_cursor:restart_enumeration")
            .expect("child writes restart result");
        return;
    }

    let directory = tempfile::tempdir().expect("restart fixture directory exists");
    let fixture = directory.path().join("cursor.txt");
    let executable = std::env::current_exe().expect("test executable path is available");
    for mode in ["issue", "validate"] {
        let output = Command::new(&executable)
            .args(["--exact", TEST_NAME])
            .env(CHILD_MODE, mode)
            .env(FIXTURE_PATH, &fixture)
            .output()
            .expect("cursor child process starts");
        assert!(
            output.status.success(),
            "{mode} child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(
        std::fs::read_to_string(fixture).expect("parent reads restart result"),
        "invalid_cursor:restart_enumeration"
    );
}

#[test]
fn executor_fails_closed_when_cursor_key_provider_fails() {
    struct FailingProvider;

    impl CursorKeyProvider for FailingProvider {
        fn load(&self) -> Result<CursorSigningKey, ToolExecutorBuildError> {
            Err(ToolExecutorBuildError::CursorKeyInitialization)
        }
    }

    let calls = Arc::new(Mutex::new(Vec::new()));
    let call_count = Arc::new(AtomicUsize::new(0));
    let port = FakePort {
        outcome: FakeOutcome::RepositoryList(Ok(RepositoryList {
            repositories: Vec::new(),
        })),
        calls,
        call_count,
        prepare_count: Arc::new(AtomicUsize::new(0)),
        prepare_delay: Duration::ZERO,
    };
    assert!(matches!(
        FirstSliceToolExecutor::with_cursor_key_provider(port, &FailingProvider),
        Err(ToolExecutorBuildError::CursorKeyInitialization)
    ));
}

#[test]
fn executor_rejects_all_zero_cursor_key_material() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let call_count = Arc::new(AtomicUsize::new(0));
    let port = FakePort {
        outcome: FakeOutcome::RepositoryList(Ok(RepositoryList {
            repositories: Vec::new(),
        })),
        calls,
        call_count,
        prepare_count: Arc::new(AtomicUsize::new(0)),
        prepare_delay: Duration::ZERO,
    };
    assert!(matches!(
        FirstSliceToolExecutor::with_cursor_key(port, [0; 32]),
        Err(ToolExecutorBuildError::CursorKeyInitialization)
    ));
}

#[test]
fn cursor_signing_key_debug_output_redacts_secret_material() {
    let key = CursorSigningKey::deterministic([0xAB; 32]).expect("test key is valid");
    let debug = format!("{key:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("[171"));
    assert!(!debug.contains("171, 171"));
}

#[tokio::test]
async fn repo_list_cursor_is_rejected_after_catalog_snapshot_changes() {
    let entries = |count: u8| {
        (0..count)
            .map(|index| RepositoryListEntry {
                repository_id: RepositoryId::from_bytes([index + 1; 16]),
                active_generation: generation(),
                languages: vec!["rust".to_owned()],
                structural_freshness: "current".to_owned(),
                semantic_freshness: "current".to_owned(),
                state: "ready".to_owned(),
            })
            .collect()
    };
    let first: RepoListOutput = decode(
        execute(
            &Harness::with_cursor_key(
                FakeOutcome::RepositoryList(Ok(RepositoryList {
                    repositories: entries(3),
                })),
                [7; 32],
            )
            .executor,
            VerticalTool::RepoList,
            json!({"max_results": 2}),
        )
        .await
        .expect("first page maps"),
    );
    let ToolResponse::Success(first) = first else {
        panic!("expected first page success");
    };
    let cursor = first
        .next_cursor
        .0
        .expect("first page has a continuation cursor");

    let error = execute(
        &Harness::with_cursor_key(
            FakeOutcome::RepositoryList(Ok(RepositoryList {
                repositories: entries(4),
            })),
            [7; 32],
        )
        .executor,
        VerticalTool::RepoList,
        json!({"max_results": 2, "cursor": cursor.as_str()}),
    )
    .await
    .expect_err("catalog drift invalidates the cursor");
    assert_eq!(
        error
            .public_error()
            .expect("snapshot mismatch is a checked public error")
            .code(),
        ErrorCode::InvalidCursor
    );
    let public_json = serde_json::to_string(
        error
            .public_error()
            .expect("snapshot failure is a checked public error"),
    )
    .expect("public error serializes");
    assert!(!public_json.contains("C:\\"));
    assert!(!public_json.contains("/Users/"));
    assert!(!public_json.contains(&repository().to_string()));
}

#[tokio::test]
async fn every_repo_list_cursor_failure_category_maps_to_invalid_cursor() {
    let entries: Vec<RepositoryListEntry> = (0..3_u8)
        .map(|index| RepositoryListEntry {
            repository_id: RepositoryId::from_bytes([index + 1; 16]),
            active_generation: generation(),
            languages: vec!["rust".to_owned()],
            structural_freshness: "current".to_owned(),
            semantic_freshness: "current".to_owned(),
            state: "ready".to_owned(),
        })
        .collect();
    let signing_key = CursorSigningKey::deterministic([7; 32]).expect("test key is valid");
    let snapshot = *fixture_catalog_snapshot(&entries).as_bytes();
    let plan_context =
        rootlight_agent::explain::RepoListPlanContext::new(2, false, [], ResponseProfile::Compact)
            .expect("test plan context is valid");
    let plan = rootlight_agent::explain::repo_list_plan(&plan_context);
    let base = repo_list_cursor_context(
        None,
        None,
        2,
        snapshot,
        &plan,
        ExposureProfile::Developer,
        signing_key.key_id,
    );
    let wire = |context: CursorContext, issued_at_ms| {
        AuthenticatedCursor::create(
            context,
            2_u32.to_le_bytes().to_vec(),
            issued_at_ms,
            &signing_key.secret,
        )
        .expect("test cursor fits")
        .to_wire()
    };
    let current = wire(base.clone(), now_unix_ms());
    let mut tampered = current.clone().into_bytes();
    let last = tampered
        .last_mut()
        .expect("cursor always has an encoded payload");
    *last = if *last == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(tampered).expect("base64url remains UTF-8");

    let mut wrong_key_id = base.clone();
    wrong_key_id.key_id = wrong_key_id.key_id.saturating_add(1);
    let mut wrong_tool_major = base.clone();
    wrong_tool_major.tool_major_version = 1;
    let mut wrong_tool = base.clone();
    wrong_tool.tool = McpTool::RepoStatus;
    let mut wrong_repository = base.clone();
    wrong_repository.repository = repository();
    let mut wrong_generation = base.clone();
    wrong_generation.generation = generation();
    let mut wrong_request = base.clone();
    wrong_request.query_fingerprint = repo_list_fingerprint(Some("other"), None, 2);
    let mut wrong_plan = base.clone();
    wrong_plan.plan_fingerprint = [9; 32];
    let mut wrong_profile = base.clone();
    wrong_profile.response_profile = ResponseProfile::Standard;
    let mut wrong_page_size = base.clone();
    wrong_page_size.page_size = 3;
    let mut stale_snapshot = base.clone();
    stale_snapshot.snapshot_id = [9; 32];

    let cases = [
        ("malformed", "c2.A".to_owned()),
        ("legacy version", "c1.AAAA".to_owned()),
        ("tampered", tampered),
        ("expired", wire(base, now_unix_ms().saturating_sub(400_000))),
        (
            "future issue time",
            wire(
                repo_list_cursor_context(
                    None,
                    None,
                    2,
                    snapshot,
                    &plan,
                    ExposureProfile::Developer,
                    signing_key.key_id,
                ),
                now_unix_ms().saturating_add(60_000),
            ),
        ),
        ("unknown key", wire(wrong_key_id, now_unix_ms())),
        ("wrong tool", wire(wrong_tool, now_unix_ms())),
        ("wrong tool major", wire(wrong_tool_major, now_unix_ms())),
        ("wrong repository", wire(wrong_repository, now_unix_ms())),
        ("wrong generation", wire(wrong_generation, now_unix_ms())),
        ("wrong request", wire(wrong_request, now_unix_ms())),
        ("wrong plan", wire(wrong_plan, now_unix_ms())),
        ("wrong profile", wire(wrong_profile, now_unix_ms())),
        ("wrong page size", wire(wrong_page_size, now_unix_ms())),
        ("stale snapshot", wire(stale_snapshot, now_unix_ms())),
    ];

    for (label, cursor) in cases {
        let harness = Harness::with_cursor_key(
            FakeOutcome::RepositoryList(Ok(RepositoryList {
                repositories: entries.clone(),
            })),
            [7; 32],
        );
        let error = execute(
            &harness.executor,
            VerticalTool::RepoList,
            json!({"max_results": 2, "cursor": cursor}),
        )
        .await
        .expect_err(label);
        assert_eq!(
            error
                .public_error()
                .expect("cursor failures are checked public errors")
                .code(),
            ErrorCode::InvalidCursor,
            "{label}"
        );
        assert_eq!(
            harness.call_count.load(Ordering::Relaxed),
            0,
            "{label} must fail before a daemon catalog lookup"
        );
    }
}

#[tokio::test]
async fn repo_list_rejects_a_malformed_cursor() {
    let harness = Harness::new(FakeOutcome::RepositoryList(Ok(RepositoryList {
        repositories: vec![RepositoryListEntry {
            repository_id: repository(),
            active_generation: generation(),
            languages: vec!["rust".to_owned()],
            structural_freshness: "current".to_owned(),
            semantic_freshness: "current".to_owned(),
            state: "ready".to_owned(),
        }],
    })));
    let result = execute(
        &harness.executor,
        VerticalTool::RepoList,
        json!({"max_results": 2, "cursor": "c1.AAAA"}),
    )
    .await;
    let error = result.expect_err("a malformed cursor is rejected");
    let public = error
        .public_error()
        .expect("malformed cursor is a checked public error");
    assert_eq!(
        public.code(),
        ErrorCode::InvalidCursor,
        "cursor failures map to INVALID_CURSOR, not a generic argument or internal error"
    );
}

#[tokio::test]
async fn executor_maps_malformed_argument_types_to_type_mismatch() {
    let harness = Harness::new(FakeOutcome::RepositoryList(Ok(RepositoryList {
        repositories: vec![],
    })));
    let error = execute(
        &harness.executor,
        VerticalTool::RepoList,
        json!({"max_results": "not-a-number"}),
    )
    .await
    .expect_err("malformed arguments are rejected");
    let public = error
        .public_error()
        .expect("malformed arguments are a checked public error");
    assert_eq!(
        public.code(),
        ErrorCode::TypeMismatch,
        "argument decoding failures are client-correctable, not internal"
    );
}

#[tokio::test]
async fn repo_status_transport_wait_preserves_elapsed_and_resource_limits() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(
        repository_status_response(),
    )));
    let output: RepoStatusOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoStatus,
            json!({"repository": {"repository_id": repository()}}),
        )
        .await
        .expect("repository status maps before elapsed transport accounting"),
    );
    let RepoStatusOutput::Success(output) = output else {
        panic!("expected repository status success");
    };
    let limits = BudgetLimits::server_ceiling();
    let elapsed = Duration::from_millis(limits.maximums().time_ms + 1);
    let started = Instant::now().checked_sub(elapsed).unwrap();
    let response = serialize_measured_repo_status_success(output.clone(), started, limits)
        .expect("repository status transport waiting is not an analytical execution deadline");
    let serialized = serde_json::to_vec(&Value::Object(response.clone())).unwrap();
    assert_eq!(response["data"]["resolved_generation"], json!(generation()));
    assert!(
        response["usage"]["wall_time_ms"].as_u64().unwrap()
            >= u64::try_from(elapsed.as_millis()).unwrap()
    );
    assert_eq!(response["usage"]["json_bytes"], serialized.len());
    assert_eq!(
        response["usage"]["estimated_tokens"],
        rootlight_mcp_contract::accounting::estimate_tokens(serialized.len())
    );
    assert!(
        serialize_measured_success(output.clone(), started, limits, |value| &mut value.usage)
            .is_err(),
        "budget-bearing analytical responses retain their existing time ceiling"
    );
    let mut over_limit = output;
    over_limit.usage.rows = limits.maximums().rows + 1;
    assert!(serialize_measured_repo_status_success(over_limit, Instant::now(), limits).is_err());
}

#[tokio::test]
async fn repo_status_maps_active_generation_and_coverage() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: Some(parent_generation()),
        active_parent_generation: Some(parent_generation()),
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![RepositoryCoverageEntry {
            language: "rust".to_owned(),
            tier: "tier_a".to_owned(),
            status: "complete".to_owned(),
            discovered_files: 3,
            indexed_files: 3,
        }],
        ..repository_status_response()
    })));
    let output = execute(
        &harness.executor,
        VerticalTool::RepoStatus,
        json!({
            "repository": {"repository_id": repository()},
            "coverage_detail": "language"
        }),
    )
    .await
    .expect("repo status maps");
    let serialized =
        serde_json::to_vec(&Value::Object(output.clone())).expect("repo status serializes");
    assert_eq!(
        output["usage"]["json_bytes"],
        u64::try_from(serialized.len()).expect("test response size fits u64")
    );
    assert_eq!(
        output["usage"]["estimated_tokens"],
        rootlight_mcp_contract::accounting::estimate_tokens(serialized.len())
    );
    assert!(
        output["usage"]["wall_time_ms"]
            .as_u64()
            .is_some_and(|elapsed| elapsed >= 1)
    );
    let output: RepoStatusOutput = decode(output);
    let RepoStatusOutput::Success(output) = output else {
        panic!("expected repo status success");
    };
    assert_eq!(output.data.repository_state, RepositoryState::Ready);
    assert_eq!(
        output
            .data
            .active_generation
            .0
            .expect("active generation")
            .generation_id,
        generation()
    );
    assert_eq!(output.data.coverage.indexed_files, 3);
    assert_eq!(output.data.coverage.languages[0].tier, "A");
    assert_eq!(output.repository.display_name, "fixture");
    assert_eq!(output.data.resolved_generation, generation());
    assert_eq!(output.data.requested_generation.0, None);
    let logical_snapshot = output
        .data
        .logical_snapshot
        .0
        .expect("current status exposes the generation-neutral identity");
    assert_eq!(
        logical_snapshot.schema_version,
        LogicalSnapshotSchemaVersion::V1_0
    );
    assert_eq!(logical_snapshot.hash, ContentHash::from_bytes([42; 32]));
    assert_eq!(
        output.data.publication_state,
        GenerationPublicationState::Published
    );
    assert_eq!(output.usage.rows, 2);
    let ObservedCall::RepositoryStatus(request) = harness.only_call() else {
        panic!("expected repository status call");
    };
    assert_eq!(
        request.coverage_detail(),
        client::RepositoryStatusCoverageDetail::Language
    );
}

#[tokio::test]
async fn repo_status_emits_required_null_for_a_legacy_generation() {
    let mut status = repository_status_response();
    status.logical_snapshot = None;
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(status)));

    let output = execute(
        &harness.executor,
        VerticalTool::RepoStatus,
        json!({"repository": {"repository_id": repository()}}),
    )
    .await
    .expect("legacy repository status maps");
    assert!(output["data"]["logical_snapshot"].is_null());
    let RepoStatusOutput::Success(output) = decode(output) else {
        panic!("expected repository status success");
    };
    assert_eq!(output.data.logical_snapshot.0, None);
}

#[tokio::test]
async fn repo_status_rejects_an_unknown_logical_snapshot_version() {
    let mut status = repository_status_response();
    status
        .logical_snapshot
        .as_mut()
        .expect("fixture exposes a logical snapshot")
        .schema_version = "1.1".to_owned();
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(status)));

    let error = execute(
        &harness.executor,
        VerticalTool::RepoStatus,
        json!({"repository": {"repository_id": repository()}}),
    )
    .await
    .expect_err("unknown logical snapshot versions fail closed");
    assert_eq!(error.failure(), Some(ToolExecutionFailure::InvalidResponse));
}

#[tokio::test]
async fn repo_status_projects_bounded_operations_and_freshness_controls() {
    let mut status = repository_status_response();
    status.operations.push(RepositoryStatusOperation {
        operation: operation(),
        kind: client::OperationKind::RepositoryIndex,
        state: client::OperationState::Running,
        completed_units: 2,
        total_units: 4,
        owned_by_client: true,
        started_unix_ms: 1,
    });
    status.operations.push(RepositoryStatusOperation {
        operation: second_operation(),
        kind: client::OperationKind::Recovery,
        state: client::OperationState::Queued,
        completed_units: 0,
        total_units: 2,
        owned_by_client: false,
        started_unix_ms: 2,
    });
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(status)));
    let output: RepoStatusOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoStatus,
            json!({
                "repository": {"repository_id": repository()},
                "include_operations": true,
                "require_freshness": "structural"
            }),
        )
        .await
        .expect("repo status maps requested operations"),
    );
    let RepoStatusOutput::Success(output) = output else {
        panic!("expected repository status success");
    };

    assert_eq!(output.data.operations.len(), 2);
    assert_eq!(output.data.operations[0].operation_id, operation());
    assert_eq!(output.data.operations[0].kind, "repository_index");
    assert_eq!(output.data.operations[0].state, OperationState::Running);
    assert_eq!(output.data.operations[0].progress_permille, 500);
    assert!(output.data.operations[0].owned_by_session);
    assert_eq!(output.data.operations[1].operation_id, second_operation());
    assert_eq!(output.data.operations[1].kind, "recovery");
    assert_eq!(output.data.operations[1].state, OperationState::Queued);
    assert!(!output.data.operations[1].owned_by_session);
    assert_eq!(output.usage.rows, 4);
    assert_eq!(
        output.data.recommended_actions[0].as_str(),
        "inspect operation"
    );
    let ObservedCall::RepositoryStatus(request) = harness.only_call() else {
        panic!("expected repository status call");
    };
    assert!(request.include_operations());
    assert_eq!(
        request.freshness_requirement(),
        client::RepositoryStatusFreshnessRequirement::Structural
    );
}

#[tokio::test]
async fn repo_status_retains_failure_actions_after_publication() {
    for historical_state in [
        client::OperationState::Succeeded,
        client::OperationState::Failed,
        client::OperationState::Interrupted,
    ] {
        let mut status = repository_status_response();
        status.operations = vec![
            RepositoryStatusOperation {
                operation: operation(),
                kind: client::OperationKind::RepositoryIndex,
                state: client::OperationState::Succeeded,
                completed_units: 1,
                total_units: 1,
                owned_by_client: true,
                started_unix_ms: 2,
            },
            RepositoryStatusOperation {
                operation: second_operation(),
                kind: client::OperationKind::RepositoryIndex,
                state: historical_state,
                completed_units: 0,
                total_units: 1,
                owned_by_client: false,
                started_unix_ms: 1,
            },
        ];
        let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(status)));
        let output = execute(
            &harness.executor,
            VerticalTool::RepoStatus,
            json!({
                "repository": {"repository_id": repository()},
                "include_operations": true
            }),
        )
        .await
        .expect("ready status preserves terminal operation history");

        assert_eq!(output["data"]["repository_state"], "ready");
        assert_eq!(output["data"]["publication_state"], "published");
        assert_eq!(output["data"]["operations"][0]["state"], "published");
        let (historical_label, expected_actions) = match historical_state {
            client::OperationState::Succeeded => ("published", json!([])),
            client::OperationState::Failed | client::OperationState::Interrupted => {
                ("failed", json!(["inspect operation"]))
            }
            _ => unreachable!("the fixture contains only terminal states"),
        };
        assert_eq!(output["data"]["operations"][1]["state"], historical_label);
        assert_eq!(output["data"]["recommended_actions"], expected_actions);
    }
}

#[tokio::test]
async fn repo_status_preserves_exact_generation_when_active_changes() {
    let mut status = repository_status_response();
    status.resolved_generation = alternate_generation();
    status.parent_generation = None;
    status.structural_freshness = "superseded".to_owned();
    status.semantic_freshness = "superseded".to_owned();
    status.publication_state = "retained".to_owned();
    status.active_semantic_freshness = "stale".to_owned();
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(status)));
    let output: RepoStatusOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoStatus,
            json!({
                "repository": {"repository_id": repository()},
                "generation": alternate_generation()
            }),
        )
        .await
        .expect("retained exact generation reports status"),
    );
    let RepoStatusOutput::Success(output) = output else {
        panic!("expected exact repo status success");
    };

    assert_eq!(output.generation.generation_id, alternate_generation());
    assert_eq!(
        output.generation.structural_freshness,
        Freshness::Superseded
    );
    assert_eq!(
        output
            .data
            .active_generation
            .0
            .expect("active generation remains visible")
            .semantic_freshness,
        Freshness::Stale
    );
    assert_eq!(
        output.data.publication_state,
        GenerationPublicationState::Retained
    );
    assert_eq!(
        output.data.requested_generation.0,
        Some(alternate_generation())
    );
    let ObservedCall::RepositoryStatus(request) = harness.only_call() else {
        panic!("expected repository status call");
    };
    assert_eq!(
        request.generation(),
        ClientGenerationSelector::Generation(alternate_generation())
    );
}

#[tokio::test]
async fn repo_status_propagates_actionable_missing_generation() {
    let missing = alternate_generation();
    let public = PublicError::builder(ErrorCode::StaleGeneration, "generation is not retained")
        .repository(repository())
        .generation(missing)
        .next_action(NextAction::RestartEnumeration)
        .build()
        .expect("missing-generation fixture is valid");
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Err(ClientPortError::Public(
        Box::new(public),
    ))));
    let error = execute(
        &harness.executor,
        VerticalTool::RepoStatus,
        json!({
            "repository": {"repository_id": repository()},
            "generation": missing
        }),
    )
    .await
    .expect_err("missing exact generation is a checked error");
    let public = error
        .public_error()
        .expect("missing generation remains a public error");

    assert_eq!(public.code(), ErrorCode::StaleGeneration);
    assert_eq!(public.generation(), Some(missing));
    assert_eq!(public.next_actions(), &[NextAction::RestartEnumeration]);
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn repo_status_lifecycle_states_and_errors_match_the_versioned_golden() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/mcp/repository-lifecycle/status-goldens-v1.json"
    ))
    .expect("repository status lifecycle golden is valid JSON");
    assert_eq!(
        fixture["schema"],
        "rootlight.repository-status-lifecycle-goldens/1"
    );

    for case in fixture["success_cases"]
        .as_array()
        .expect("success cases are an array")
    {
        let mut status = repository_status_response();
        status.state = case["state"]
            .as_str()
            .expect("success state is a string")
            .to_owned();
        status.structural_freshness = case["structural_freshness"]
            .as_str()
            .expect("structural freshness is a string")
            .to_owned();
        status.semantic_freshness = case["semantic_freshness"]
            .as_str()
            .expect("semantic freshness is a string")
            .to_owned();
        if let Some(operation_state) = case["operation_state"].as_str() {
            let state = match operation_state {
                "running" => client::OperationState::Running,
                _ => panic!("unsupported operation state in lifecycle golden"),
            };
            status.operations.push(RepositoryStatusOperation {
                operation: operation(),
                kind: client::OperationKind::RepositoryIndex,
                state,
                completed_units: 1,
                total_units: 2,
                owned_by_client: true,
                started_unix_ms: 1,
            });
        }
        let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(status)));
        let output: RepoStatusOutput = decode(
            execute(
                &harness.executor,
                VerticalTool::RepoStatus,
                json!({
                    "repository": {"repository_id": repository()},
                    "include_operations": true
                }),
            )
            .await
            .expect("golden lifecycle state maps"),
        );
        let RepoStatusOutput::Success(output) = output else {
            panic!("expected repository status success");
        };
        let observed = json!({
            "repository_state": output.data.repository_state,
            "warnings": output.warnings,
            "recommended_actions": output.data.recommended_actions,
        });
        assert_eq!(
            observed,
            case["expected"],
            "lifecycle success golden differs for {}",
            case["name"].as_str().expect("case name is a string")
        );
    }

    for case in fixture["error_cases"]
        .as_array()
        .expect("error cases are an array")
    {
        let (code, message, action) =
            match case["error_kind"].as_str().expect("error kind is a string") {
                "missing" => (
                    ErrorCode::StaleGeneration,
                    "generation is not retained",
                    NextAction::RestartEnumeration,
                ),
                "corrupt" => (
                    ErrorCode::IndexCorrupt,
                    "repository index is corrupt",
                    NextAction::RebuildRepository,
                ),
                "incompatible" => (
                    ErrorCode::MigrationRequired,
                    "stored data requires migration",
                    NextAction::RebuildRepository,
                ),
                _ => panic!("unsupported error kind in lifecycle golden"),
            };
        let public = PublicError::builder(code, message)
            .repository(repository())
            .generation(generation())
            .next_action(action)
            .build()
            .expect("lifecycle error fixture is valid");
        let harness = Harness::new(FakeOutcome::RepositoryStatus(Err(ClientPortError::Public(
            Box::new(public),
        ))));
        let error = execute(
            &harness.executor,
            VerticalTool::RepoStatus,
            json!({
                "repository": {"repository_id": repository()},
                "generation": generation()
            }),
        )
        .await
        .expect_err("exceptional exact generation remains a checked error");
        let public = error
            .public_error()
            .expect("exceptional lifecycle failure remains public");
        let observed = json!({
            "code": public.code(),
            "message": public.message(),
            "retryable": public.retryable(),
            "repository_bound": public.repository() == Some(repository()),
            "generation_bound": public.generation() == Some(generation()),
            "next_actions": public.next_actions(),
        });
        assert_eq!(
            observed,
            case["expected"],
            "lifecycle error golden differs for {}",
            case["name"].as_str().expect("case name is a string")
        );
    }
}

#[tokio::test]
async fn symbol_relationships_maps_groups_and_totals() {
    let response = SymbolRelationshipsPortResponse::new(
        ClientRelationships {
            context: context(1, 0),
            groups: vec![ClientRelationshipGroup {
                seed: symbol(),
                relation: "calls".to_owned(),
                direction: "outbound".to_owned(),
                items: vec![ClientRelationshipTarget {
                    symbol: missing_symbol(),
                    confidence: 900,
                    source_refs: vec![source_reference(0, 10, 1, 1)],
                }],
                total_count: 1,
            }],
            returned_edges: 1,
            total_edges: 1,
            exact: true,
            truncated: false,
            next_page_offset: None,
            execution_completeness: complete_execution(),
        },
        metadata("trace-rel-1"),
    );
    let harness = Harness::new(FakeOutcome::SymbolRelationships(Ok(response)));
    let output: SymbolRelationshipsOutputV1_0 = decode(
        execute(
            &harness.executor,
            VerticalTool::SymbolRelationships,
            json!({
                "repository": {"repository_id": repository()},
                "symbol_ids": [symbol()],
                "relations": ["calls"]
            }),
        )
        .await
        .expect("symbol relationships maps"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected symbol relationships success");
    };
    assert_eq!(output.data.groups.len(), 1);
    let group = &output.data.groups[0];
    assert_eq!(group.seed, symbol());
    assert_eq!(group.relation, RelationKind::Calls);
    assert_eq!(group.direction, Direction::Outbound);
    assert_eq!(group.total_count, 1);
    assert_eq!(group.items.len(), 1);
    assert_eq!(group.items[0].symbol_id, missing_symbol());
    assert_eq!(group.items[0].confidence, 900);
    assert_eq!(group.items[0].source_refs.len(), 1);
    assert_eq!(output.data.totals.returned_edges, 1);
    assert_eq!(output.data.totals.total_edges, 1);
    assert!(output.data.totals.exact);
    assert!(output.data.unresolved.is_empty());
    let ObservedCall::SymbolRelationships(request) = harness.only_call() else {
        panic!("expected symbol relationships call");
    };
    assert_eq!(request.repository(), repository());
    assert_eq!(request.seeds(), &[symbol()]);
    assert_eq!(request.relations(), &["calls".to_owned()]);
}

#[tokio::test]
async fn symbol_relationships_rejects_unserved_relation_before_the_port() {
    let harness = Harness::new(FakeOutcome::SymbolRelationships(Err(
        ClientPortError::Executor,
    )));
    let error = execute(
        &harness.executor,
        VerticalTool::SymbolRelationships,
        json!({
            "repository": {"repository_id": repository()},
            "symbol_ids": [symbol()],
            "relations": ["data_flow"]
        }),
    )
    .await
    .expect_err("unserved relation is rejected before the port");
    let public = error
        .public_error()
        .expect("unserved relation is a checked public error");
    assert_eq!(public.code(), ErrorCode::UnsupportedCapability);
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn symbol_relationships_forwards_inbound_test_relations() {
    let harness = Harness::new(FakeOutcome::SymbolRelationships(Err(
        ClientPortError::Executor,
    )));
    execute(
        &harness.executor,
        VerticalTool::SymbolRelationships,
        json!({
            "repository": {"repository_id": repository()},
            "symbol_ids": [symbol()],
            "relations": ["tests"],
            "direction": "inbound"
        }),
    )
    .await
    .expect_err("fake port terminates after accepted normalization");
    let ObservedCall::SymbolRelationships(request) = harness.only_call() else {
        panic!("expected symbol relationships call");
    };
    assert_eq!(request.relations(), &["tests".to_owned()]);
    assert_eq!(request.direction(), Some("inbound"));
}

#[tokio::test]
async fn flow_trace_maps_paths_frontier_and_projection() {
    let response = FlowTracePortResponse::new(
        ClientFlowTrace {
            context: context(1, 0),
            paths: vec![ClientTracePath {
                confidence: 800,
                nodes: vec![symbol(), missing_symbol()],
                edges: vec![ClientTraceEdge {
                    kind: "calls".to_owned(),
                    confidence: 800,
                    source_refs: vec![source_reference(0, 10, 1, 1)],
                }],
                cyclic: false,
            }],
            frontier: ClientTraceFrontier {
                reached_nodes: 2,
                examined_edges: 1,
                truncated: false,
                unresolved_boundaries: 0,
            },
            projection: ClientTraceProjection {
                relations: vec!["calls".to_owned()],
                min_confidence: 0,
            },
            execution_completeness: complete_execution(),
        },
        metadata("trace-flow-1"),
    );
    let harness = Harness::new(FakeOutcome::FlowTrace(Ok(response)));
    let output: FlowTraceOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::FlowTrace,
            json!({
                "repository": {"repository_id": repository()},
                "from": {"symbol_id": symbol()},
                "relations": ["calls"]
            }),
        )
        .await
        .expect("flow trace maps"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected flow trace success");
    };
    assert_eq!(output.data.paths.len(), 1);
    let path = &output.data.paths[0];
    assert_eq!(path.confidence, 800);
    assert_eq!(path.nodes, vec![symbol(), missing_symbol()]);
    assert_eq!(path.edges.len(), 1);
    assert_eq!(path.edges[0].kind, RelationKind::Calls);
    assert_eq!(path.edges[0].confidence, 800);
    assert_eq!(path.edges[0].source_refs.len(), 1);
    assert!(!path.cyclic);
    assert_eq!(output.data.frontier.reached_nodes, 2);
    assert_eq!(output.data.frontier.examined_edges, 1);
    assert!(!output.data.frontier.truncated);
    assert_eq!(output.data.frontier.unresolved_boundaries, 0);
    assert_eq!(output.data.projection.relations.len(), 1);
    assert!(
        output
            .data
            .projection
            .relations
            .contains(&RelationKind::Calls)
    );
    assert_eq!(output.data.projection.min_confidence, 0);
    let ObservedCall::FlowTrace(request) = harness.only_call() else {
        panic!("expected flow trace call");
    };
    assert_eq!(request.repository(), repository());
    assert_eq!(request.from(), symbol());
    assert_eq!(request.to(), None);
    assert_eq!(request.relations(), &["calls".to_owned()]);
}

#[tokio::test]
async fn flow_trace_rejects_noncanonical_called_by_relation_before_the_port() {
    let harness = Harness::new(FakeOutcome::FlowTrace(Err(ClientPortError::Executor)));
    let error = execute(
        &harness.executor,
        VerticalTool::FlowTrace,
        json!({
            "repository": {"repository_id": repository()},
            "from": {"symbol_id": symbol()},
            "relations": ["called_by"]
        }),
    )
    .await
    .expect_err("noncanonical relation is rejected before the port");
    let public = error
        .public_error()
        .expect("noncanonical relation is a checked public error");
    assert_eq!(public.code(), ErrorCode::UnsupportedCapability);
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn flow_trace_forwards_outbound_route_relations() {
    let harness = Harness::new(FakeOutcome::FlowTrace(Err(ClientPortError::Executor)));
    execute(
        &harness.executor,
        VerticalTool::FlowTrace,
        json!({
            "repository": {"repository_id": repository()},
            "from": {"symbol_id": symbol()},
            "relations": ["calls_route"],
            "direction": "outbound"
        }),
    )
    .await
    .expect_err("fake port terminates after accepted normalization");
    let ObservedCall::FlowTrace(request) = harness.only_call() else {
        panic!("expected flow trace call");
    };
    assert_eq!(request.relations(), &["calls_route".to_owned()]);
    assert_eq!(request.direction(), Some("outbound"));
}

#[tokio::test]
async fn flow_trace_rejects_mixed_endpoint_selectors_before_the_port() {
    let harness = Harness::new(FakeOutcome::FlowTrace(Err(ClientPortError::Executor)));
    let mixed_endpoints = [
        json!({
            "from": {
                "symbol_id": symbol(),
                "route_id": "GET /internal"
            }
        }),
        json!({
            "from": {"symbol_id": symbol()},
            "to": {
                "symbol_id": missing_symbol(),
                "service_id": "billing",
                "database_object_id": "ledger.entries"
            }
        }),
    ];

    for endpoints in mixed_endpoints {
        let mut arguments = json!({
            "repository": {"repository_id": repository()},
            "relations": ["calls"]
        });
        arguments
            .as_object_mut()
            .expect("flow trace fixture is an object")
            .extend(
                endpoints
                    .as_object()
                    .expect("endpoint fixture is an object")
                    .clone(),
            );
        let error = execute(&harness.executor, VerticalTool::FlowTrace, arguments)
            .await
            .expect_err("mixed endpoint selectors are rejected before the port");
        let public = error
            .public_error()
            .expect("mixed endpoint selector is a checked public error");
        assert_eq!(public.code(), ErrorCode::UnsupportedCapability);
    }
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn architecture_cycles_maps_components_cycles_and_breaks() {
    let response = ArchitectureCyclesPortResponse::new(
        ClientArchitectureCycles {
            context: context(1, 0),
            components: vec![ClientCycleComponent {
                size: 2,
                members: vec![symbol(), missing_symbol()],
                internal_edges: 2,
                edge_weight: 1_500,
                change_risk: 0,
                break_cost: 700,
            }],
            cycles: vec![ClientCycle {
                nodes: vec![symbol(), missing_symbol(), symbol()],
                edge_evidence: vec![source_reference(0, 10, 1, 1)],
                confidence: 700,
            }],
            break_candidates: vec![ClientCycleBreak {
                from: missing_symbol(),
                to: symbol(),
                kind: "calls".to_owned(),
                break_cost: 700,
                source_refs: vec![source_reference(0, 10, 1, 1)],
            }],
            projection: ClientCycleProjection {
                relations: vec!["calls".to_owned()],
                min_confidence: 0,
                level: "symbol".to_owned(),
                rank_by: "size".to_owned(),
                omitted_nodes: 0,
            },
            execution_completeness: truncated_execution(
                client::LimitingResourceKind::Results,
                client::ContinuationGuidance::ReduceRelations,
            ),
        },
        metadata("architecture-cycles-1"),
    );
    let harness = Harness::new(FakeOutcome::ArchitectureCycles(Ok(response)));
    let output: ArchitectureCyclesOutput = decode_current_analysis(
        execute(
            &harness.executor,
            VerticalTool::ArchitectureCycles,
            json!({
                "repository": {"repository_id": repository()},
                "projection": {"relations": ["calls"], "level": "symbol"}
            }),
        )
        .await
        .expect("architecture cycles maps"),
    );
    let AnalysisToolResponse::Success(output) = output else {
        panic!("expected architecture cycles success");
    };
    assert_public_analysis_truncation(&output, ContractLimitingResourceKind::Results);
    assert_eq!(output.data.components.len(), 1);
    let component = &output.data.components[0];
    assert_eq!(component.size, 2);
    assert_eq!(
        component.members,
        vec![symbol().to_string(), missing_symbol().to_string()]
    );
    assert_eq!(component.internal_edges, 2);
    assert_eq!(output.data.cycles.len(), 1);
    let cycle = &output.data.cycles[0];
    assert_eq!(
        cycle.nodes,
        vec![
            symbol().to_string(),
            missing_symbol().to_string(),
            symbol().to_string()
        ]
    );
    assert_eq!(cycle.confidence, 700);
    assert_eq!(cycle.edge_evidence.len(), 1);
    assert_eq!(output.data.break_candidates.len(), 1);
    let candidate = &output.data.break_candidates[0];
    assert_eq!(candidate.from, missing_symbol().to_string());
    assert_eq!(candidate.to, symbol().to_string());
    assert_eq!(candidate.kind, RelationKind::Calls);
    assert_eq!(candidate.break_cost, 700);
    assert_eq!(candidate.source_refs.len(), 1);
    let warning_codes: Vec<_> = output
        .warnings
        .iter()
        .map(|warning| warning.code.as_str())
        .collect();
    assert!(warning_codes.contains(&"static_projection_only"));
    assert!(warning_codes.contains(&"dynamic_edges_unobserved"));
    let ObservedCall::ArchitectureCycles(request) = harness.only_call() else {
        panic!("expected architecture cycles call");
    };
    assert_eq!(request.repository(), repository());
    assert_eq!(request.relations(), &["calls".to_owned()]);
    assert_eq!(request.min_size(), None);
    assert_eq!(request.max_cycles(), None);
    assert_eq!(request.include_self_cycles(), None);
}

#[tokio::test]
async fn architecture_cycles_forwards_nondefault_ranking() {
    let harness = Harness::new(FakeOutcome::ArchitectureCycles(Err(
        ClientPortError::Executor,
    )));
    let error = execute(
        &harness.executor,
        VerticalTool::ArchitectureCycles,
        json!({
            "repository": {"repository_id": repository()},
            "projection": {"relations": ["calls"], "level": "symbol"},
            "rank_by": "change_risk"
        }),
    )
    .await
    .expect_err("accepted ranking reaches the failing fake port");
    assert!(error.public_error().is_none());
    let ObservedCall::ArchitectureCycles(request) = harness.only_call() else {
        panic!("expected architecture cycles call");
    };
    assert_eq!(request.contract().rank_by, "change_risk");
}

#[tokio::test]
async fn architecture_cycles_forwards_declared_relation_families() {
    let harness = Harness::new(FakeOutcome::ArchitectureCycles(Err(
        ClientPortError::Executor,
    )));
    let error = execute(
        &harness.executor,
        VerticalTool::ArchitectureCycles,
        json!({
            "repository": {"repository_id": repository()},
            "projection": {"relations": ["messaging"], "level": "symbol"}
        }),
    )
    .await
    .expect_err("accepted relation reaches the failing fake port");
    assert!(error.public_error().is_none());
    let ObservedCall::ArchitectureCycles(request) = harness.only_call() else {
        panic!("expected architecture cycles call");
    };
    assert_eq!(request.relations(), &["messaging".to_owned()]);
}

#[tokio::test]
async fn code_dead_maps_candidates_entry_points_and_blind_spots() {
    let response = CodeDeadPortResponse::new(
        ClientCodeDead {
            context: context(1, 0),
            candidates: vec![ClientDeadCandidate {
                symbol_id: missing_symbol(),
                classification: "no_observed_incoming_references".to_owned(),
                confidence: 850,
                why: vec![
                    "no_incoming_references".to_owned(),
                    "not_observed_from_partial_entry_points".to_owned(),
                ],
                suppressions_checked: vec!["entry_point".to_owned()],
                reachability: client::CodeDeadReachabilitySummary {
                    reached_from_entry_points: false,
                    incoming_edges: 0,
                    strongest_incoming_confidence: 0,
                },
                uncertainty: vec!["dynamic_dispatch_unobserved".to_owned()],
                source_refs: vec![source_reference(0, 10, 1, 1)],
            }],
            entry_points: ClientEntryPointSummary {
                policy: "standard".to_owned(),
                entry_point_count: 2,
                entry_symbols: vec![symbol(), missing_symbol()],
                complete: false,
            },
            blind_spots: vec![ClientBlindSpot {
                category: "dynamic_dispatch".to_owned(),
                affected_count: 0,
            }],
            false_positive_controls: vec![ClientSuppressionRule {
                rule: "exported".to_owned(),
                suppressed_count: 2,
            }],
            coverage_caveats: vec!["static_analysis_only".to_owned()],
            execution_completeness: truncated_execution(
                client::LimitingResourceKind::Rows,
                client::ContinuationGuidance::RefreshCoverage,
            ),
        },
        metadata("code-dead-1"),
    );
    let harness = Harness::new(FakeOutcome::CodeDead(Ok(response)));
    let output: CodeDeadOutput = decode_current_analysis(
        execute(
            &harness.executor,
            VerticalTool::CodeDead,
            json!({
                "repository": {"repository_id": repository()}
            }),
        )
        .await
        .expect("code dead maps"),
    );
    let AnalysisToolResponse::Success(output) = output else {
        panic!("expected code dead success");
    };
    assert_public_analysis_truncation(&output, ContractLimitingResourceKind::Rows);
    assert_eq!(output.data.candidates.len(), 1);
    let candidate = &output.data.candidates[0];
    assert_eq!(candidate.symbol_id, missing_symbol());
    assert_eq!(
        candidate.classification,
        DeadClassification::NoObservedIncomingReferences
    );
    assert_eq!(candidate.confidence, 850);
    assert_eq!(candidate.why, vec!["no_incoming_references".to_owned()]);
    assert_eq!(
        candidate.suppressions_checked,
        vec!["entry_point".to_owned()]
    );
    assert_eq!(candidate.source_refs.len(), 1);
    assert_eq!(
        output.data.entry_points.policy,
        EntryPointPolicyKind::Standard
    );
    assert_eq!(output.data.entry_points.entry_point_count, 2);
    assert!(!output.data.entry_points.complete);
    assert_eq!(output.data.blind_spots.len(), 1);
    assert_eq!(output.data.blind_spots[0].category, "dynamic_dispatch");
    assert_eq!(output.data.false_positive_controls.len(), 1);
    assert_eq!(output.data.false_positive_controls[0].rule, "exported");
    let ObservedCall::CodeDead(request) = harness.only_call() else {
        panic!("expected code dead call");
    };
    assert_eq!(request.repository(), repository());
    assert_eq!(request.entry_point_policy(), Some("standard"));
    assert_eq!(request.include_exported(), None);
    assert_eq!(request.include_tests(), None);
    assert_eq!(request.min_confidence(), None);
    assert_eq!(request.max_candidates(), None);
}

#[tokio::test]
async fn code_dead_forwards_structural_scope() {
    let harness = Harness::new(FakeOutcome::CodeDead(Err(ClientPortError::Executor)));
    let error = execute(
        &harness.executor,
        VerticalTool::CodeDead,
        json!({
            "repository": {"repository_id": repository()},
            "scope": {"paths": ["src"]}
        }),
    )
    .await
    .expect_err("accepted scope reaches the failing fake port");
    assert!(error.public_error().is_none());
    let ObservedCall::CodeDead(request) = harness.only_call() else {
        panic!("expected code dead call");
    };
    assert_eq!(
        request.contract().scope,
        Some(client::AnalysisScope::Paths(vec!["src".to_owned()]))
    );
}

#[tokio::test]
async fn code_dead_forwards_named_entry_point_policies() {
    for policy in ["library", "application"] {
        let harness = Harness::new(FakeOutcome::CodeDead(Err(ClientPortError::Executor)));
        let error = execute(
            &harness.executor,
            VerticalTool::CodeDead,
            json!({
                "repository": {"repository_id": repository()},
                "entry_point_policy": policy
            }),
        )
        .await
        .expect_err("accepted entry-point policy reaches the failing fake port");
        assert!(error.public_error().is_none());
        let ObservedCall::CodeDead(request) = harness.only_call() else {
            panic!("expected code dead call");
        };
        assert_eq!(request.entry_point_policy(), Some(policy));
    }
}

#[tokio::test]
async fn code_dead_forwards_explicit_entry_symbols() {
    let harness = Harness::new(FakeOutcome::CodeDead(Err(ClientPortError::Executor)));
    let error = execute(
        &harness.executor,
        VerticalTool::CodeDead,
        json!({
            "repository": {"repository_id": repository()},
            "entry_point_policy": {"entry_symbols": [symbol(), missing_symbol()]}
        }),
    )
    .await
    .expect_err("accepted explicit roots reach the failing fake port");
    assert!(error.public_error().is_none());
    let ObservedCall::CodeDead(request) = harness.only_call() else {
        panic!("expected code dead call");
    };
    assert_eq!(request.entry_point_policy(), Some("explicit"));
    assert_eq!(
        request.contract().explicit_entry_points,
        vec![symbol(), missing_symbol()]
    );
}

#[tokio::test]
async fn architecture_overview_maps_components_connections_and_hotspots() {
    let response = ArchitectureOverviewPortResponse::new(
        ClientArchitectureOverview {
            context: context(1, 0),
            components: vec![ClientArchitectureComponent {
                id: "file-a".to_owned(),
                kind: "file".to_owned(),
                name: "src/a.rs".to_owned(),
                symbol_count: 2,
                file_count: 1,
                responsibility_evidence: vec!["contains_symbols".to_owned()],
                source_refs: vec![source_reference(0, 10, 1, 1)],
                confidence: 800,
            }],
            connections: vec![ClientArchitectureConnection {
                from: "file-a".to_owned(),
                to: "file-b".to_owned(),
                kind: "calls".to_owned(),
                weight: 2,
                confidence: 900,
            }],
            hotspots: vec![ClientArchitectureHotspot {
                component_id: "file-b".to_owned(),
                fan_in: 1,
                fan_out: 0,
                change_frequency: None,
                complexity: None,
                ownership_signal: None,
                test_signal: None,
                score: 1_000,
            }],
            communities: vec![ClientArchitectureCommunity {
                id: "community:file-a".to_owned(),
                members: vec!["file-a".to_owned(), "file-b".to_owned()],
                internal_connection_weight: 2,
                ownership_truth: false,
            }],
            views: vec![
                ClientDerivedView {
                    view: "hotspots".to_owned(),
                    algorithm_version: "fan_in_out_v1".to_owned(),
                    parameters: std::collections::BTreeMap::from([(
                        "score_range".to_owned(),
                        "0..1000".to_owned(),
                    )]),
                },
                ClientDerivedView {
                    view: "communities".to_owned(),
                    algorithm_version: "weighted_label_propagation_v1".to_owned(),
                    parameters: std::collections::BTreeMap::from([
                        ("ownership_truth".to_owned(), "not_claimed".to_owned()),
                        ("seed".to_owned(), "524f4f544c494748".to_owned()),
                    ]),
                },
            ],
            execution_completeness: truncated_execution(
                client::LimitingResourceKind::Results,
                client::ContinuationGuidance::NarrowScope,
            ),
        },
        metadata("architecture-overview-1"),
    );
    let harness = Harness::new(FakeOutcome::ArchitectureOverview(Ok(response)));
    let output: ArchitectureOverviewOutput = decode_current_analysis(
        execute(
            &harness.executor,
            VerticalTool::ArchitectureOverview,
            json!({
                "repository": {"repository_id": repository()},
                "views": ["communities", "hotspots"]
            }),
        )
        .await
        .expect("architecture overview maps"),
    );
    let AnalysisToolResponse::Success(output) = output else {
        panic!("expected architecture overview success");
    };
    assert_public_analysis_truncation(&output, ContractLimitingResourceKind::Results);
    assert_eq!(output.data.components.len(), 1);
    let component = &output.data.components[0];
    assert_eq!(component.id, "file-a");
    assert_eq!(component.kind, "file");
    assert_eq!(component.name, "src/a.rs");
    assert_eq!(component.symbol_count, 2);
    assert_eq!(component.confidence, 800);
    assert_eq!(
        component.trust,
        TrustClassification::UntrustedRepositoryData
    );
    assert_eq!(output.data.connections.len(), 1);
    let connection = &output.data.connections[0];
    assert_eq!(connection.from, "file-a");
    assert_eq!(connection.to, "file-b");
    assert_eq!(connection.kind, RelationKind::Calls);
    assert_eq!(connection.weight, 2);
    assert_eq!(connection.confidence, 900);
    assert_eq!(output.data.hotspots.len(), 1);
    let hotspot = &output.data.hotspots[0];
    assert_eq!(hotspot.component_id, "file-b");
    assert_eq!(hotspot.fan_in, 1);
    assert_eq!(hotspot.fan_out, 0);
    assert_eq!(hotspot.change_frequency, None);
    assert_eq!(hotspot.complexity, None);
    assert_eq!(hotspot.score, 1_000);
    assert_eq!(output.data.communities.len(), 1);
    let community = &output.data.communities[0];
    assert_eq!(community.id, "community:file-a");
    assert_eq!(community.members, ["file-a", "file-b"]);
    assert_eq!(community.internal_connection_weight, 2);
    assert!(!community.ownership_truth);
    assert_eq!(output.data.views.len(), 2);
    assert_eq!(output.data.views[0].view, ArchitectureView::Hotspots);
    assert_eq!(output.data.views[0].algorithm_version, "fan_in_out_v1");
    assert_eq!(
        output.data.views[0].parameters.get("score_range"),
        Some(&"0..1000".to_owned())
    );
    assert_eq!(output.data.views[1].view, ArchitectureView::Communities);
    assert_eq!(
        output.data.views[1].parameters.get("ownership_truth"),
        Some(&"not_claimed".to_owned())
    );
    let ObservedCall::ArchitectureOverview(request) = harness.only_call() else {
        panic!("expected architecture overview call");
    };
    assert_eq!(request.repository(), repository());
    assert_eq!(
        request.views(),
        &["communities".to_owned(), "hotspots".to_owned()]
    );
    assert_eq!(request.max_components(), None);
    assert_eq!(request.include_edges(), None);
    assert_eq!(request.min_confidence(), None);
}

#[tokio::test]
async fn architecture_overview_truncation_returns_actionable_narrowing() {
    for (resource, public_resource, warning_code) in [
        (
            client::LimitingResourceKind::MemoryBytes,
            ContractLimitingResourceKind::MemoryBytes,
            "limit_memory",
        ),
        (
            client::LimitingResourceKind::Results,
            ContractLimitingResourceKind::Results,
            "limit_results",
        ),
        (
            client::LimitingResourceKind::Rows,
            ContractLimitingResourceKind::Rows,
            "limit_rows",
        ),
        (
            client::LimitingResourceKind::Edges,
            ContractLimitingResourceKind::Edges,
            "limit_edges",
        ),
    ] {
        let response = ArchitectureOverviewPortResponse::new(
            ClientArchitectureOverview {
                context: context(0, 0),
                components: Vec::new(),
                connections: Vec::new(),
                hotspots: Vec::new(),
                communities: Vec::new(),
                views: Vec::new(),
                execution_completeness: truncated_execution(
                    resource,
                    client::ContinuationGuidance::NarrowScope,
                ),
            },
            metadata("architecture-overview-workspace"),
        );
        let harness = Harness::new(FakeOutcome::ArchitectureOverview(Ok(response)));

        let output: ArchitectureOverviewOutput = decode_current_analysis(
            execute(
                &harness.executor,
                VerticalTool::ArchitectureOverview,
                json!({"repository": {"repository_id": repository()}}),
            )
            .await
            .expect("resource exhaustion maps to a bounded public result"),
        );
        let AnalysisToolResponse::Success(output) = output else {
            panic!("expected architecture overview success");
        };

        assert_public_analysis_truncation(&output, public_resource);
        assert!(output.data.components.is_empty());
        let warning_codes: Vec<_> = output
            .warnings
            .iter()
            .map(|warning| warning.code.as_str())
            .collect();
        assert!(warning_codes.contains(&"result_truncated"));
        assert!(warning_codes.contains(&warning_code));
        assert!(warning_codes.contains(&"narrow_scope"));
        let narrowing = output
            .warnings
            .iter()
            .find(|warning| warning.code.as_str() == "narrow_architecture_scope")
            .expect("architecture truncation includes a concrete retry");
        assert_eq!(
            narrowing.message.as_str(),
            "retry architecture overview with scope paths limited to one repository subtree no derived views and include edges false"
        );
    }
}

#[tokio::test]
async fn architecture_overview_preserves_non_narrowing_guidance() {
    for completeness in [
        complete_execution(),
        truncated_execution(
            client::LimitingResourceKind::Results,
            client::ContinuationGuidance::IncreaseBudgetWithinLimit,
        ),
    ] {
        let response = ArchitectureOverviewPortResponse::new(
            ClientArchitectureOverview {
                context: context(0, 0),
                components: Vec::new(),
                connections: Vec::new(),
                hotspots: Vec::new(),
                communities: Vec::new(),
                views: Vec::new(),
                execution_completeness: completeness,
            },
            metadata("architecture-overview-guidance"),
        );
        let harness = Harness::new(FakeOutcome::ArchitectureOverview(Ok(response)));
        let output: ArchitectureOverviewOutput = decode_current_analysis(
            execute(
                &harness.executor,
                VerticalTool::ArchitectureOverview,
                json!({"repository": {"repository_id": repository()}}),
            )
            .await
            .expect("authoritative guidance is preserved"),
        );
        let AnalysisToolResponse::Success(output) = output else {
            panic!("expected architecture overview success");
        };
        assert!(
            output
                .warnings
                .iter()
                .all(|warning| { warning.code.as_str() != "narrow_architecture_scope" })
        );
    }
}

#[tokio::test]
async fn architecture_overview_forwards_all_views_scope_and_detail() {
    let harness = Harness::new(FakeOutcome::ArchitectureOverview(Err(
        ClientPortError::Executor,
    )));
    let error = execute(
        &harness.executor,
        VerticalTool::ArchitectureOverview,
        json!({
            "repository": {"repository_id": repository()},
            "views": ["services"],
            "scope": {"paths": ["src/api"]},
            "detail": "detailed"
        }),
    )
    .await
    .expect_err("accepted view reaches the failing fake port");
    assert!(error.public_error().is_none());
    let ObservedCall::ArchitectureOverview(request) = harness.only_call() else {
        panic!("expected architecture overview call");
    };
    assert_eq!(request.views(), &["services".to_owned()]);
    assert_eq!(request.contract().detail, "detailed");
    assert_eq!(
        request.contract().scope,
        Some(client::AnalysisScope::Paths(vec!["src/api".to_owned()]))
    );
}

#[tokio::test]
async fn tests_select_maps_ranked_tests_strategy_and_gaps() {
    let response = TestsSelectPortResponse::new(
        ClientTestsSelect {
            context: context(1, 0),
            tests: vec![ClientRankedTest {
                test_id: "test-1".to_owned(),
                kind: "unit".to_owned(),
                framework: "rust_test".to_owned(),
                path: Some("src/a.rs".to_owned()),
                score: 970,
                why: vec!["direct_test_edge".to_owned(), "via:calls".to_owned()],
                estimated_cost_ms: None,
                command_hint: Some("test:unit".to_owned()),
            }],
            coverage_strategy: ClientCoverageStrategy {
                direct_edges: true,
                transitive_signals: false,
                history_signals: false,
                build_target_signals: false,
                file_colocation_signals: true,
            },
            gaps: vec![ClientTestGap {
                scope: "scope-1".to_owned(),
                reason: "no_related_test".to_owned(),
            }],
            execution_completeness: truncated_execution(
                client::LimitingResourceKind::Results,
                client::ContinuationGuidance::SplitRequest,
            ),
        },
        metadata("tests-select-1"),
    );
    let harness = Harness::new(FakeOutcome::TestsSelect(Ok(response)));
    let output: TestsSelectOutputV1_1 = decode_current_analysis(
        execute(
            &harness.executor,
            VerticalTool::TestsSelect,
            json!({
                "repository": {"repository_id": repository()},
                "seeds": {"symbols": [symbol()]}
            }),
        )
        .await
        .expect("tests select maps"),
    );
    let AnalysisToolResponse::Success(output) = output else {
        panic!("expected tests select success");
    };
    assert_public_analysis_truncation(&output, ContractLimitingResourceKind::Results);
    assert_eq!(output.data.tests.len(), 1);
    let test = &output.data.tests[0];
    assert_eq!(test.test_id, "test-1");
    assert_eq!(test.kind, TestKind::Unit);
    assert_eq!(test.path, None);
    assert_eq!(test.score, 970);
    assert_eq!(test.why, vec!["direct_test_edge".to_owned()]);
    assert_eq!(test.estimated_cost_ms, None);
    assert_eq!(test.command_hint, None);
    assert!(output.data.coverage_strategy.direct_edges);
    assert!(!output.data.coverage_strategy.transitive_signals);
    assert!(!output.data.coverage_strategy.history_signals);
    assert!(output.data.coverage_strategy.file_colocation_signals);
    assert_eq!(output.data.gaps.len(), 1);
    assert_eq!(output.data.gaps[0].scope, "scope-1");
    assert_eq!(output.data.gaps[0].reason.as_str(), "no_related_test");
    let ObservedCall::TestsSelect(request) = harness.only_call() else {
        panic!("expected tests select call");
    };
    assert_eq!(request.repository(), repository());
    assert_eq!(request.seeds(), &[symbol()]);
    assert_eq!(request.test_kinds(), &[] as &[String]);
    assert_eq!(request.max_tests(), None);
    assert_eq!(request.include_commands(), None);
}

#[tokio::test]
async fn tests_select_forwards_framework_filters() {
    let harness = Harness::new(FakeOutcome::TestsSelect(Err(ClientPortError::Executor)));
    execute(
        &harness.executor,
        VerticalTool::TestsSelect,
        json!({
            "repository": {"repository_id": repository()},
            "seeds": {"symbols": [symbol()]},
            "frameworks": ["cargo-nextest"]
        }),
    )
    .await
    .expect_err("the fixture port returns an executor error after observing the request");
    let ObservedCall::TestsSelect(request) = harness.only_call() else {
        panic!("expected tests select call");
    };
    assert_eq!(request.frameworks(), &["cargo-nextest"]);
}

#[tokio::test]
async fn tests_select_forwards_non_unit_test_kinds() {
    let harness = Harness::new(FakeOutcome::TestsSelect(Err(ClientPortError::Executor)));
    execute(
        &harness.executor,
        VerticalTool::TestsSelect,
        json!({
            "repository": {"repository_id": repository()},
            "seeds": {"symbols": [symbol()]},
            "test_kinds": ["integration"]
        }),
    )
    .await
    .expect_err("the fixture port returns an executor error after observing the request");
    let ObservedCall::TestsSelect(request) = harness.only_call() else {
        panic!("expected tests select call");
    };
    assert_eq!(request.test_kinds(), &["integration"]);
}

#[tokio::test]
async fn tests_select_forwards_every_seed_filter_and_execution_budget() {
    let harness = Harness::new(FakeOutcome::TestsSelect(Err(ClientPortError::Executor)));
    execute(
        &harness.executor,
        VerticalTool::TestsSelect,
        json!({
            "repository": {"repository_id": repository()},
            "seeds": {
                "symbols": [symbol()],
                "paths": ["src/lib.rs"],
                "change": {"working_tree": "all"},
                "build_targets": ["rootlight-query"]
            },
            "test_kinds": ["unit", "integration", "e2e", "contract", "static", "build"],
            "frameworks": ["rust-test", "cargo-nextest"],
            "max_tests": 20,
            "execution_budget": {"max_total_ms": 12_000, "max_slow_tests": 3},
            "include_commands": true
        }),
    )
    .await
    .expect_err("the fixture port returns an executor error after observing the request");
    let ObservedCall::TestsSelect(request) = harness.only_call() else {
        panic!("expected tests select call");
    };
    assert_eq!(request.seeds(), &[symbol()]);
    assert_eq!(request.seed_paths(), &["src/lib.rs"]);
    assert_eq!(request.seed_build_targets(), &["rootlight-query"]);
    assert_eq!(request.change_working_tree(), Some("all"));
    assert_eq!(
        request.test_kinds(),
        &["build", "contract", "e2e", "integration", "static", "unit"]
    );
    assert_eq!(request.frameworks(), &["cargo-nextest", "rust-test"]);
    assert_eq!(request.max_tests(), Some(20));
    assert_eq!(request.max_total_ms(), Some(12_000));
    assert_eq!(request.max_slow_tests(), Some(3));
    assert_eq!(request.include_commands(), Some(true));
}

#[tokio::test]
async fn change_impact_maps_resolved_changes_impact_groups_and_risk() {
    let response = ChangeImpactPortResponse::new(
        ClientChangeImpact {
            context: context(1, 0),
            resolved_changes: vec![ClientResolvedChange {
                symbol_id: Some(symbol()),
                file_id: Some(file()),
                classification: "body".to_owned(),
                kind: Some("function".to_owned()),
            }],
            impacted: vec![ClientImpactGroup {
                source_index: 0,
                dependents: vec![ClientImpactEntry {
                    symbol_id: missing_symbol(),
                    kind: "function".to_owned(),
                    distance: 1,
                    confidence: 900,
                    via: vec!["calls".to_owned()],
                    is_public: false,
                }],
            }],
            service_impacts: Vec::new(),
            tests: Vec::new(),
            risk_summary: ClientRiskSummary {
                level: "low".to_owned(),
                reasons: vec![
                    "transitive_fanout".to_owned(),
                    "dynamic_dispatch_blind_spot".to_owned(),
                ],
                coverage: "unknown".to_owned(),
                breaking_surface: false,
                fanout: 1,
                dynamic_blind_spots: true,
            },
            execution_completeness: truncated_execution(
                client::LimitingResourceKind::Depth,
                client::ContinuationGuidance::ReduceDepth,
            ),
        },
        metadata("change-impact-1"),
    );
    let harness = Harness::new(FakeOutcome::ChangeImpact(Ok(response)));
    let output: ChangeImpactOutputV1_1 = decode_current_analysis(
        execute(
            &harness.executor,
            VerticalTool::ChangeImpact,
            json!({
                "repository": {"repository_id": repository()},
                "change": {"symbol_ids": [symbol()]}
            }),
        )
        .await
        .expect("change impact maps"),
    );
    let AnalysisToolResponse::Success(output) = output else {
        panic!("expected change impact success");
    };
    assert_public_analysis_truncation(&output, ContractLimitingResourceKind::Depth);
    assert_eq!(output.data.resolved_changes.len(), 1);
    let change = &output.data.resolved_changes[0];
    assert_eq!(change.symbol_id, RequiredNullable(Some(symbol())));
    assert_eq!(change.file_id, RequiredNullable(Some(file())));
    assert_eq!(change.classification, ChangeClassification::Body);
    assert_eq!(change.kind, None);
    assert_eq!(output.data.impacted.len(), 1);
    let group = &output.data.impacted[0];
    assert_eq!(group.source_index, 0);
    assert_eq!(group.dependents.len(), 1);
    let dependent = &group.dependents[0];
    assert_eq!(dependent.symbol_id, missing_symbol());
    assert_eq!(dependent.kind, IrEntityKind::Function);
    assert_eq!(dependent.distance, 1);
    assert_eq!(dependent.confidence, 900);
    assert_eq!(dependent.via, vec!["calls".to_owned()]);
    assert!(!dependent.is_public);
    assert!(output.data.service_impacts.is_empty());
    assert!(output.data.tests.is_empty());
    assert_eq!(output.data.risk_summary.level, RiskLevel::Low);
    assert_eq!(output.data.risk_summary.coverage, IrCoverage::Unknown);
    assert!(!output.data.risk_summary.breaking_surface);
    assert_eq!(output.data.risk_summary.fanout, 1);
    assert!(output.data.risk_summary.dynamic_blind_spots);
    let ObservedCall::ChangeImpact(request) = harness.only_call() else {
        panic!("expected change impact call");
    };
    assert_eq!(request.repository(), repository());
    assert_eq!(request.changed_symbols(), &[symbol()]);
    assert_eq!(request.changed_paths(), &[] as &[String]);
    assert_eq!(request.max_depth(), None);
    assert_eq!(request.include_tests(), None);
}

#[tokio::test]
async fn change_impact_forwards_a_revision_range_diff() {
    let harness = Harness::new(FakeOutcome::ChangeImpact(Err(ClientPortError::Executor)));
    execute(
        &harness.executor,
        VerticalTool::ChangeImpact,
        json!({
            "repository": {"repository_id": repository()},
            "change": {"revision_range": "HEAD~1..HEAD"}
        }),
    )
    .await
    .expect_err("the fixture port returns an executor error after observing the request");
    let ObservedCall::ChangeImpact(request) = harness.only_call() else {
        panic!("expected change impact call");
    };
    assert_eq!(request.revision_range(), Some("HEAD~1..HEAD"));
}

#[tokio::test]
async fn change_impact_forwards_git_scope_conservative_history_and_limits() {
    let harness = Harness::new(FakeOutcome::ChangeImpact(Err(ClientPortError::Executor)));
    execute(
        &harness.executor,
        VerticalTool::ChangeImpact,
        json!({
            "repository": {"repository_id": repository()},
            "change": {
                "symbol_ids": [symbol()],
                "paths": ["src/lib.rs"],
                "working_tree": "all"
            },
            "scope": {
                "paths": ["src"],
                "packages": ["rootlight-query"],
                "services": ["query-service"]
            },
            "relation_policy": "conservative",
            "include_history": true,
            "include_tests": true,
            "max_depth": 6,
            "min_confidence": 650
        }),
    )
    .await
    .expect_err("the fixture port returns an executor error after observing the request");
    let ObservedCall::ChangeImpact(request) = harness.only_call() else {
        panic!("expected change impact call");
    };
    assert_eq!(request.changed_symbols(), &[symbol()]);
    assert_eq!(request.changed_paths(), &["src/lib.rs"]);
    assert_eq!(request.working_tree(), Some("all"));
    assert_eq!(request.scope_paths(), &["src"]);
    assert_eq!(request.scope_packages(), &["rootlight-query"]);
    assert_eq!(request.scope_services(), &["query-service"]);
    assert_eq!(request.relation_policy(), "conservative");
    assert!(request.include_history());
    assert_eq!(request.include_tests(), Some(true));
    assert_eq!(request.max_depth(), Some(6));
    assert_eq!(request.min_confidence(), Some(650));
}

#[tokio::test]
async fn plan_change_maps_steps_impact_summary_decisions_and_context_pack() {
    let response = PlanChangePortResponse::new(
        ClientPlanChange {
            context: context(1, 0),
            plan: vec![
                ClientPlanStep {
                    step: 1,
                    action: "Inspect the target symbols and reproduce the reported defect."
                        .to_owned(),
                    targets: vec![symbol()],
                    depends_on: Vec::new(),
                    risks: Vec::new(),
                    verification: Some("confirm current behavior of the target symbols".to_owned()),
                },
                ClientPlanStep {
                    step: 2,
                    action: "Apply the minimal fix to the target symbols.".to_owned(),
                    targets: vec![symbol()],
                    depends_on: vec![1],
                    risks: vec!["regression".to_owned()],
                    verification: None,
                },
            ],
            affected_scope: ClientPlanImpactSummary {
                affected_symbols: 1,
                affected_files: 1,
                risk_level: "low".to_owned(),
                touches_public_surface: false,
            },
            test_plan: vec![ClientChangeImpactTest {
                test_id: "test-id".to_owned(),
                relevance: 800,
                why: vec!["via:calls".to_owned()],
                estimated_cost_ms: None,
            }],
            open_decisions: vec![ClientPlanDecision {
                question: "confirm_behavior_preservation".to_owned(),
                recommended_default: "preserve_observable_behavior".to_owned(),
            }],
            context_pack_request: ClientPlanContextPack {
                symbols: vec![symbol()],
                files: vec![file()],
            },
            execution_completeness: truncated_execution(
                client::LimitingResourceKind::Results,
                client::ContinuationGuidance::NarrowScope,
            ),
        },
        metadata("plan-change-1"),
    );
    let harness = Harness::new(FakeOutcome::PlanChange(Ok(response)));
    let execution = execute(
        &harness.executor,
        VerticalTool::PlanChange,
        json!({
            "repository": {"repository_id": repository()},
            "objective": "bug_fix",
            "objective_text": "fix the defect",
            "targets": [{"symbol_id": symbol()}],
            "constraints": ["preserve the public API"],
            "change_context": {"symbol_ids": [symbol()]}
        }),
    )
    .await;
    let output: PlanChangeOutput = decode(execution.unwrap_or_else(|error| {
        panic!(
            "plan change maps: {error:?}; calls: {:?}",
            harness
                .calls
                .lock()
                .expect("fake call recorder is not poisoned")
        )
    }));
    let ToolResponse::Success(output) = output else {
        panic!("expected plan change success");
    };
    assert!(output.truncated);
    assert_eq!(
        output.completeness.state,
        CompletenessState::UnsupportedPartial
    );
    assert!(
        output
            .completeness
            .limiting_resources
            .iter()
            .any(|resource| resource.kind == ContractLimitingResourceKind::Results)
    );
    assert_eq!(output.data.plan.len(), 2);
    assert_eq!(output.data.plan[0].step, 1);
    assert_eq!(output.data.plan[0].targets, vec![symbol()]);
    assert!(output.data.plan[0].depends_on.is_empty());
    assert_eq!(output.data.plan[1].step, 2);
    assert_eq!(output.data.plan[1].depends_on, vec![1]);
    assert_eq!(output.data.plan[1].risks, vec!["regression".to_owned()]);
    assert_eq!(output.data.affected_scope.affected_symbols, 1);
    assert_eq!(output.data.affected_scope.affected_files, 1);
    assert_eq!(output.data.affected_scope.risk_level, RiskLevel::Low);
    assert!(!output.data.affected_scope.touches_public_surface);
    assert_eq!(output.data.test_plan.len(), 1);
    assert_eq!(output.data.test_plan[0].test_id, "test-id");
    assert_eq!(output.data.open_decisions.len(), 1);
    assert_eq!(
        output.data.open_decisions[0].question,
        "confirm_behavior_preservation"
    );
    assert_eq!(output.data.context_pack_request.symbols, vec![symbol()]);
    assert_eq!(output.data.context_pack_request.files, vec![file()]);
    assert_eq!(output.data.provider_coverage.len(), 7);
    assert_eq!(
        output
            .data
            .provider_coverage
            .iter()
            .map(|coverage| coverage.provider)
            .collect::<Vec<_>>(),
        vec![
            PlanEvidenceProvider::ChangeImpact,
            PlanEvidenceProvider::Relationships,
            PlanEvidenceProvider::Tests,
            PlanEvidenceProvider::Architecture,
            PlanEvidenceProvider::History,
            PlanEvidenceProvider::Source,
            PlanEvidenceProvider::Ownership,
        ]
    );
    for (provider, reason) in [
        (
            PlanEvidenceProvider::History,
            PlanEvidenceOmissionReason::HistoryBaselineUnavailable,
        ),
        (
            PlanEvidenceProvider::Source,
            PlanEvidenceOmissionReason::SourceReferencesUnavailable,
        ),
        (
            PlanEvidenceProvider::Ownership,
            PlanEvidenceOmissionReason::OwnershipProviderUnsupported,
        ),
    ] {
        let coverage = output
            .data
            .provider_coverage
            .iter()
            .find(|coverage| coverage.provider == provider)
            .expect("required provider coverage is present");
        assert_eq!(coverage.state, PlanProviderState::Unsupported);
        assert_eq!(
            coverage.omission.as_ref().map(|omission| omission.reason),
            Some(reason)
        );
    }
    assert_eq!(output.data.plan[0].evidence_refs.len(), 1);
    assert!(!output.data.plan[0].rationale.is_empty());
    let serialized = serde_json::to_vec(&ToolResponse::Success(output.clone()))
        .expect("checked plan response serializes");
    assert_eq!(
        output.usage.json_bytes,
        u64::try_from(serialized.len()).expect("test response length fits u64")
    );
    assert_eq!(
        output.usage.estimated_tokens,
        rootlight_mcp_contract::accounting::estimate_tokens(serialized.len())
    );
    let calls = harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned");
    assert!(matches!(calls[0], ObservedCall::RepositoryStatus(_)));
    assert!(matches!(calls[1], ObservedCall::ChangeImpact(_)));
    assert!(matches!(calls[2], ObservedCall::SymbolRelationships(_)));
    assert!(matches!(calls[3], ObservedCall::TestsSelect(_)));
    assert!(matches!(calls[4], ObservedCall::ArchitectureOverview(_)));
    let ObservedCall::PlanChange(request) = &calls[5] else {
        panic!("expected plan change call");
    };
    assert_eq!(request.repository(), repository());
    assert_eq!(request.objective(), "bug_fix");
    assert_eq!(request.objective_text(), "fix the defect");
    assert_eq!(request.target_symbols(), &[symbol()]);
    assert_eq!(request.target_files(), &[] as &[FileId]);
    assert_eq!(request.constraints(), &["preserve the public API"]);
    assert_eq!(
        request
            .change_context()
            .and_then(|context| context.symbol_ids.as_deref()),
        Some([symbol()].as_slice())
    );
    assert_eq!(request.max_steps(), None);
}

#[tokio::test]
async fn history_compare_maps_changes_breaking_candidates_and_lineage() {
    let response = HistoryComparePortResponse::new(
        ClientHistoryCompare {
            context: context(1, 0),
            matched_states: ClientHistoryMatchedStates {
                base_generation: parent_generation(),
                head_generation: generation(),
                coverage: "bounded".to_owned(),
            },
            changes: vec![ClientHistorySemanticChange {
                kind: "added".to_owned(),
                symbol_id: symbol(),
                entity_kind: "function".to_owned(),
                breaking_candidate: false,
                significance: 200,
            }],
            architecture_delta: ClientHistoryArchitectureDelta {
                new_cross_service_edges: 0,
                removed_cross_service_edges: 0,
                new_boundaries: 0,
                removed_boundaries: 0,
            },
            breaking_candidates: vec![ClientHistoryBreakingCandidate {
                symbol_id: symbol(),
                consumer_count: 3,
                is_public_surface: true,
                reason: "removed_public_surface".to_owned(),
            }],
            lineage: vec![ClientHistoryLineageMatch {
                base_symbol_id: symbol(),
                head_symbol_id: symbol(),
                confidence: 1_000,
                is_rename: false,
            }],
            execution_completeness: truncated_execution(
                client::LimitingResourceKind::Results,
                client::ContinuationGuidance::NarrowScope,
            ),
        },
        metadata("history-compare-1"),
    );
    let harness = Harness::new(FakeOutcome::HistoryCompare(Ok(response)));
    let output: HistoryCompareOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::HistoryCompare,
            json!({
                "repository": {"repository_id": repository()},
                "base": {"git": "main"},
                "head": generation(),
                "scope": {
                    "paths": ["src/api"],
                    "packages": ["api"],
                    "services": ["payments"],
                    "symbols": [symbol()]
                },
                "change_kinds": [
                    "entities",
                    "signatures",
                    "relations",
                    "architecture",
                    "ownership",
                    "tests",
                    "routes",
                    "data"
                ],
                "include_unchanged_context": true
            }),
        )
        .await
        .expect("history compare maps"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected history compare success");
    };
    assert_public_truncation(&output, ContractLimitingResourceKind::Results);
    assert_eq!(
        output.data.matched_states.base_generation,
        parent_generation()
    );
    assert_eq!(output.data.matched_states.head_generation, generation());
    assert_eq!(output.data.matched_states.coverage, IrCoverage::Bounded);
    assert_eq!(output.data.changes.len(), 1);
    assert_eq!(output.data.changes[0].kind, SemanticChangeKind::Added);
    assert_eq!(output.data.changes[0].symbol_id, symbol());
    assert_eq!(output.data.changes[0].significance, 200);
    assert!(!output.data.changes[0].breaking_candidate);
    assert_eq!(output.data.architecture_delta.new_cross_service_edges, 0);
    assert_eq!(
        output.data.architecture_delta.removed_cross_service_edges,
        0
    );
    assert_eq!(output.data.architecture_delta.new_boundaries, 0);
    assert_eq!(output.data.architecture_delta.removed_boundaries, 0);
    assert_eq!(output.data.breaking_candidates.len(), 1);
    assert_eq!(output.data.breaking_candidates[0].consumer_count, 3);
    assert!(output.data.breaking_candidates[0].is_public_surface);
    assert_eq!(
        output.data.breaking_candidates[0].reason.as_str(),
        "removed_public_surface"
    );
    assert_eq!(output.data.lineage.len(), 1);
    assert_eq!(output.data.lineage[0].base_symbol_id, symbol());
    assert_eq!(output.data.lineage[0].head_symbol_id, symbol());
    assert_eq!(output.data.lineage[0].confidence, 1_000);
    assert!(!output.data.lineage[0].is_rename);
    let ObservedCall::HistoryCompare(request) = harness.only_call() else {
        panic!("expected history compare call");
    };
    assert_eq!(request.repository(), repository());
    assert_eq!(
        request.base(),
        &rootlight_client::HistoryRevisionSelector::Git("main".to_owned())
    );
    assert_eq!(
        request.head(),
        &rootlight_client::HistoryRevisionSelector::Generation(generation())
    );
    assert_eq!(
        request.scope(),
        &rootlight_client::HistoryCompareScope {
            paths: vec!["src/api".to_owned()],
            packages: vec!["api".to_owned()],
            services: vec!["payments".to_owned()],
            symbols: vec![symbol()],
        }
    );
    assert_eq!(
        request.change_kinds(),
        &[
            "entities",
            "signatures",
            "relations",
            "architecture",
            "ownership",
            "tests",
            "routes",
            "data"
        ]
    );
    assert!(request.include_unchanged_context());
    assert_eq!(request.max_results(), None);
}

#[tokio::test]
async fn history_compare_rejects_mismatched_matched_states() {
    let response = HistoryComparePortResponse::new(
        ClientHistoryCompare {
            context: context(1, 0),
            matched_states: ClientHistoryMatchedStates {
                base_generation: generation(),
                head_generation: generation(),
                coverage: "bounded".to_owned(),
            },
            changes: Vec::new(),
            architecture_delta: ClientHistoryArchitectureDelta {
                new_cross_service_edges: 0,
                removed_cross_service_edges: 0,
                new_boundaries: 0,
                removed_boundaries: 0,
            },
            breaking_candidates: Vec::new(),
            lineage: Vec::new(),
            execution_completeness: complete_execution(),
        },
        metadata("history-compare-mismatch"),
    );
    let harness = Harness::new(FakeOutcome::HistoryCompare(Ok(response)));
    let error = execute(
        &harness.executor,
        VerticalTool::HistoryCompare,
        json!({
            "repository": {"repository_id": repository()},
            "base": parent_generation(),
            "head": generation()
        }),
    )
    .await
    .expect_err("mismatched matched states are rejected");
    assert_eq!(error.failure(), Some(ToolExecutionFailure::InvalidResponse));
    assert!(error.public_error().is_none());
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn query_advanced_maps_columns_rows_and_completeness() {
    let response = QueryAdvancedPortResponse::new(
        ClientAdvancedQuery {
            context: context(1, 0),
            columns: vec![ClientAdvancedColumn {
                name: "id".to_owned(),
                column_type: "symbol_id".to_owned(),
            }],
            rows: vec![json!({"id": "sym"})],
            plan: None,
            completeness: "complete".to_owned(),
            next_page_offset: None,
            execution_completeness: complete_execution(),
        },
        metadata("query-advanced-1"),
    );
    let harness = Harness::new(FakeOutcome::QueryAdvanced(Ok(response)));
    let output: QueryAdvancedOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::QueryAdvanced,
            json!({
                "repository": {"repository_id": repository()},
                "query": {"op": "scan", "entity": "function"}
            }),
        )
        .await
        .expect("query advanced maps"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected query advanced success");
    };
    assert_eq!(output.data.columns.len(), 1);
    assert_eq!(output.data.columns[0].name, "id");
    assert_eq!(output.data.columns[0].column_type, ColumnType::SymbolId);
    assert_eq!(output.data.rows.len(), 1);
    assert_eq!(output.data.rows[0], json!({"id": "sym"}));
    assert_eq!(output.data.completeness, QueryCompleteness::Complete);
    assert_eq!(output.data.plan, RequiredNullable(None));
    let ObservedCall::QueryAdvanced(request) = harness.only_call() else {
        panic!("expected query advanced call");
    };
    assert_eq!(request.repository(), repository());
    assert_eq!(request.max_results(), None);
    assert_eq!(request.explain(), None);
    assert!(request.query_ast().contains("scan"));
}

fn advanced_plan_response(
    resolved_generation: GenerationId,
    active_generation: bool,
) -> QueryAdvancedPortResponse {
    let mut query_context = context(0, 0);
    query_context.generation = resolved_generation;
    query_context.active_generation = active_generation;
    QueryAdvancedPortResponse::new(
        ClientAdvancedQuery {
            context: query_context,
            columns: vec![ClientAdvancedColumn {
                name: "id".to_owned(),
                column_type: "symbol_id".to_owned(),
            }],
            rows: Vec::new(),
            plan: Some(ClientAdvancedPlan {
                estimated_cost: 222,
                operators: vec!["Scan".to_owned(), "Filter".to_owned(), "Limit".to_owned()],
                applied_limits: vec![
                    "max_results: 20".to_owned(),
                    "max_traversal: 100000".to_owned(),
                ],
            }),
            completeness: "complete".to_owned(),
            next_page_offset: None,
            execution_completeness: complete_execution(),
        },
        metadata("query-advanced-plan"),
    )
}

async fn advanced_plan_fingerprint(
    harness: &Harness,
    generation_selector: Option<GenerationId>,
) -> String {
    let mut arguments = json!({
        "repository": {"repository_id": repository()},
        "query": {"op": "scan", "entity": "function"},
        "explain": true
    });
    if let Some(generation_selector) = generation_selector {
        arguments["generation"] = json!(generation_selector);
    }
    let output: QueryAdvancedOutput = decode(
        execute(&harness.executor, VerticalTool::QueryAdvanced, arguments)
            .await
            .expect("advanced explain maps"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected query advanced success");
    };
    output
        .data
        .plan
        .0
        .expect("explain response includes a plan")
        .fingerprint
}

#[tokio::test]
async fn query_advanced_plan_is_deterministic_for_the_same_resolved_generation() {
    let harness = Harness::new(FakeOutcome::QueryAdvanced(Ok(advanced_plan_response(
        generation(),
        true,
    ))));

    let first = advanced_plan_fingerprint(&harness, None).await;
    let second = advanced_plan_fingerprint(&harness, None).await;

    assert_eq!(first, second);
}

#[tokio::test]
async fn query_advanced_plan_binds_the_resolved_active_generation() {
    let first = Harness::new(FakeOutcome::QueryAdvanced(Ok(advanced_plan_response(
        generation(),
        true,
    ))));
    let second = Harness::new(FakeOutcome::QueryAdvanced(Ok(advanced_plan_response(
        alternate_generation(),
        true,
    ))));

    let first_fingerprint = advanced_plan_fingerprint(&first, None).await;
    let second_fingerprint = advanced_plan_fingerprint(&second, None).await;

    assert_ne!(first_fingerprint, second_fingerprint);
}

#[tokio::test]
async fn query_advanced_explicit_generation_uses_the_canonical_resolved_identity() {
    let harness = Harness::new(FakeOutcome::QueryAdvanced(Ok(advanced_plan_response(
        generation(),
        false,
    ))));

    let fingerprint = advanced_plan_fingerprint(&harness, Some(generation())).await;
    let expected = rootlight_agent::explain::finalize_plan(
        PlanExplanation::new(
            222,
            vec!["Scan".to_owned(), "Filter".to_owned(), "Limit".to_owned()],
            vec![
                "max_results: 20".to_owned(),
                "max_traversal: 100000".to_owned(),
            ],
        ),
        &generation().to_string(),
    );

    assert_eq!(fingerprint, expected.fingerprint);
    let ObservedCall::QueryAdvanced(request) = harness.only_call() else {
        panic!("expected query advanced call");
    };
    assert_eq!(
        request.generation(),
        client::GenerationSelector::Generation(generation())
    );
}

#[tokio::test]
async fn query_advanced_generation_mismatch_fails_closed_before_plan_mapping() {
    let harness = Harness::new(FakeOutcome::QueryAdvanced(Ok(advanced_plan_response(
        alternate_generation(),
        false,
    ))));

    let error = execute(
        &harness.executor,
        VerticalTool::QueryAdvanced,
        json!({
            "repository": {"repository_id": repository()},
            "generation": generation(),
            "query": {"op": "scan", "entity": "function"},
            "explain": true
        }),
    )
    .await
    .expect_err("a mismatched daemon generation is rejected");

    assert_eq!(error.failure(), Some(ToolExecutionFailure::InvalidResponse));
    assert!(error.public_error().is_none());
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn query_advanced_rejects_a_malformed_paging_cursor() {
    let harness = Harness::new(FakeOutcome::QueryAdvanced(Err(ClientPortError::Executor)));
    let error = execute(
        &harness.executor,
        VerticalTool::QueryAdvanced,
        json!({
            "repository": {"repository_id": repository()},
            "query": {"op": "scan", "entity": "function"},
            "cursor": "abc"
        }),
    )
    .await
    .expect_err("malformed paging cursor is rejected before the port");
    let public = error
        .public_error()
        .expect("cursor failure is a checked public error");
    assert_eq!(public.code(), ErrorCode::InvalidCursor);
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn query_advanced_corpus_is_rejected_before_daemon_publication() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/adversarial/query-advanced/v1/corpus.json"
    ))
    .expect("advanced adversarial corpus is valid");
    for case in corpus["cases"]
        .as_array()
        .expect("advanced adversarial cases are an array")
    {
        let id = case["id"].as_str().expect("corpus case has an id");
        let boundary = case["boundary"]
            .as_str()
            .expect("corpus case has a boundary");
        let payload = case["payload"].as_str().expect("corpus case has a payload");
        let arguments = match boundary {
            "ast_deserialize" => {
                let Ok(query) = serde_json::from_str::<Value>(payload) else {
                    assert_eq!(id, "malformed-json");
                    continue;
                };
                json!({
                    "repository": {"repository_id": repository()},
                    "query": query
                })
            }
            "ast_plan" => json!({
                "repository": {"repository_id": repository()},
                "query": serde_json::from_str::<Value>(payload)
                    .expect("planner corpus case is valid JSON")
            }),
            "cursor_decode" => json!({
                "repository": {"repository_id": repository()},
                "query": {"op": "scan", "entity": "function"},
                "cursor": payload
            }),
            other => panic!("unexpected advanced corpus boundary {other}"),
        };
        let harness = Harness::new(FakeOutcome::QueryAdvanced(Err(ClientPortError::Executor)));
        let error = match execute(&harness.executor, VerticalTool::QueryAdvanced, arguments).await {
            Ok(_) => panic!("{id} must fail before the daemon"),
            Err(error) => error,
        };
        let public = error
            .public_error()
            .unwrap_or_else(|| panic!("{id} must produce a checked public error"));
        if boundary == "cursor_decode" {
            assert_eq!(public.code(), ErrorCode::InvalidCursor, "{id}");
        } else {
            assert_ne!(public.code(), ErrorCode::Internal, "{id}");
        }
        assert_eq!(
            harness.call_count.load(Ordering::Relaxed),
            0,
            "{id} reached the daemon"
        );
    }
}

#[tokio::test]
async fn query_advanced_cursor_binds_parameters_and_effective_limits() {
    const KEY_MATERIAL: [u8; 32] = [0x4A; 32];
    let base = json!({
        "repository": {"repository_id": repository()},
        "query": {
            "op": "scan",
            "entity": "function",
            "filter": {
                "pred": "equals",
                "field": "name",
                "value": {"parameter": {"name": "needle"}}
            }
        },
        "parameters": {"needle": {"text": "alpha"}},
        "max_results": 2,
        "max_depth": 3,
        "cost_limit": 10_000
    });
    let cursor = issue_pagination_cursor(
        VerticalTool::QueryAdvanced,
        base.clone(),
        ExposureProfile::Developer,
        CursorSigningKey::deterministic(KEY_MATERIAL).expect("test signing key is valid"),
        now_unix_ms(),
        false,
    );
    let cases = [
        (
            "typed parameter",
            with_argument(
                base.clone(),
                "parameters",
                json!({"needle": {"text": "beta"}}),
            ),
        ),
        (
            "maximum depth",
            with_argument(base.clone(), "max_depth", json!(4)),
        ),
        (
            "cost limit",
            with_argument(base, "cost_limit", json!(10_001)),
        ),
    ];

    for (dimension, arguments) in cases {
        let harness = Harness::with_cursor_key(
            FakeOutcome::QueryAdvanced(Err(ClientPortError::Executor)),
            KEY_MATERIAL,
        );
        let error = execute(
            &harness.executor,
            VerticalTool::QueryAdvanced,
            with_argument(arguments, "cursor", json!(cursor.clone())),
        )
        .await
        .expect_err("changed advanced cursor context is rejected");
        assert_eq!(
            error.public_error().map(PublicError::code),
            Some(ErrorCode::InvalidCursor),
            "{dimension} was not cursor-bound"
        );
        assert_eq!(
            harness.call_count.load(Ordering::Relaxed),
            0,
            "{dimension} reached the daemon"
        );
    }
}

#[tokio::test]
async fn query_advanced_distinguishes_cost_limit_from_capability_and_budget() {
    let harness = Harness::new(FakeOutcome::QueryAdvanced(Err(ClientPortError::Executor)));
    let error = execute(
        &harness.executor,
        VerticalTool::QueryAdvanced,
        json!({
            "repository": {"repository_id": repository()},
            "query": {"op": "scan", "entity": "function"},
            "cost_limit": 1
        }),
    )
    .await
    .expect_err("a tight cost ceiling is rejected before the port");
    let public = error
        .public_error()
        .expect("cost rejection is a checked public error");
    assert_eq!(public.code(), ErrorCode::CostLimit);
    assert_ne!(public.code(), ErrorCode::BudgetExceeded);
    assert_ne!(public.code(), ErrorCode::UnsupportedCapability);
    assert!(
        public
            .details()
            .contains_key(&DetailKey::parse("estimated_cost").expect("static key is valid"))
    );
    assert_eq!(
        public
            .details()
            .get(&DetailKey::parse("cost_limit").expect("static key is valid")),
        Some(&PublicValue::Unsigned(1))
    );
    assert_eq!(
        public.next_actions(),
        &[NextAction::CorrectField {
            field: DetailKey::parse("cost_limit").expect("static key is valid"),
        }]
    );
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn exhausted_budget_preserves_its_domain_code_across_the_client_port() {
    let budget = PublicError::builder(
        ErrorCode::BudgetExceeded,
        error_definition(ErrorCode::BudgetExceeded).message,
    )
    .detail(
        DetailKey::parse("budget_limit").expect("static key is valid"),
        PublicValue::Unsigned(100),
    )
    .next_action(NextAction::CorrectField {
        field: DetailKey::parse("budget").expect("static key is valid"),
    })
    .build()
    .expect("budget error fixture is checked");
    let harness = Harness::new(FakeOutcome::QueryAdvanced(Err(ClientPortError::Public(
        Box::new(budget),
    ))));
    let error = execute(
        &harness.executor,
        VerticalTool::QueryAdvanced,
        json!({
            "repository": {"repository_id": repository()},
            "query": {"op": "scan", "entity": "function"}
        }),
    )
    .await
    .expect_err("the daemon budget rejection crosses the MCP adapter");
    assert_eq!(
        error.public_error().map(PublicError::code),
        Some(ErrorCode::BudgetExceeded)
    );
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 1);
}

#[test]
fn capability_option_data_scope_and_budget_failures_remain_distinct() {
    for code in [
        ErrorCode::UnsupportedCapability,
        ErrorCode::InvalidArgument,
        ErrorCode::IncompleteCoverage,
        ErrorCode::CostLimit,
        ErrorCode::BudgetExceeded,
    ] {
        let public = PublicError::builder(code, error_definition(code).message)
            .build()
            .expect("registry fixture builds");
        let mapped = map_port_error(ClientPortError::Public(Box::new(public)));
        assert_eq!(mapped.public_error().map(PublicError::code), Some(code));
    }
}

#[tokio::test]
async fn explain_source_reference_without_line_hint_composes_with_source_read() {
    let source = source_reference_without_lines(4, 12);
    let harness = Harness::new(FakeOutcome::SymbolExplain(Ok(explain_response(
        source.clone(),
    ))));
    let output = Value::Object(
        execute(
            &harness.executor,
            VerticalTool::SymbolExplain,
            json!({
                "repository": {"repository_id": repository()},
                "symbol_ids": [symbol(), missing_symbol()]
            }),
        )
        .await
        .expect("symbol definition maps"),
    );
    let source_ref = output
        .pointer("/data/symbols/0/definition")
        .expect("symbol explanation returns exact definition evidence")
        .clone();

    assert_source_reference_composes_with_read(source_ref, source).await;
}

#[tokio::test]
async fn source_read_classifies_truncated_symbol_resolution_as_budget_exhaustion() {
    let mut response = explain_response(source_reference(4, 12, 2, 2));
    response.result.unresolved_symbols.clear();
    response.result.truncated = true;
    response.result.execution_completeness = truncated_execution(
        client::LimitingResourceKind::Results,
        client::ContinuationGuidance::SplitRequest,
    );
    let harness = Harness::new(FakeOutcome::SymbolExplain(Ok(response)));

    let error = execute(
        &harness.executor,
        VerticalTool::SourceRead,
        json!({
            "repository": {"repository_id": repository()},
            "references": [
                {"symbol_id": symbol()},
                {"symbol_id": missing_symbol()}
            ]
        }),
    )
    .await
    .expect_err("bounded symbol resolution cannot prove every source selector");

    assert_canonical_budget_error(
        error
            .public_error()
            .expect("bounded symbol resolution returns a checked public error"),
    );
    let calls = harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned");
    assert!(
        matches!(calls.as_slice(), [ObservedCall::SymbolExplain(_)]),
        "source retrieval must not run after bounded symbol resolution"
    );
}

#[tokio::test]
async fn source_read_uses_complete_definitions_from_truncated_symbol_resolution() {
    let source = source_reference(4, 12, 2, 2);
    let mut explain = explain_response(source.clone());
    explain.result.unresolved_symbols.clear();
    explain.result.truncated = true;
    explain.result.execution_completeness = truncated_execution(
        client::LimitingResourceKind::Edges,
        client::ContinuationGuidance::SplitRequest,
    );
    let harness = Harness::new(FakeOutcome::SourceReadSymbolResolution {
        explain: Ok(explain),
        source: Box::new(Ok(source_read_response(source.clone()))),
    });

    execute(
        &harness.executor,
        VerticalTool::SourceRead,
        json!({
            "repository": {"repository_id": repository()},
            "references": [{"symbol_id": symbol()}]
        }),
    )
    .await
    .expect("a complete definition remains usable when optional explain work is truncated");

    let calls = harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned");
    let [
        ObservedCall::SymbolExplain(explain_call),
        ObservedCall::SourceRead(source_call),
    ] = calls.as_slice()
    else {
        panic!("symbol resolution must feed exactly one source read");
    };
    assert_eq!(explain_call.request.symbols(), [symbol()]);
    assert_eq!(source_call.request.references, [source]);
}

#[tokio::test]
async fn source_read_preserves_invalid_argument_for_unresolved_symbol_selector() {
    let mut response = explain_response(source_reference(4, 12, 2, 2));
    response.result.symbols.clear();
    response.result.unresolved_symbols = vec![missing_symbol()];
    let harness = Harness::new(FakeOutcome::SymbolExplain(Ok(response)));

    let error = execute(
        &harness.executor,
        VerticalTool::SourceRead,
        json!({
            "repository": {"repository_id": repository()},
            "references": [{"symbol_id": missing_symbol()}]
        }),
    )
    .await
    .expect_err("a genuinely unresolved symbol selector is invalid");

    assert_eq!(
        error.public_error().map(PublicError::code),
        Some(ErrorCode::InvalidArgument)
    );
    let calls = harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned");
    assert!(
        matches!(calls.as_slice(), [ObservedCall::SymbolExplain(_)]),
        "source retrieval must not run for an unresolved symbol selector"
    );
}

#[tokio::test]
async fn maps_expanded_source_range_as_the_returned_verified_reference() {
    let requested = source_reference(5, 10, 2, 2);
    let response = SourceReadPortResponse::new(
        client::SourceRead {
            source_recovery: None,
            conditional_activity: Vec::new(),
            context: context(1, 15),
            chunks: vec![ClientSourceChunk {
                extracted_from: None,
                source: requested.clone(),
                path: "src/lib.rs".to_owned(),
                start_byte: 0,
                end_byte: 15,
                start_line: Some(1),
                end_line: Some(3),
                content: b"0123456789abcde".to_vec(),
                encoding: client::SourceEncoding::Utf8,
                content_hash: content_hash(),
                language: "rust".to_owned(),
                tier: ClientTier::TierB,
                generated: false,
            }],
            total_source_bytes: 15,
            truncated: false,
            execution_completeness: complete_execution(),
        },
        metadata("trace-source-1"),
        Vec::new(),
        Vec::new(),
    );
    let harness = Harness::new(FakeOutcome::SourceRead(Ok(response)));
    let input_ref = wire_source_reference(5, 10, 2, 2);
    let output: SourceReadOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::SourceRead,
            json!({
                "repository": {"repository_id": repository()},
                "generation": generation(),
                "references": [{"source_ref": input_ref}],
                "context_lines_before": 1,
                "context_lines_after": 1,
                "merge_overlaps": false,
                "include_line_numbers": true,
                "encoding": "utf8_lossless_when_valid",
                "response_profile": "compact"
            }),
        )
        .await
        .expect("source read maps"),
    );

    let ToolResponse::Success(output) = output else {
        panic!("expected source read success");
    };
    let chunk = &output.data.chunks[0];
    assert_eq!(chunk.source_ref.span().start_byte(), 0);
    assert_eq!(chunk.source_ref.span().end_byte(), 15);
    assert_eq!(chunk.source_ref.line_hint(), None);
    assert_eq!(chunk.start_byte, 0);
    assert_eq!(chunk.end_byte, 15);
    assert_eq!(chunk.start_line, None);
    assert_eq!(chunk.end_line, None);
    assert_eq!(output.data.total_source_bytes, 15);
    assert_eq!(chunk.trust, TrustClassification::UntrustedRepositoryData);
    let ObservedCall::SourceRead(request) = harness.only_call() else {
        panic!("expected source read request");
    };
    assert_eq!(request.references, [requested]);
    assert_eq!(request.context_lines_before(), 1);
    assert_eq!(request.context_lines_after(), 1);
    assert!(!request.merge_overlaps());
    assert!(request.include_line_numbers());
    assert_eq!(
        request.encoding(),
        SourceEncodingRequest::Utf8LosslessWhenValid
    );
}

#[tokio::test]
async fn extracted_origins_survive_all_source_profiles_and_locate() {
    let origin = client::SourceReference::new(
        repository(),
        generation(),
        FileId::from_bytes([87; 20]),
        0..4096,
        content_hash(),
        None,
    )
    .unwrap();
    let expected = client_source_ref(&origin).unwrap();
    for profile in ["compact", "standard", "evidence"] {
        let mut response = source_read_response(source_reference(4, 12, 2, 2));
        response.result.chunks[0].extracted_from = Some(origin.clone());
        let harness = Harness::new(FakeOutcome::SourceRead(Ok(response)));
        let output: SourceReadOutput = decode(
            execute(
                &harness.executor,
                VerticalTool::SourceRead,
                json!({
                    "repository": {"repository_id": repository()},
                    "generation": generation(),
                    "references": [{"source_ref": wire_source_reference(4, 12, 2, 2)}],
                    "response_profile": profile
                }),
            )
            .await
            .unwrap(),
        );
        let ToolResponse::Success(output) = output else {
            panic!("source read failed")
        };
        assert_eq!(
            output.data.chunks[0].extracted_from.as_ref(),
            Some(&expected)
        );
        assert_eq!(output.data.chunks[0].content, "xxxxxxxx");
        let mut response = locate_response();
        response.result.hits[0].extracted_from = Some(origin.clone());
        let harness = Harness::new(FakeOutcome::CodeLocate(Ok(response)));
        let output: CodeLocateOutput = decode(
            execute(
                &harness.executor,
                VerticalTool::CodeLocate,
                json!({
                    "repository": {"repository_id": repository()},
                    "generation": generation(),
                    "query": "Publisher",
                    "response_profile": profile
                }),
            )
            .await
            .unwrap(),
        );
        let ToolResponse::Success(output) = output else {
            panic!("locate failed")
        };
        assert_eq!(
            output.data.matches[0].extracted_from.as_ref(),
            Some(&expected)
        );
    }
}

#[tokio::test]
async fn source_read_profiles_preserve_verified_source_and_shape_line_metadata() {
    for (profile, expected_lines, expected_hint) in [
        ("compact", None, None),
        ("standard", Some((2, 2)), None),
        ("evidence", Some((2, 2)), Some((2, 2))),
    ] {
        let requested = source_reference(4, 12, 2, 2);
        let harness = Harness::new(FakeOutcome::SourceRead(Ok(source_read_response(requested))));
        let output: SourceReadOutput = decode(
            execute(
                &harness.executor,
                VerticalTool::SourceRead,
                json!({
                    "repository": {"repository_id": repository()},
                    "generation": generation(),
                    "references": [{"source_ref": wire_source_reference(4, 12, 2, 2)}],
                    "response_profile": profile
                }),
            )
            .await
            .expect("profiled source read maps"),
        );

        let ToolResponse::Success(output) = output else {
            panic!("expected source read success");
        };
        assert_eq!(output.data.chunks.len(), 1);
        let chunk = &output.data.chunks[0];
        assert_eq!(chunk.content, "xxxxxxxx");
        assert_eq!(chunk.start_byte, 4);
        assert_eq!(chunk.end_byte, 12);
        assert_eq!(chunk.content_hash, content_hash());
        assert_eq!(chunk.start_line.zip(chunk.end_line), expected_lines);
        assert_eq!(
            chunk
                .source_ref
                .line_hint()
                .map(|hint| (hint.start_line(), hint.end_line())),
            expected_hint
        );
    }
}

#[tokio::test]
async fn maps_exact_binary_source_as_canonical_base64_without_line_metadata() {
    let requested = source_reference(4, 6, 2, 2);
    let response = SourceReadPortResponse::new(
        client::SourceRead {
            source_recovery: None,
            conditional_activity: Vec::new(),
            context: context(1, 2),
            chunks: vec![ClientSourceChunk {
                extracted_from: None,
                source: requested,
                path: "assets/raw.bin".to_owned(),
                start_byte: 4,
                end_byte: 6,
                start_line: None,
                end_line: None,
                content: vec![0xff, 0xfe],
                encoding: client::SourceEncoding::Bytes,
                content_hash: content_hash(),
                language: "binary".to_owned(),
                tier: ClientTier::TierD,
                generated: false,
            }],
            total_source_bytes: 2,
            truncated: false,
            execution_completeness: complete_execution(),
        },
        metadata("trace-source-bytes"),
        Vec::new(),
        Vec::new(),
    );
    let harness = Harness::new(FakeOutcome::SourceRead(Ok(response)));
    let output: SourceReadOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::SourceRead,
            json!({
                "repository": {"repository_id": repository()},
                "references": [{"source_ref": wire_source_reference(4, 6, 2, 2)}],
                "encoding": "bytes_base64"
            }),
        )
        .await
        .expect("binary source maps"),
    );

    let ToolResponse::Success(output) = output else {
        panic!("expected source read success");
    };
    assert_eq!(output.data.chunks[0].content, "//4=");
    assert_eq!(output.data.chunks[0].encoding, SourceEncoding::Base64);
    assert_eq!(output.data.chunks[0].start_line, None);
    assert_eq!(output.data.chunks[0].end_line, None);
    assert!(output.data.chunks[0].source_ref.line_hint().is_none());
    let ObservedCall::SourceRead(request) = harness.only_call() else {
        panic!("expected source read request");
    };
    assert!(!request.include_line_numbers());
}

#[tokio::test]
async fn retrieval_mappers_reject_untrusted_identity_and_path_drift() {
    let mut locate = locate_response();
    locate.result.hits[0].path = "../outside.rs".to_owned();
    let locate_harness = Harness::new(FakeOutcome::CodeLocate(Ok(locate)));
    let locate_error = execute(
        &locate_harness.executor,
        VerticalTool::CodeLocate,
        json!({
            "repository": {"repository_id": repository()},
            "query": "publish"
        }),
    )
    .await
    .expect_err("root-escaping locate paths fail closed");
    assert_eq!(
        locate_error.failure(),
        Some(ToolExecutionFailure::InvalidResponse)
    );

    let mut duplicate_locate = locate_response();
    duplicate_locate
        .result
        .hits
        .push(duplicate_locate.result.hits[0].clone());
    duplicate_locate.result.matched_candidates = 2;
    let duplicate_harness = Harness::new(FakeOutcome::CodeLocate(Ok(duplicate_locate)));
    let duplicate_error = execute(
        &duplicate_harness.executor,
        VerticalTool::CodeLocate,
        json!({
            "repository": {"repository_id": repository()},
            "query": "publish",
            "max_results": 2
        }),
    )
    .await
    .expect_err("duplicate locate identities fail closed");
    assert_eq!(
        duplicate_error.failure(),
        Some(ToolExecutionFailure::InvalidResponse)
    );

    let mut explain = explain_response(source_reference(4, 12, 2, 2));
    explain.result.unresolved_symbols.clear();
    let explain_harness = Harness::new(FakeOutcome::SymbolExplain(Ok(explain)));
    let explain_error = execute(
        &explain_harness.executor,
        VerticalTool::SymbolExplain,
        json!({
            "repository": {"repository_id": repository()},
            "symbol_ids": [symbol(), missing_symbol()]
        }),
    )
    .await
    .expect_err("incomplete resolved and unresolved identity partitions fail closed");
    assert_eq!(
        explain_error.failure(),
        Some(ToolExecutionFailure::InvalidResponse)
    );

    let foreign_definition = client::SourceReference::new(
        alternate_repository(),
        generation(),
        file(),
        4..12,
        content_hash(),
        Some(2..=2),
    )
    .expect("foreign definition fixture is structurally valid");
    let foreign_explain = explain_response(foreign_definition);
    let foreign_harness = Harness::new(FakeOutcome::SymbolExplain(Ok(foreign_explain)));
    let foreign_error = execute(
        &foreign_harness.executor,
        VerticalTool::SymbolExplain,
        json!({
            "repository": {"repository_id": repository()},
            "symbol_ids": [symbol(), missing_symbol()]
        }),
    )
    .await
    .expect_err("foreign definition identities fail closed");
    assert_eq!(
        foreign_error.failure(),
        Some(ToolExecutionFailure::InvalidResponse)
    );

    let source = source_reference(4, 12, 2, 2);
    let mut source_response = source_read_response(source);
    source_response.result.total_source_bytes = 7;
    let source_harness = Harness::new(FakeOutcome::SourceRead(Ok(source_response)));
    let source_error = execute(
        &source_harness.executor,
        VerticalTool::SourceRead,
        json!({
            "repository": {"repository_id": repository()},
            "references": [{"source_ref": wire_source_reference(4, 12, 2, 2)}]
        }),
    )
    .await
    .expect_err("source byte accounting drift fails closed");
    assert_eq!(
        source_error.failure(),
        Some(ToolExecutionFailure::InvalidResponse)
    );
}

#[tokio::test]
async fn source_read_rejects_line_context_for_raw_bytes_before_the_port() {
    let harness = Harness::new(FakeOutcome::SourceRead(Err(ClientPortError::Executor)));
    let error = execute(
        &harness.executor,
        VerticalTool::SourceRead,
        json!({
            "repository": {"repository_id": repository()},
            "references": [{"source_ref": wire_source_reference(5, 10, 2, 2)}],
            "context_lines_before": 1,
            "encoding": "bytes_base64"
        }),
    )
    .await
    .expect_err("raw bytes cannot request UTF-8 line expansion");
    assert_eq!(
        error.public_error().map(PublicError::code),
        Some(ErrorCode::UnsupportedCapability)
    );
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn repository_index_unadvertised_scope_fails_schema_before_the_port() {
    let harness = Harness::new(FakeOutcome::RepositoryIndex(Err(ClientPortError::Executor)));
    let call_count = Arc::clone(&harness.call_count);
    let router = ToolRouter::new(
        harness.executor,
        rootlight_mcp_contract::ExposureProfile::Developer,
    )
    .expect("router compiles");
    let response = router
        .handle(
            operating_request(json!({
                "name": "repo.index",
                "arguments": {
                    "root": "C:/fixture",
                    "scope": {"repository": "whole"}
                }
            })),
            cancellation(),
        )
        .await;
    let HandlerResponse::Success(result) = response else {
        panic!("schema rejection is an MCP tool result");
    };
    assert_eq!(result["isError"], true);
    assert_eq!(
        result["structuredContent"]["error"]["code"],
        "INVALID_ARGUMENT"
    );
    assert_eq!(
        call_count.load(Ordering::Relaxed),
        0,
        "schema rejection must happen before indexing"
    );
}

#[tokio::test]
async fn source_read_unadvertised_file_selector_fails_schema_before_the_port() {
    let harness = Harness::new(FakeOutcome::SourceRead(Err(ClientPortError::Executor)));
    let call_count = Arc::clone(&harness.call_count);
    let router = ToolRouter::new(
        harness.executor,
        rootlight_mcp_contract::ExposureProfile::Developer,
    )
    .expect("router compiles");
    let response = router
        .handle(
            operating_request(json!({
                "name": "source.read",
                "arguments": {
                    "repository": {"repository_id": repository()},
                    "references": [{
                        "file_id": file(),
                        "start_byte": 0,
                        "end_byte": 1
                    }]
                }
            })),
            cancellation(),
        )
        .await;
    let HandlerResponse::Success(result) = response else {
        panic!("schema rejection is an MCP tool result");
    };
    assert_eq!(result["isError"], true);
    assert_eq!(
        result["structuredContent"]["error"]["code"],
        "INVALID_ARGUMENT"
    );
    assert_eq!(
        call_count.load(Ordering::Relaxed),
        0,
        "schema rejection must happen before source retrieval"
    );
}

#[tokio::test]
async fn rejects_every_currently_unsupported_valid_option_before_the_port() {
    let harness = Harness::new(FakeOutcome::RepositoryIndex(Err(ClientPortError::Executor)));
    let cases = vec![
        (
            VerticalTool::RepoStatus,
            json!({"repository": {"repository_id": repository()}, "budget": {}}),
        ),
        (
            VerticalTool::RepoStatus,
            json!({"repository": {"repository_id": repository()}, "response_profile": "standard"}),
        ),
        (
            VerticalTool::RepoList,
            json!({"response_profile": "standard"}),
        ),
        (
            VerticalTool::CodeLocate,
            json!({"repository": {"repository_id": repository()}, "query": "x", "min_confidence": 500}),
        ),
        (
            VerticalTool::CodeLocate,
            json!({"repository": {"repository_id": repository()}, "query": "x", "search_modes": ["structural"]}),
        ),
        (
            VerticalTool::CodeLocate,
            json!({"repository": {"repository_id": repository()}, "query": "x", "search_modes": ["docs"]}),
        ),
        (
            VerticalTool::CodeLocate,
            json!({"repository": {"repository_id": repository()}, "query": "x", "search_modes": ["semantic"]}),
        ),
        (
            VerticalTool::CodeLocate,
            json!({"repository": {"repository_id": repository()}, "query": "x", "search_modes": ["exact", "lexical"]}),
        ),
        (
            VerticalTool::CodeLocate,
            json!({"repository": {"repository_id": repository()}, "query": "x", "related_to": [symbol()]}),
        ),
        (
            VerticalTool::CodeLocate,
            json!({"repository": {"repository_id": repository()}, "query": "x", "min_confidence": 700}),
        ),
        (
            VerticalTool::CodeLocate,
            json!({"repository": {"repository_id": repository()}, "query": "x", "budget": {"evidence_level": "compact"}}),
        ),
    ];

    for (tool, arguments) in cases {
        let label = format!("{}:{arguments}", tool.name());
        let error = match execute(&harness.executor, tool, arguments).await {
            Ok(_) => panic!("{label} unexpectedly reached execution"),
            Err(error) => error,
        };
        let public = error
            .public_error()
            .unwrap_or_else(|| panic!("{label} did not produce a checked public error"));
        assert_eq!(public.code(), ErrorCode::UnsupportedCapability);
        assert_eq!(public.message(), UNSUPPORTED_MESSAGE);
    }
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn unsupported_fields_are_rejected_with_field_specific_actions() {
    let harness = Harness::new(FakeOutcome::RepositoryIndex(Err(ClientPortError::Executor)));
    let cases = [
        (
            VerticalTool::RepoStatus,
            json!({"repository": {"repository_id": repository()}, "budget": {}}),
            "budget",
        ),
        (
            VerticalTool::RepoList,
            json!({"response_profile": "standard"}),
            "response_profile",
        ),
    ];
    for (tool, arguments, field) in cases {
        let error = execute(&harness.executor, tool, arguments)
            .await
            .expect_err("unsupported field is rejected");
        let public = error.public_error().expect("checked public error");
        assert_eq!(public.code(), ErrorCode::UnsupportedCapability);
        assert!(
            public.next_actions().iter().any(|action| matches!(
                action,
                NextAction::CorrectField { field: named } if named.as_str() == field
            )),
            "expected a correct-field action naming {field}"
        );
    }
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn context_pack_explain_returns_a_plan_without_retrieval() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: None,
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![],
        ..repository_status_response()
    })));
    let output = execute(
        &harness.executor,
        VerticalTool::ContextPack,
        json!({"repository": {"repository_id": repository()}, "task": "fix the duplicate payment bug", "seeds": {"symbols": [symbol()]}, "token_budget": 4500, "explain": true}),
    )
    .await
    .expect("explain executes");
    let output: ContextPackOutput = decode(output);
    let ToolResponse::Success(output) = output else {
        panic!("expected explain success");
    };
    assert!(
        output.data.items.is_empty(),
        "explain performs no retrieval"
    );
    assert!(output.data.pack_id.as_str().starts_with("pack1_"));
    let explanation = output.data.explanation.expect("explain returns a plan");
    assert_eq!(explanation.operators, vec!["context_assembly".to_owned()]);
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "only the metadata status call runs, no evidence assembly"
    );
}

#[tokio::test]
async fn repo_status_explain_attaches_a_plan_to_the_metadata_read() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: None,
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![],
        ..repository_status_response()
    })));
    let output = execute(
        &harness.executor,
        VerticalTool::RepoStatus,
        json!({"repository": {"repository_id": repository()}, "explain": true}),
    )
    .await
    .expect("explain executes");
    let output: RepoStatusOutput = decode(output);
    let RepoStatusOutput::Success(output) = output else {
        panic!("expected explain success");
    };
    let explanation = output.data.explanation.expect("explain returns a plan");
    assert_eq!(explanation.operators, vec!["status_read".to_owned()]);
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "repo.status reads only metadata"
    );
}

#[tokio::test]
async fn plan_change_explain_returns_a_plan_without_retrieval() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: None,
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![],
        ..repository_status_response()
    })));
    let output = execute(
        &harness.executor,
        VerticalTool::PlanChange,
        json!({"repository": {"repository_id": repository()}, "objective": "bug_fix", "objective_text": "fix the defect", "targets": [{"symbol_id": symbol()}], "explain": true}),
    )
    .await
    .expect("explain executes");
    let output: PlanChangeOutput = decode(output);
    let ToolResponse::Success(output) = output else {
        panic!("expected explain success");
    };
    assert_eq!(
        output.data.plan.len(),
        1,
        "explain emits one marked placeholder step"
    );
    assert!(
        output.data.test_plan.is_empty(),
        "explain performs no retrieval"
    );
    let explanation = output.data.explanation.expect("explain returns a plan");
    assert_eq!(explanation.operators, vec!["change_planning".to_owned()]);
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "only the metadata status call runs, no change planning"
    );
}

#[tokio::test]
async fn history_compare_explain_returns_a_plan_without_retrieval() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: None,
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![],
        ..repository_status_response()
    })));
    let output = execute(
        &harness.executor,
        VerticalTool::HistoryCompare,
        json!({"repository": {"repository_id": repository()}, "base": parent_generation(), "head": generation(), "explain": true}),
    )
    .await
    .expect("explain executes");
    let output: HistoryCompareOutput = decode(output);
    let ToolResponse::Success(output) = output else {
        panic!("expected explain success");
    };
    assert!(
        output.data.changes.is_empty(),
        "explain performs no retrieval"
    );
    assert!(
        output.data.lineage.is_empty(),
        "explain performs no retrieval"
    );
    let explanation = output.data.explanation.expect("explain returns a plan");
    assert_eq!(
        explanation.operators,
        vec!["revision_comparison".to_owned()]
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "only the metadata status call runs, no revision comparison"
    );
}

#[tokio::test]
async fn code_dead_explain_returns_a_plan_without_retrieval() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: None,
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![],
        ..repository_status_response()
    })));
    let output = execute(
        &harness.executor,
        VerticalTool::CodeDead,
        json!({"repository": {"repository_id": repository()}, "explain": true}),
    )
    .await
    .expect("explain executes");
    let output: CodeDeadOutput = decode_current_analysis(output);
    let AnalysisToolResponse::Success(output) = output else {
        panic!("expected explain success");
    };
    assert!(
        output.data.candidates.is_empty(),
        "explain performs no retrieval"
    );
    assert_eq!(output.data.entry_points.entry_point_count, 0);
    let explanation = output.data.explanation.expect("explain returns a plan");
    assert_eq!(
        explanation.operators,
        vec!["reachability_analysis".to_owned()]
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "only the metadata status call runs, no reachability analysis"
    );
}

#[tokio::test]
async fn architecture_cycles_explain_returns_a_plan_without_retrieval() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: None,
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![],
        ..repository_status_response()
    })));
    let output = execute(
        &harness.executor,
        VerticalTool::ArchitectureCycles,
        json!({"repository": {"repository_id": repository()}, "projection": {"relations": ["calls"], "level": "symbol"}, "explain": true}),
    )
    .await
    .expect("explain executes");
    let output: ArchitectureCyclesOutput = decode_current_analysis(output);
    let AnalysisToolResponse::Success(output) = output else {
        panic!("expected explain success");
    };
    assert!(
        output.data.components.is_empty(),
        "explain performs no retrieval"
    );
    assert!(
        output.data.cycles.is_empty(),
        "explain performs no retrieval"
    );
    let explanation = output.data.explanation.expect("explain returns a plan");
    assert_eq!(explanation.operators, vec!["cycle_detection".to_owned()]);
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "only the metadata status call runs, no cycle detection"
    );
}

#[tokio::test]
async fn architecture_overview_explain_returns_a_plan_without_retrieval() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: None,
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![],
        ..repository_status_response()
    })));
    let output = execute(
        &harness.executor,
        VerticalTool::ArchitectureOverview,
        json!({"repository": {"repository_id": repository()}, "explain": true}),
    )
    .await
    .expect("explain executes");
    let output: ArchitectureOverviewOutput = decode_current_analysis(output);
    let AnalysisToolResponse::Success(output) = output else {
        panic!("expected explain success");
    };
    assert!(
        output.data.components.is_empty(),
        "explain performs no retrieval"
    );
    assert!(
        output.data.connections.is_empty(),
        "explain performs no retrieval"
    );
    let explanation = output.data.explanation.expect("explain returns a plan");
    assert_eq!(
        explanation.operators,
        vec!["architecture_mapping".to_owned()]
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "only the metadata status call runs, no architecture mapping"
    );
}

#[tokio::test]
async fn tests_select_explain_returns_a_plan_without_retrieval() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: None,
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![],
        ..repository_status_response()
    })));
    let output = execute(
        &harness.executor,
        VerticalTool::TestsSelect,
        json!({"repository": {"repository_id": repository()}, "seeds": {"symbols": [symbol()]}, "explain": true}),
    )
    .await
    .expect("explain executes");
    let output: TestsSelectOutput = decode(output);
    let ToolResponse::Success(output) = output else {
        panic!("expected explain success");
    };
    assert!(
        output.data.tests.is_empty(),
        "explain performs no retrieval"
    );
    assert!(output.data.gaps.is_empty(), "explain performs no retrieval");
    let explanation = output.data.explanation.expect("explain returns a plan");
    assert_eq!(explanation.operators, vec!["test_selection".to_owned()]);
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "only the metadata status call runs, no test selection"
    );
}

#[tokio::test]
async fn change_impact_explain_returns_a_plan_without_retrieval() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: None,
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![],
        ..repository_status_response()
    })));
    let output = execute(
        &harness.executor,
        VerticalTool::ChangeImpact,
        json!({"repository": {"repository_id": repository()}, "change": {"symbol_ids": [symbol()]}, "explain": true}),
    )
    .await
    .expect("explain executes");
    let output: ChangeImpactOutput = decode(output);
    let ToolResponse::Success(output) = output else {
        panic!("expected explain success");
    };
    assert!(
        output.data.impacted.is_empty(),
        "explain performs no retrieval"
    );
    let explanation = output.data.explanation.expect("explain returns a plan");
    assert_eq!(explanation.operators, vec!["change_analysis".to_owned()]);
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "only the metadata status call runs, no impact analysis"
    );
}

#[tokio::test]
async fn change_impact_explain_passes_router_output_validation() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: None,
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![],
        ..repository_status_response()
    })));
    let call_count = Arc::clone(&harness.call_count);
    let router = ToolRouter::new(
        harness.executor,
        rootlight_mcp_contract::ExposureProfile::Developer,
    )
    .expect("tool catalog compiles");

    let response = router
        .handle(
            operating_request(json!({
                "name": "change.impact",
                "arguments": {
                    "repository": {"repository_id": repository()},
                    "change": {"symbol_ids": [symbol()]},
                    "explain": true
                }
            })),
            cancellation(),
        )
        .await;

    let HandlerResponse::Success(result) = response else {
        panic!("explain output passes router schema validation");
    };
    assert_eq!(result["isError"], false);
    assert_eq!(
        result["structuredContent"]["data"]["resolved_changes"],
        json!([])
    );
    assert_eq!(call_count.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn flow_trace_explain_returns_a_plan_without_retrieval() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: None,
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![],
        ..repository_status_response()
    })));
    let output = execute(
        &harness.executor,
        VerticalTool::FlowTrace,
        json!({"repository": {"repository_id": repository()}, "from": {"symbol_id": symbol()}, "relations": ["calls"], "explain": true}),
    )
    .await
    .expect("explain executes");
    let output: FlowTraceOutput = decode(output);
    let ToolResponse::Success(output) = output else {
        panic!("expected explain success");
    };
    assert!(
        output.data.paths.is_empty(),
        "explain performs no retrieval"
    );
    let explanation = output.data.explanation.expect("explain returns a plan");
    assert_eq!(explanation.operators, vec!["path_traversal".to_owned()]);
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "only the metadata status call runs, no traversal"
    );
}

#[tokio::test]
async fn symbol_relationships_explain_returns_a_plan_without_retrieval() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: None,
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![],
        ..repository_status_response()
    })));
    let output = execute(
        &harness.executor,
        VerticalTool::SymbolRelationships,
        json!({"repository": {"repository_id": repository()}, "symbol_ids": [symbol()], "relations": ["calls"], "explain": true}),
    )
    .await
    .expect("explain executes");
    let output: SymbolRelationshipsOutputV1_0 = decode(output);
    let ToolResponse::Success(output) = output else {
        panic!("expected explain success");
    };
    assert!(
        output.data.groups.is_empty(),
        "explain performs no retrieval"
    );
    let explanation = output.data.explanation.expect("explain returns a plan");
    assert_eq!(
        explanation.operators,
        vec!["relationship_expansion".to_owned()]
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "only the metadata status call runs, no expansion"
    );
}

#[tokio::test]
async fn source_read_explain_returns_a_plan_without_retrieval() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: None,
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![],
        ..repository_status_response()
    })));
    let source = wire_source_reference(5, 10, 2, 2);
    let output = execute(
        &harness.executor,
        VerticalTool::SourceRead,
        json!({"repository": {"repository_id": repository()}, "references": [{"source_ref": source}], "explain": true}),
    )
    .await
    .expect("explain executes");
    let output: SourceReadOutput = decode(output);
    let ToolResponse::Success(output) = output else {
        panic!("expected explain success");
    };
    assert!(
        output.data.chunks.is_empty(),
        "explain performs no retrieval"
    );
    let explanation = output.data.explanation.expect("explain returns a plan");
    assert_eq!(
        explanation.operators,
        vec![
            "source_read".to_owned(),
            "conditional_activity_projection".to_owned()
        ]
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "only the metadata status call runs, no source read"
    );
}

#[tokio::test]
async fn symbol_explain_explain_returns_a_plan_without_retrieval() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: None,
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![],
        ..repository_status_response()
    })));
    let output = execute(
        &harness.executor,
        VerticalTool::SymbolExplain,
        json!({"repository": {"repository_id": repository()}, "symbol_ids": [symbol()], "explain": true}),
    )
    .await
    .expect("explain executes");
    let output: SymbolExplainOutput = decode(output);
    let ToolResponse::Success(output) = output else {
        panic!("expected explain success");
    };
    assert!(
        output.data.symbols.is_empty(),
        "explain performs no retrieval"
    );
    let explanation = output.data.explanation.expect("explain returns a plan");
    assert_eq!(explanation.operators, vec!["symbol_lookup".to_owned()]);
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "only the metadata status call runs, no symbol retrieval"
    );
}

#[tokio::test]
async fn code_locate_explain_returns_a_plan_without_retrieval() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: None,
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![],
        ..repository_status_response()
    })));
    let output = execute(
        &harness.executor,
        VerticalTool::CodeLocate,
        json!({"repository": {"repository_id": repository()}, "query": "publish", "explain": true}),
    )
    .await
    .expect("explain executes");
    let output: CodeLocateOutput = decode(output);
    let ToolResponse::Success(output) = output else {
        panic!("expected explain success");
    };
    assert!(
        output.data.matches.is_empty(),
        "explain performs no retrieval"
    );
    let explanation = output.data.explanation.expect("explain returns a plan");
    assert_eq!(
        explanation.operators,
        vec![
            "lexical_scan".to_owned(),
            "conditional_activity_projection".to_owned()
        ]
    );
    assert!(
        explanation.fingerprint.starts_with("plan1_"),
        "explain binds a stable plan fingerprint"
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "only the metadata status call runs, no locate retrieval"
    );
}

#[tokio::test]
async fn code_locate_explain_fingerprint_binds_the_resolved_generation() {
    let status = RepositoryStatus {
        resolved_generation: alternate_generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: Some(parent_generation()),
        structural_freshness: "superseded".to_owned(),
        semantic_freshness: "superseded".to_owned(),
        ..repository_status_response()
    };
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(status)));
    let output: CodeLocateOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::CodeLocate,
            json!({
                "repository": {"repository_id": repository()},
                "generation": alternate_generation(),
                "query": "publish",
                "explain": true
            }),
        )
        .await
        .expect("historical explain executes"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected explain success");
    };
    let actual = output
        .data
        .explanation
        .expect("explain returns a plan")
        .fingerprint;
    let plan = rootlight_agent::explain::code_locate_plan(false, u32::from(DEFAULT_LOCATE_RESULTS));
    let resolved =
        rootlight_agent::explain::finalize_plan(plan.clone(), &alternate_generation().to_string());
    let active = rootlight_agent::explain::finalize_plan(plan, &generation().to_string());

    assert_eq!(actual, resolved.fingerprint);
    assert_ne!(actual, active.fingerprint);
    assert_eq!(output.generation.generation_id, alternate_generation());
}

#[tokio::test]
async fn explain_fingerprint_is_stable_for_identical_requests() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: None,
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![],
        ..repository_status_response()
    })));
    let arguments =
        json!({"repository": {"repository_id": repository()}, "query": "publish", "explain": true});
    let first: CodeLocateOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::CodeLocate,
            arguments.clone(),
        )
        .await
        .expect("explain executes"),
    );
    let second: CodeLocateOutput = decode(
        execute(&harness.executor, VerticalTool::CodeLocate, arguments)
            .await
            .expect("explain executes again"),
    );
    let ToolResponse::Success(first) = first else {
        panic!("expected explain success");
    };
    let ToolResponse::Success(second) = second else {
        panic!("expected explain success");
    };
    let first_fingerprint = first
        .data
        .explanation
        .expect("explain returns a plan")
        .fingerprint;
    let second_fingerprint = second
        .data
        .explanation
        .expect("explain returns a plan")
        .fingerprint;
    assert!(first_fingerprint.starts_with("plan1_"));
    assert_eq!(
        first_fingerprint, second_fingerprint,
        "identical normalized requests on a pinned generation yield one fingerprint"
    );
}

#[tokio::test]
async fn repo_list_explain_returns_a_plan_without_retrieval() {
    let entries = vec![RepositoryListEntry {
        repository_id: repository(),
        active_generation: generation(),
        languages: vec!["rust".to_owned()],
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
    }];
    let snapshot = *fixture_catalog_snapshot(&entries).as_bytes();
    let harness = Harness::new(FakeOutcome::RepositoryList(Ok(RepositoryList {
        repositories: entries,
    })));
    let output: RepoListOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoList,
            json!({"max_results": 10, "explain": true}),
        )
        .await
        .expect("explain executes"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected explain success");
    };
    assert!(
        output.data.repositories.is_empty(),
        "explain performs no retrieval"
    );
    assert_eq!(output.data.total_count, 1);
    let explanation = output.data.explanation.expect("explain returns a plan");
    assert_eq!(
        explanation.operators,
        vec![
            "catalog_snapshot".to_owned(),
            "catalog_sort".to_owned(),
            "page_window".to_owned()
        ]
    );
    let plan_context =
        rootlight_agent::explain::RepoListPlanContext::new(10, false, [], ResponseProfile::Compact)
            .expect("test plan context is valid");
    let plan = rootlight_agent::explain::repo_list_plan(&plan_context);
    let full_fingerprint = repo_list_plan_fingerprint(&plan, &snapshot);
    let expected = blake3::Hash::from_bytes(full_fingerprint).to_hex();
    assert_eq!(
        explanation.fingerprint,
        format!("plan1_{}", &expected[..32]),
        "the public explanation and cursor context use one physical plan"
    );
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "only the metadata catalog call runs"
    );
}

#[tokio::test]
async fn repo_list_explain_empty_catalog_uses_one_bounded_catalog_call() {
    let harness = Harness::new(FakeOutcome::RepositoryList(Ok(RepositoryList {
        repositories: Vec::new(),
    })));
    let output: RepoListOutput = decode(
        execute(
            &harness.executor,
            VerticalTool::RepoList,
            json!({
                "query": "Straße",
                "states": [],
                "max_results": 200,
                "explain": true
            }),
        )
        .await
        .expect("empty catalog explain succeeds"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected explain success");
    };
    assert!(output.data.repositories.is_empty());
    assert_eq!(output.data.total_count, 0);
    assert!(!output.truncated);
    assert!(output.next_cursor.0.is_none());
    assert_eq!(output.usage.rows, 0);
    assert!(output.data.explanation.is_some());
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 1);
    let ObservedCall::RepositoryList(request) = harness.only_call() else {
        panic!("explain performs only the catalog metadata call");
    };
    assert_eq!(request.page_size(), 200);
    assert_eq!(request.normalized_query(), Some("strasse"));
    assert_eq!(request.states(), Some(&[] as &[RepositoryCatalogState]));
}

#[tokio::test]
async fn query_batch_explain_returns_a_plan_without_retrieval() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
        repository_id: repository(),
        resolved_generation: alternate_generation(),
        active_generation: generation(),
        parent_generation: None,
        active_parent_generation: None,
        structural_freshness: "current".to_owned(),
        semantic_freshness: "current".to_owned(),
        state: "ready".to_owned(),
        coverage: vec![],
        ..repository_status_response()
    })));
    let output = execute(
        &harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": repository()},
            "generation": alternate_generation(),
            "operations": [
                {"id": "find_a", "tool": "code.locate", "arguments": {"query": "publish", "max_results": 5}},
                {"id": "find_b", "tool": "code.locate", "arguments": {"query": "stage", "max_results": 5}}
            ],
            "explain": true
        }),
    )
    .await
    .expect("explain executes");
    let output: QueryBatchOutput = decode(output);
    let ToolResponse::Success(output) = output else {
        panic!("expected explain success");
    };
    assert_eq!(output.data.batch_status, BatchStatus::Planned);
    assert_eq!(output.data.generation_id, alternate_generation());
    assert_eq!(output.generation.generation_id, alternate_generation());
    assert_eq!(output.data.operation_results.len(), 2);
    assert!(
        output
            .data
            .operation_results
            .iter()
            .all(|result| result.status == BatchOperationStatus::NotRun),
        "explain runs no batch operation"
    );
    let explanation = output.data.explanation.expect("explain returns a plan");
    assert_eq!(explanation.operators, vec!["batch_dispatch".to_owned()]);
    assert_eq!(
        harness.call_count.load(Ordering::Relaxed),
        1,
        "only the metadata status call runs, no batch dispatch"
    );
}

async fn batch_explain_fingerprint(harness: &Harness, arguments: Value) -> String {
    let output: QueryBatchOutput = decode(
        execute(&harness.executor, VerticalTool::QueryBatch, arguments)
            .await
            .expect("batch explain succeeds"),
    );
    let ToolResponse::Success(output) = output else {
        panic!("expected batch explain success");
    };
    output
        .data
        .explanation
        .expect("batch explain returns a physical plan")
        .fingerprint
}

#[tokio::test]
async fn query_batch_identity_fingerprint_binds_and_normalizes_equivalent_json() {
    let base = Harness::new(FakeOutcome::RepositoryStatus(Ok(
        repository_status_response(),
    )));
    let first = batch_explain_fingerprint(
        &base,
        json!({
            "repository": {"repository_id": repository()},
            "operations": [{
                "id": "find",
                "tool": "code.locate",
                "arguments": {"query": "publish", "max_results": 20}
            }],
            "explain": true
        }),
    )
    .await;
    let equivalent = batch_explain_fingerprint(
        &base,
        json!({
            "explain": true,
            "generation": "active",
            "failure_policy": "continue_independent",
            "response_profile": "compact",
            "budget": {"max_tokens": 3000, "timeout_ms": 30000},
            "operations": [{
                "arguments": {"max_results": 20, "query": "publish"},
                "tool": "code.locate",
                "id": "find"
            }],
            "repository": {"repository_id": repository()}
        }),
    )
    .await;

    let mut other_repository_status = repository_status_response();
    other_repository_status.repository_id = alternate_repository();
    let other_repository = Harness::new(FakeOutcome::RepositoryStatus(Ok(other_repository_status)));
    let other_repository_fingerprint = batch_explain_fingerprint(
        &other_repository,
        json!({
            "repository": {"repository_id": alternate_repository()},
            "operations": [{
                "id": "find",
                "tool": "code.locate",
                "arguments": {"query": "publish", "max_results": 20}
            }],
            "explain": true
        }),
    )
    .await;

    let mut other_generation_status = repository_status_response();
    other_generation_status.resolved_generation = alternate_generation();
    other_generation_status.active_generation = alternate_generation();
    let other_generation = Harness::new(FakeOutcome::RepositoryStatus(Ok(other_generation_status)));
    let other_generation_fingerprint = batch_explain_fingerprint(
        &other_generation,
        json!({
            "repository": {"repository_id": repository()},
            "generation": alternate_generation(),
            "operations": [{
                "id": "find",
                "tool": "code.locate",
                "arguments": {"query": "publish", "max_results": 20}
            }],
            "explain": true
        }),
    )
    .await;

    assert!(first.starts_with("plan1_"));
    assert_eq!(
        first, equivalent,
        "field ordering and an explicit active default are canonicalized"
    );
    assert_ne!(first, other_repository_fingerprint);
    assert_ne!(first, other_generation_fingerprint);
}

#[tokio::test]
async fn query_batch_fingerprint_binds_arguments_dependencies_and_typed_bindings() {
    let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(
        repository_status_response(),
    )));
    let arguments = |query: &str, index: u16| {
        json!({
            "repository": {"repository_id": repository()},
            "operations": [
                {"id": "find", "tool": "code.locate", "arguments": {"query": query}},
                {"id": "plan", "tool": "plan.change", "depends_on": ["find"], "arguments": {
                    "objective": "bug_fix",
                    "objective_text": "fix the defect",
                    "targets": [{
                        "symbol_id": {"$from": "find", "source": "symbol_id", "index": index}
                    }]
                }}
            ],
            "explain": true
        })
    };
    let base = batch_explain_fingerprint(&harness, arguments("publish", 0)).await;
    let other_argument = batch_explain_fingerprint(&harness, arguments("stage", 0)).await;
    let other_binding = batch_explain_fingerprint(&harness, arguments("publish", 1)).await;

    assert_ne!(base, other_argument);
    assert_ne!(base, other_binding);
}

#[tokio::test]
async fn explain_plan_is_invariant_across_index_states() {
    // The source-free plan and fingerprint depend only on the normalized
    // request and pinned generation, never on repository index state, so one
    // request yields a single fingerprint across the empty, partial, stale,
    // fresh, small, large, and unsupported capability states.
    let complete = RepositoryCoverageEntry {
        language: "rust".to_owned(),
        tier: "tier_a".to_owned(),
        status: "complete".to_owned(),
        discovered_files: 3,
        indexed_files: 3,
    };
    let large = RepositoryCoverageEntry {
        language: "rust".to_owned(),
        tier: "tier_a".to_owned(),
        status: "complete".to_owned(),
        discovered_files: 5000,
        indexed_files: 5000,
    };
    let states: [(&str, &str, &str, Vec<RepositoryCoverageEntry>); 7] = [
        ("empty", "current", "current", vec![]),
        ("ready", "current", "current", vec![complete.clone()]),
        ("ready", "stale", "stale", vec![complete.clone()]),
        ("ready", "current", "current", vec![complete.clone()]),
        ("ready", "current", "current", vec![complete]),
        ("ready", "current", "current", vec![large]),
        ("degraded", "stale", "current", vec![]),
    ];
    let mut fingerprints = Vec::new();
    for (state, structural, semantic, coverage) in states {
        let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(RepositoryStatus {
            repository_id: repository(),
            resolved_generation: generation(),
            active_generation: generation(),
            parent_generation: None,
            active_parent_generation: None,
            structural_freshness: structural.to_owned(),
            semantic_freshness: semantic.to_owned(),
            state: state.to_owned(),
            coverage,
            ..repository_status_response()
        })));
        let output: CodeLocateOutput = decode(
            execute(
                &harness.executor,
                VerticalTool::CodeLocate,
                json!({"repository": {"repository_id": repository()}, "query": "publish", "explain": true}),
            )
            .await
            .expect("explain executes"),
        );
        let ToolResponse::Success(output) = output else {
            panic!("expected explain success");
        };
        fingerprints.push(
            output
                .data
                .explanation
                .expect("explain returns a plan")
                .fingerprint,
        );
    }
    let first = fingerprints[0].clone();
    assert!(first.starts_with("plan1_"));
    for fingerprint in &fingerprints[1..] {
        assert_eq!(
            fingerprint, &first,
            "plan fingerprint is invariant across index states"
        );
    }
}

#[tokio::test]
async fn executor_rejects_semantically_invalid_arguments_before_the_port() {
    let harness = Harness::new(FakeOutcome::RepositoryIndex(Err(ClientPortError::Executor)));

    for (tool, arguments) in schema_valid_invalid_inputs() {
        let error = execute(&harness.executor, tool, arguments)
            .await
            .expect_err("semantically invalid arguments are rejected");
        let public = error
            .public_error()
            .expect("caller-controlled invalid input is a checked public error");
        assert_eq!(public.code(), ErrorCode::InvalidArgument);
        assert_eq!(public.message(), INVALID_ARGUMENT_MESSAGE);
    }
    assert_eq!(harness.call_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn router_returns_invalid_argument_for_semantically_invalid_inputs() {
    let harness = Harness::new(FakeOutcome::RepositoryIndex(Err(ClientPortError::Executor)));
    let call_count = Arc::clone(&harness.call_count);
    let router = ToolRouter::new(
        harness.executor,
        rootlight_mcp_contract::ExposureProfile::Developer,
    )
    .expect("router compiles");

    for (tool, arguments) in schema_valid_invalid_inputs() {
        let response = router
            .handle(
                operating_request(json!({
                    "name": tool.name(),
                    "arguments": arguments
                })),
                cancellation(),
            )
            .await;
        let HandlerResponse::Success(result) = response else {
            panic!("invalid arguments are an MCP tool result");
        };
        assert_eq!(result["isError"], true);
        assert_eq!(
            result["structuredContent"]["error"]["code"],
            "INVALID_ARGUMENT"
        );
    }
    assert_eq!(call_count.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn router_keeps_public_failures_typed_and_internal_failures_static() {
    let not_found = PublicError::builder(ErrorCode::NotFound, "requested entity was not found")
        .build()
        .expect("test public error is valid");
    let public_router = ToolRouter::new(
        Harness::new(FakeOutcome::RepositoryIndex(Err(ClientPortError::Public(
            Box::new(not_found),
        ))))
        .executor,
        rootlight_mcp_contract::ExposureProfile::Developer,
    )
    .expect("router compiles");
    let public_response = public_router
        .handle(
            operating_request(json!({
                "name": "repo.index",
                "arguments": {"root": "C:/fixture"}
            })),
            cancellation(),
        )
        .await;
    let HandlerResponse::Success(result) = public_response else {
        panic!("domain failure is an MCP tool result");
    };
    assert_eq!(result["isError"], true);
    assert_eq!(result["structuredContent"]["error"]["code"], "NOT_FOUND");

    for (error, expected_message) in [
        (ClientPortError::Transport, "tool transport failed"),
        (
            ClientPortError::InvalidResponse,
            "tool response mapping failed",
        ),
        (ClientPortError::Executor, "tool executor failed"),
    ] {
        let router = ToolRouter::new(
            Harness::new(FakeOutcome::RepositoryIndex(Err(error))).executor,
            rootlight_mcp_contract::ExposureProfile::Developer,
        )
        .expect("router compiles");
        let response = router
            .handle(
                operating_request(json!({
                    "name": "repo.index",
                    "arguments": {"root": "C:/fixture"}
                })),
                cancellation(),
            )
            .await;
        let HandlerResponse::Error { code, message } = response else {
            panic!("internal port failure is a protocol error");
        };
        assert_eq!(code, -32_603);
        assert_eq!(message, expected_message);
    }
}

#[tokio::test]
async fn cancellation_drops_a_pending_client_port_future() {
    let started = Arc::new(Notify::new());
    let dropped = Arc::new(AtomicBool::new(false));
    let router = ToolRouter::new(
        Harness::new(FakeOutcome::PendingRepositoryIndex {
            started: Arc::clone(&started),
            dropped: Arc::clone(&dropped),
        })
        .executor,
        rootlight_mcp_contract::ExposureProfile::Developer,
    )
    .expect("router compiles");
    let (sender, receiver) = watch::channel(false);
    let task = tokio::spawn(async move {
        router
            .handle(
                operating_request(json!({
                    "name": "repo.index",
                    "arguments": {"root": "C:/fixture"}
                })),
                RequestCancellation { receiver },
            )
            .await
    });

    tokio::time::timeout(std::time::Duration::from_secs(1), started.notified())
        .await
        .expect("port future starts");
    sender.send(true).expect("request remains in flight");
    let response = tokio::time::timeout(std::time::Duration::from_secs(1), task)
        .await
        .expect("cancelled request completes")
        .expect("request task does not panic");

    assert!(matches!(response, HandlerResponse::Cancelled));
    assert!(dropped.load(Ordering::SeqCst));
}

#[tokio::test]
async fn closed_unknown_entity_kind_is_an_internal_mapping_failure() {
    let mut response = locate_response();
    response.result.hits[0].kind = "repository".to_owned();
    let harness = Harness::new(FakeOutcome::CodeLocate(Ok(response)));
    let error = execute(
        &harness.executor,
        VerticalTool::CodeLocate,
        json!({
            "repository": {"repository_id": repository()},
            "query": "publish"
        }),
    )
    .await
    .expect_err("unsupported daemon entity kind is rejected");
    assert_eq!(error.failure(), Some(ToolExecutionFailure::InvalidResponse));
    assert!(error.public_error().is_none());
}

#[test]
fn unix_millis_mapping_is_stable_at_calendar_boundaries() {
    assert_eq!(
        format_unix_millis(0).expect("epoch maps"),
        "1970-01-01T00:00:00Z"
    );
    assert_eq!(
        format_unix_millis(86_400_000).expect("next day maps"),
        "1970-01-02T00:00:00Z"
    );
    assert_eq!(
        format_unix_millis(1_704_067_199_999).expect("leap boundary maps"),
        "2023-12-31T23:59:59.999Z"
    );
}

fn operating_request(params: Value) -> OperatingRequest {
    OperatingRequest {
        id: RequestId::Number(serde_json::Number::from(1)),
        method: "tools/call".to_owned(),
        params: Some(params),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum AcceptedFieldOracle {
    NormalizedDelta,
    BudgetRuntime,
    StructuredVariant,
    StructuredQueryAst,
    DefaultEquivalent,
    ExplainPlan,
    OutputSelection,
    ContextRuntime,
    BatchRuntime,
    LocalTimeout,
    FixedDiscriminator,
    CursorContinuation,
    SourceFindRuntime,
    SourceOccurrencesRuntime,
    SourceEditorConfigRuntime,
}

#[derive(Debug)]
struct AcceptedFieldEvidence {
    tool: VerticalTool,
    fields: &'static [&'static str],
    excluded_descendants: &'static [&'static str],
    oracle: AcceptedFieldOracle,
}

fn accepted_field_evidence() -> Vec<AcceptedFieldEvidence> {
    let mut evidence = Vec::new();
    macro_rules! group {
        ($tool:ident, $oracle:ident, [$($field:literal),+ $(,)?]) => {{
            evidence.push(AcceptedFieldEvidence {
                tool: VerticalTool::$tool,
                fields: &[$($field),+],
                excluded_descendants: &[],
                oracle: AcceptedFieldOracle::$oracle,
            });
        }};
    }
    macro_rules! group_excluding {
        ($tool:ident, $oracle:ident, [$($field:literal),+ $(,)?], [$($excluded:literal),+ $(,)?]) => {{
            evidence.push(AcceptedFieldEvidence {
                tool: VerticalTool::$tool,
                fields: &[$($field),+],
                excluded_descendants: &[$($excluded),+],
                oracle: AcceptedFieldOracle::$oracle,
            });
        }};
    }

    group!(RepoIndex, NormalizedDelta, ["mode", "root", "wait_ms"]);
    group!(RepoIndex, DefaultEquivalent, ["detached"]);
    group!(RepoStatus, NormalizedDelta, ["generation", "repository"]);
    group!(RepoStatus, ExplainPlan, ["explain"]);
    group!(
        RepoStatus,
        DefaultEquivalent,
        [
            "coverage_detail",
            "include_operations",
            "require_freshness",
            "response_profile"
        ]
    );
    group!(
        RepoList,
        OutputSelection,
        ["cursor", "max_results", "query", "states"]
    );
    group!(RepoList, ExplainPlan, ["explain"]);
    group!(RepoList, DefaultEquivalent, ["response_profile"]);
    group!(
        OperationStatus,
        NormalizedDelta,
        ["action", "after_revision", "operation_id", "wait_ms"]
    );
    group!(
        CodeLocate,
        NormalizedDelta,
        [
            "generation",
            "kinds",
            "languages",
            "max_results",
            "query",
            "repository",
            "scope",
            "search_modes"
        ]
    );
    group!(CodeLocate, BudgetRuntime, ["budget"]);
    group!(CodeLocate, ExplainPlan, ["explain"]);
    group!(CodeLocate, DefaultEquivalent, ["response_profile"]);
    group!(CodeLocate, CursorContinuation, ["cursor"]);
    group!(
        SymbolExplain,
        NormalizedDelta,
        [
            "generation",
            "include_provenance",
            "relation_sample_limit",
            "repository",
            "sections",
            "source_preview_lines",
            "symbol_ids"
        ]
    );
    group!(SymbolExplain, ExplainPlan, ["explain"]);
    group!(SymbolExplain, DefaultEquivalent, ["response_profile"]);
    group!(SymbolExplain, BudgetRuntime, ["budget"]);
    group!(
        SymbolRelationships,
        NormalizedDelta,
        [
            "direction",
            "generation",
            "max_results",
            "min_confidence",
            "relations",
            "repository",
            "symbol_ids"
        ]
    );
    group!(SymbolRelationships, ExplainPlan, ["explain"]);
    group!(SymbolRelationships, BudgetRuntime, ["budget"]);
    group!(
        SymbolRelationships,
        DefaultEquivalent,
        ["include_candidates", "response_profile"]
    );
    group!(SymbolRelationships, CursorContinuation, ["cursor"]);
    group!(
        FlowTrace,
        NormalizedDelta,
        [
            "direction",
            "from",
            "generation",
            "max_depth",
            "max_paths",
            "min_confidence",
            "relations",
            "repository",
            "to"
        ]
    );
    group!(FlowTrace, ExplainPlan, ["explain"]);
    group!(FlowTrace, BudgetRuntime, ["budget"]);
    group!(
        FlowTrace,
        DefaultEquivalent,
        ["cross_repository", "response_profile"]
    );
    group_excluding!(
        ChangeImpact,
        NormalizedDelta,
        [
            "change",
            "generation",
            "include_history",
            "include_tests",
            "max_depth",
            "min_confidence",
            "relation_policy",
            "repository",
            "scope"
        ],
        ["change.paths"]
    );
    group!(ChangeImpact, StructuredVariant, ["change.paths"]);
    group!(ChangeImpact, ExplainPlan, ["explain"]);
    group!(ChangeImpact, BudgetRuntime, ["budget"]);
    group!(ChangeImpact, DefaultEquivalent, ["profile"]);
    group!(
        TestsSelect,
        NormalizedDelta,
        [
            "generation",
            "execution_budget",
            "frameworks",
            "include_commands",
            "max_tests",
            "repository",
            "seeds",
            "test_kinds"
        ]
    );
    group!(TestsSelect, ExplainPlan, ["explain"]);
    group!(TestsSelect, DefaultEquivalent, ["profile"]);
    group!(TestsSelect, BudgetRuntime, ["budget"]);
    group!(
        ArchitectureOverview,
        NormalizedDelta,
        [
            "detail",
            "generation",
            "include_edges",
            "max_components",
            "min_confidence",
            "repository",
            "scope",
            "views"
        ]
    );
    group!(ArchitectureOverview, ExplainPlan, ["explain"]);
    group!(ArchitectureOverview, BudgetRuntime, ["budget"]);
    group!(
        ArchitectureOverview,
        DefaultEquivalent,
        ["response_profile"]
    );
    group!(
        ArchitectureCycles,
        NormalizedDelta,
        [
            "generation",
            "include_self_cycles",
            "max_cycles",
            "min_size",
            "rank_by",
            "repository",
            "scope"
        ]
    );
    group!(ArchitectureCycles, NormalizedDelta, ["projection"]);
    group!(ArchitectureCycles, ExplainPlan, ["explain"]);
    group!(ArchitectureCycles, DefaultEquivalent, ["response_profile"]);
    group!(ArchitectureCycles, BudgetRuntime, ["budget"]);
    group!(
        CodeDead,
        NormalizedDelta,
        [
            "generation",
            "include_exported",
            "include_tests",
            "max_candidates",
            "min_confidence",
            "repository",
            "scope"
        ]
    );
    group!(CodeDead, ExplainPlan, ["explain"]);
    group!(
        CodeDead,
        DefaultEquivalent,
        ["entry_point_policy", "response_profile"]
    );
    group!(CodeDead, BudgetRuntime, ["budget"]);
    group!(
        HistoryCompare,
        NormalizedDelta,
        [
            "base",
            "change_kinds",
            "head",
            "max_results",
            "repository",
            "scope"
        ]
    );
    group!(HistoryCompare, ExplainPlan, ["explain"]);
    group!(HistoryCompare, BudgetRuntime, ["budget"]);
    group!(
        HistoryCompare,
        DefaultEquivalent,
        ["include_unchanged_context", "profile"]
    );
    group_excluding!(
        PlanChange,
        NormalizedDelta,
        [
            "change_context",
            "constraints",
            "generation",
            "max_steps",
            "objective",
            "objective_text",
            "repository",
            "targets"
        ],
        ["targets[].file_id"]
    );
    group!(PlanChange, StructuredVariant, ["targets[].file_id"]);
    group!(PlanChange, ExplainPlan, ["explain"]);
    group!(PlanChange, DefaultEquivalent, ["profile"]);
    group!(PlanChange, BudgetRuntime, ["budget"]);
    group!(
        ContextPack,
        ContextRuntime,
        [
            "diversity",
            "generation",
            "min_confidence",
            "repository",
            "response_profile",
            "sections",
            "seeds",
            "source_policy",
            "task",
            "token_budget"
        ]
    );
    group!(ContextPack, CursorContinuation, ["continuation"]);
    group!(ContextPack, ExplainPlan, ["explain"]);
    group_excluding!(
        SourceRead,
        NormalizedDelta,
        [
            "context_lines_after",
            "context_lines_before",
            "generation",
            "references",
            "repository"
        ],
        ["references[].symbol_id"]
    );
    group!(SourceRead, StructuredVariant, ["references[].symbol_id"]);
    group!(SourceRead, BudgetRuntime, ["budget", "max_source_bytes"]);
    group!(SourceRead, ExplainPlan, ["explain"]);
    group!(
        SourceRead,
        DefaultEquivalent,
        [
            "encoding",
            "include_line_numbers",
            "merge_overlaps",
            "response_profile"
        ]
    );
    group!(
        QueryAdvanced,
        NormalizedDelta,
        [
            "cost_limit",
            "explain",
            "generation",
            "max_depth",
            "max_results",
            "repository"
        ]
    );
    group!(QueryAdvanced, StructuredQueryAst, ["query", "parameters"]);
    group!(QueryAdvanced, CursorContinuation, ["cursor"]);
    group_excluding!(
        QueryBatch,
        BatchRuntime,
        ["budget", "failure_policy", "operations", "repository"],
        ["operations[].local_budget.timeout_ms"]
    );
    group!(
        QueryBatch,
        LocalTimeout,
        ["operations[].local_budget.timeout_ms"]
    );
    group!(QueryBatch, ExplainPlan, ["explain"]);
    group!(
        QueryBatch,
        DefaultEquivalent,
        ["generation", "response_profile"]
    );
    group!(
        SourceFind,
        SourceFindRuntime,
        [
            "repository",
            "generation",
            "file_id",
            "literal",
            "maximum_scan_bytes",
            "maximum_matches",
            "cursor",
            "budget",
            "response_profile"
        ]
    );
    group!(
        CodeOccurrences,
        SourceOccurrencesRuntime,
        ["source", "roles", "budget"]
    );
    group!(
        SourceEditorConfig,
        SourceEditorConfigRuntime,
        ["source", "budget"]
    );
    evidence
}

#[test]
fn accepted_schema_paths_have_effect_evidence() {
    use rootlight_mcp_contract::capability::{CapabilityStatus, capability_for};

    let is_accepted = |status| {
        matches!(
            status,
            CapabilityStatus::Implemented | CapabilityStatus::FallbackLimited
        )
    };
    let groups = accepted_field_evidence();
    let mut registered = Vec::new();
    for group in &groups {
        registered.extend(group.fields.iter().map(|field| (group.tool.name(), *field)));
    }
    registered.sort_unstable();
    let duplicate = registered.windows(2).find(|pair| {
        let [(left_tool, left_field), (right_tool, right_field)] = pair else {
            return false;
        };
        left_tool == right_tool && left_field == right_field
    });
    assert!(
        duplicate.is_none(),
        "duplicate field evidence: {duplicate:?}"
    );

    let mut accepted = Vec::new();
    for (tool, catalog_tool) in VerticalTool::ALL.into_iter().zip(McpTool::ALL) {
        let schema: Value =
            serde_json::from_str(tool.input_schema_json()).expect("built-in schema is valid");
        let capability = capability_for(catalog_tool);
        accepted.extend(
            generated_schema_paths(&schema)
                .into_iter()
                .filter_map(|path| {
                    let path_accepted = is_accepted(capability.disposition(&path, None).status)
                        || capability.rules.iter().any(|rule| {
                            rule.path == path && rule.value.is_some() && is_accepted(rule.status)
                        });
                    path_accepted.then_some((tool.name(), path))
                }),
        );
    }
    accepted.sort_unstable();
    let source_find_paths: Vec<_> = accepted
        .iter()
        .filter(|(tool, _)| *tool == "source.find")
        .map(|(_, path)| path.as_str())
        .collect();
    assert_eq!(
        source_find_paths,
        [
            "budget",
            "budget.max_results",
            "budget.max_tokens",
            "budget.timeout_ms",
            "cursor",
            "file_id",
            "generation",
            "literal",
            "maximum_matches",
            "maximum_scan_bytes",
            "repository",
            "repository.repository_id",
            "response_profile"
        ]
    );
    let accepted_snapshot = accepted
        .iter()
        .filter(|(tool, _)| {
            !matches!(
                *tool,
                "source.find" | "code.occurrences" | "source.editorconfig"
            )
        })
        .map(|(tool, path)| format!("{tool}:{path}"))
        .collect::<Vec<_>>()
        .join("\n");
    let accepted_digest = blake3::hash(accepted_snapshot.as_bytes()).to_hex();
    assert_eq!(
        accepted_digest.as_str(),
        "e8556286f567cb03de08585f16ed42d25026dda421f27c451690db94cf20e70d",
        "accepted path universe changed"
    );
    let categorized: Vec<_> = accepted
        .iter()
        .map(|(tool, path)| {
            let matches: Vec<_> = groups
                .iter()
                .filter(|group| {
                    group.tool.name() == *tool
                        && group
                            .fields
                            .iter()
                            .any(|ancestor| capability_path_is_within(path, ancestor))
                        && !group
                            .excluded_descendants
                            .iter()
                            .any(|excluded| capability_path_is_within(path, excluded))
                })
                .collect();
            assert_eq!(
                matches.len(),
                1,
                "{tool}:{path} must have exactly one explicit oracle ancestor, found {matches:?}"
            );
            (*tool, path.as_str(), matches[0].oracle)
        })
        .collect();

    let counts = [
        AcceptedFieldOracle::NormalizedDelta,
        AcceptedFieldOracle::BudgetRuntime,
        AcceptedFieldOracle::StructuredVariant,
        AcceptedFieldOracle::StructuredQueryAst,
        AcceptedFieldOracle::DefaultEquivalent,
        AcceptedFieldOracle::ExplainPlan,
        AcceptedFieldOracle::OutputSelection,
        AcceptedFieldOracle::ContextRuntime,
        AcceptedFieldOracle::BatchRuntime,
        AcceptedFieldOracle::LocalTimeout,
        AcceptedFieldOracle::FixedDiscriminator,
        AcceptedFieldOracle::CursorContinuation,
        AcceptedFieldOracle::SourceFindRuntime,
        AcceptedFieldOracle::SourceOccurrencesRuntime,
        AcceptedFieldOracle::SourceEditorConfigRuntime,
    ]
    .map(|oracle| {
        categorized
            .iter()
            .filter(|(_, _, registered_oracle)| *registered_oracle == oracle)
            .count()
    });
    println!(
        "accepted_paths={} normalized_delta={} budget_runtime={} structured_variant={} structured_query_ast={} default_equivalent={} explain_plan={} output_selection={} context_runtime={} batch_runtime={} local_timeout={} fixed_discriminator={} cursor_continuation={} source_find_runtime={} source_occurrences_runtime={} source_editorconfig_runtime={}",
        categorized.len(),
        counts[0],
        counts[1],
        counts[2],
        counts[3],
        counts[4],
        counts[5],
        counts[6],
        counts[7],
        counts[8],
        counts[9],
        counts[10],
        counts[11],
        counts[12],
        counts[13],
        counts[14],
    );
    assert_eq!(
        counts,
        [221, 105, 4, 69, 29, 16, 5, 23, 25, 1, 0, 4, 13, 21, 19]
    );
    assert_eq!(categorized.len(), 555);
    let occurrence_paths: Vec<_> = categorized
        .iter()
        .filter(|(tool, _, _)| *tool == "code.occurrences")
        .map(|(_, path, oracle)| {
            assert_eq!(*oracle, AcceptedFieldOracle::SourceOccurrencesRuntime);
            *path
        })
        .collect();
    assert_eq!(
        occurrence_paths,
        [
            "budget",
            "budget.max_depth",
            "budget.max_paths",
            "budget.max_results",
            "budget.max_source_bytes",
            "budget.max_tokens",
            "budget.max_traversal_facts",
            "budget.timeout_ms",
            "roles",
            "roles[]",
            "source",
            "source.content_hash",
            "source.generation",
            "source.line_hint",
            "source.line_hint.end_line",
            "source.line_hint.start_line",
            "source.repository",
            "source.span",
            "source.span.end_byte",
            "source.span.file",
            "source.span.start_byte",
        ]
    );
    let editorconfig_paths: Vec<_> = categorized
        .iter()
        .filter(|(tool, _, _)| *tool == "source.editorconfig")
        .map(|(_, path, oracle)| {
            assert_eq!(*oracle, AcceptedFieldOracle::SourceEditorConfigRuntime);
            *path
        })
        .collect();
    assert_eq!(
        editorconfig_paths,
        [
            "budget",
            "budget.max_depth",
            "budget.max_paths",
            "budget.max_results",
            "budget.max_source_bytes",
            "budget.max_tokens",
            "budget.max_traversal_facts",
            "budget.timeout_ms",
            "source",
            "source.content_hash",
            "source.generation",
            "source.line_hint",
            "source.line_hint.end_line",
            "source.line_hint.start_line",
            "source.repository",
            "source.span",
            "source.span.end_byte",
            "source.span.file",
            "source.span.start_byte",
        ]
    );
}

fn capability_path_is_within(path: &str, ancestor: &str) -> bool {
    path == ancestor
        || path
            .strip_prefix(ancestor)
            .is_some_and(|suffix| suffix.starts_with('.') || suffix.starts_with("[]"))
}

fn generated_schema_paths(schema: &Value) -> Vec<String> {
    fn visit(
        node: &Value,
        path: &str,
        definitions: &Map<String, Value>,
        active_references: &mut std::collections::BTreeSet<String>,
        paths: &mut std::collections::BTreeSet<String>,
    ) {
        if !path.is_empty() {
            paths.insert(path.to_owned());
        }
        if let Some(reference) = node.get("$ref").and_then(Value::as_str) {
            if active_references.insert(reference.to_owned()) {
                let name = reference
                    .strip_prefix("#/$defs/")
                    .expect("built-in schemas use local definitions")
                    .replace("~1", "/")
                    .replace("~0", "~");
                let resolved = definitions
                    .get(&name)
                    .unwrap_or_else(|| panic!("schema definition {name} exists"));
                visit(resolved, path, definitions, active_references, paths);
                active_references.remove(reference);
            }
            return;
        }
        for keyword in ["allOf", "anyOf", "oneOf"] {
            if let Some(branches) = node.get(keyword).and_then(Value::as_array) {
                for branch in branches {
                    visit(branch, path, definitions, active_references, paths);
                }
            }
        }
        if let Some(properties) = node.get("properties").and_then(Value::as_object) {
            for (name, property) in properties {
                let child_path = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}.{name}")
                };
                visit(property, &child_path, definitions, active_references, paths);
            }
        }
        if let Some(items) = node.get("items") {
            visit(
                items,
                &format!("{path}[]"),
                definitions,
                active_references,
                paths,
            );
        }
    }

    let definitions = schema["$defs"]
        .as_object()
        .expect("tool input schema has definitions");
    let mut paths = std::collections::BTreeSet::new();
    visit(
        schema,
        "",
        definitions,
        &mut std::collections::BTreeSet::new(),
        &mut paths,
    );
    paths.into_iter().collect()
}

#[derive(Debug)]
struct NormalizedDeltaCase {
    tool: VerticalTool,
    field: &'static str,
    first: Value,
    second: Value,
    optional: bool,
}

fn alternate_repository() -> RepositoryId {
    RepositoryId::from_bytes([9; 16])
}

fn alternate_generation() -> GenerationId {
    GenerationId::from_bytes([9; 20])
}

fn replace_top_level_field(mut arguments: Value, field: &str, value: Value) -> Value {
    arguments[field] = value;
    arguments
}

fn normalized_base_arguments(tool: VerticalTool) -> Value {
    match tool {
        VerticalTool::RepoIndex => json!({"root": "C:/fixture-a"}),
        VerticalTool::RepoStatus => {
            json!({"repository": {"repository_id": repository()}})
        }
        VerticalTool::OperationStatus => json!({"operation_id": operation()}),
        VerticalTool::CodeLocate => {
            json!({"repository": {"repository_id": repository()}, "query": "publish"})
        }
        VerticalTool::SymbolExplain => {
            json!({"repository": {"repository_id": repository()}, "symbol_ids": [symbol()]})
        }
        VerticalTool::SymbolRelationships => json!({
            "repository": {"repository_id": repository()},
            "symbol_ids": [symbol()],
            "relations": ["calls"]
        }),
        VerticalTool::FlowTrace => json!({
            "repository": {"repository_id": repository()},
            "from": {"symbol_id": symbol()},
            "relations": ["calls"]
        }),
        VerticalTool::ChangeImpact => json!({
            "repository": {"repository_id": repository()},
            "change": {"symbol_ids": [symbol()]}
        }),
        VerticalTool::TestsSelect => json!({
            "repository": {"repository_id": repository()},
            "seeds": {"symbols": [symbol()]}
        }),
        VerticalTool::ArchitectureOverview => {
            json!({"repository": {"repository_id": repository()}})
        }
        VerticalTool::ArchitectureCycles => json!({
            "repository": {"repository_id": repository()},
            "projection": {"relations": ["calls"], "level": "symbol"}
        }),
        VerticalTool::CodeDead => {
            json!({"repository": {"repository_id": repository()}})
        }
        VerticalTool::HistoryCompare => json!({
            "repository": {"repository_id": repository()},
            "base": parent_generation(),
            "head": generation()
        }),
        VerticalTool::PlanChange => json!({
            "repository": {"repository_id": repository()},
            "objective": "bug_fix",
            "objective_text": "fix the defect",
            "targets": [{"symbol_id": symbol()}]
        }),
        VerticalTool::SourceRead => json!({
            "repository": {"repository_id": repository()},
            "references": [{"source_ref": wire_source_reference(5, 10, 2, 2)}]
        }),
        VerticalTool::QueryAdvanced => json!({
            "repository": {"repository_id": repository()},
            "query": {"op": "scan", "entity": "function"}
        }),
        VerticalTool::RepoList
        | VerticalTool::ContextPack
        | VerticalTool::QueryBatch
        | VerticalTool::SourceFind
        | VerticalTool::SourceEditorConfig
        | VerticalTool::CodeOccurrences => {
            panic!("tool uses a service-level effect oracle")
        }
    }
}

fn normalized_delta_cases(seed: u8) -> Vec<NormalizedDeltaCase> {
    let number = u64::from(seed % 5) + 2;
    let bounded = json!(number);
    let confidence = json!(u16::from(seed % 200) + 700);
    let mut cases = Vec::new();
    let mut add = |tool, field, second, optional| {
        let first = normalized_base_arguments(tool);
        let second = replace_top_level_field(first.clone(), field, second);
        cases.push(NormalizedDeltaCase {
            tool,
            field,
            first,
            second,
            optional,
        });
    };

    add(
        VerticalTool::RepoIndex,
        "root",
        json!("C:/fixture-b"),
        false,
    );
    add(VerticalTool::RepoIndex, "mode", json!("structural"), true);
    add(VerticalTool::RepoIndex, "wait_ms", bounded.clone(), true);
    add(
        VerticalTool::RepoStatus,
        "repository",
        json!({"repository_id": alternate_repository()}),
        false,
    );
    add(
        VerticalTool::RepoStatus,
        "generation",
        json!(alternate_generation()),
        true,
    );
    add(
        VerticalTool::OperationStatus,
        "operation_id",
        json!(second_operation()),
        false,
    );
    add(
        VerticalTool::OperationStatus,
        "action",
        json!("cancel"),
        true,
    );
    add(
        VerticalTool::OperationStatus,
        "wait_ms",
        bounded.clone(),
        true,
    );
    add(
        VerticalTool::OperationStatus,
        "after_revision",
        bounded.clone(),
        true,
    );
    for (field, value, optional) in [
        (
            "repository",
            json!({"repository_id": alternate_repository()}),
            false,
        ),
        ("generation", json!(alternate_generation()), true),
        ("languages", json!(["rust"]), true),
        ("kinds", json!(["function"]), true),
        (
            "scope",
            json!({"paths": [format!("src/scope-{seed}")]}),
            true,
        ),
        ("query", json!(format!("publish-{seed}")), false),
        ("search_modes", json!(["exact"]), true),
        ("max_results", bounded.clone(), true),
    ] {
        add(VerticalTool::CodeLocate, field, value, optional);
    }
    for (field, value, optional) in [
        (
            "repository",
            json!({"repository_id": alternate_repository()}),
            false,
        ),
        ("generation", json!(alternate_generation()), true),
        ("symbol_ids", json!([missing_symbol()]), false),
        ("include_provenance", json!("none"), true),
        ("sections", json!(["docs", "source_preview"]), true),
        ("relation_sample_limit", bounded.clone(), true),
        ("source_preview_lines", bounded.clone(), true),
    ] {
        add(VerticalTool::SymbolExplain, field, value, optional);
    }
    for (field, value, optional) in [
        (
            "repository",
            json!({"repository_id": alternate_repository()}),
            false,
        ),
        ("generation", json!(alternate_generation()), true),
        ("symbol_ids", json!([missing_symbol()]), false),
        ("relations", json!(["imports"]), false),
        ("direction", json!("inbound"), true),
        ("min_confidence", confidence.clone(), true),
        ("max_results", bounded.clone(), true),
    ] {
        add(VerticalTool::SymbolRelationships, field, value, optional);
    }
    for (field, value, optional) in [
        (
            "repository",
            json!({"repository_id": alternate_repository()}),
            false,
        ),
        ("generation", json!(alternate_generation()), true),
        ("from", json!({"symbol_id": missing_symbol()}), false),
        ("to", json!({"symbol_id": missing_symbol()}), true),
        ("relations", json!(["imports"]), false),
        ("direction", json!("both"), true),
        ("max_depth", bounded.clone(), true),
        ("max_paths", bounded.clone(), true),
        ("min_confidence", confidence.clone(), true),
    ] {
        add(VerticalTool::FlowTrace, field, value, optional);
    }
    for (field, value, optional) in [
        (
            "repository",
            json!({"repository_id": alternate_repository()}),
            false,
        ),
        ("generation", json!(alternate_generation()), true),
        (
            "change",
            json!({"paths": [format!("src/file-{seed}.rs")]}),
            false,
        ),
        ("include_tests", json!(true), true),
        ("include_history", json!(false), true),
        ("max_depth", bounded.clone(), true),
        ("min_confidence", confidence.clone(), true),
        ("relation_policy", json!("direct_only"), true),
        (
            "scope",
            json!({
                "paths": [format!("src/scope-{seed}")],
                "packages": [format!("package-{seed}")],
                "services": [format!("service-{seed}")]
            }),
            true,
        ),
    ] {
        add(VerticalTool::ChangeImpact, field, value, optional);
    }
    for (field, value, optional) in [
        (
            "repository",
            json!({"repository_id": alternate_repository()}),
            false,
        ),
        ("generation", json!(alternate_generation()), true),
        ("seeds", json!({"symbols": [missing_symbol()]}), false),
        ("test_kinds", json!(["unit"]), true),
        ("frameworks", json!([format!("framework-{seed}")]), true),
        (
            "execution_budget",
            json!({"max_total_ms": number * 1_000, "max_slow_tests": number}),
            true,
        ),
        ("max_tests", bounded.clone(), true),
        ("include_commands", json!(true), true),
    ] {
        add(VerticalTool::TestsSelect, field, value, optional);
    }
    for (field, value, optional) in [
        (
            "repository",
            json!({"repository_id": alternate_repository()}),
            false,
        ),
        ("generation", json!(alternate_generation()), true),
        (
            "scope",
            json!({"paths": [format!("src/overview-{seed}")]}),
            true,
        ),
        ("detail", json!("detailed"), true),
        ("views", json!(["hotspots"]), true),
        ("max_components", bounded.clone(), true),
        ("include_edges", json!(true), true),
        ("min_confidence", confidence.clone(), true),
    ] {
        add(VerticalTool::ArchitectureOverview, field, value, optional);
    }
    for (field, value, optional) in [
        (
            "repository",
            json!({"repository_id": alternate_repository()}),
            false,
        ),
        ("generation", json!(alternate_generation()), true),
        (
            "scope",
            json!({"packages": [format!("package-{seed}")]}),
            true,
        ),
        (
            "projection",
            json!({"relations": ["imports"], "level": "module"}),
            false,
        ),
        ("rank_by", json!("edge_weight"), true),
        ("min_size", bounded.clone(), true),
        ("max_cycles", bounded.clone(), true),
        ("include_self_cycles", json!(true), true),
    ] {
        add(VerticalTool::ArchitectureCycles, field, value, optional);
    }
    for (field, value, optional) in [
        (
            "repository",
            json!({"repository_id": alternate_repository()}),
            false,
        ),
        ("generation", json!(alternate_generation()), true),
        (
            "scope",
            json!({"build_targets": [format!("target-{seed}")]}),
            true,
        ),
        ("include_exported", json!(true), true),
        ("include_tests", json!(true), true),
        ("min_confidence", confidence.clone(), true),
        ("max_candidates", bounded.clone(), true),
    ] {
        add(VerticalTool::CodeDead, field, value, optional);
    }
    for (field, value, optional) in [
        (
            "repository",
            json!({"repository_id": alternate_repository()}),
            false,
        ),
        ("base", json!(alternate_generation()), false),
        ("head", json!(GenerationId::from_bytes([8; 20])), false),
        ("change_kinds", json!(["entities"]), true),
        ("max_results", bounded.clone(), true),
        (
            "scope",
            json!({
                "paths": [format!("src/history-{seed}")],
                "packages": [format!("package-{seed}")],
                "services": [format!("service-{seed}")],
                "symbols": [missing_symbol()]
            }),
            true,
        ),
    ] {
        add(VerticalTool::HistoryCompare, field, value, optional);
    }
    for (field, value, optional) in [
        (
            "repository",
            json!({"repository_id": alternate_repository()}),
            false,
        ),
        ("generation", json!(alternate_generation()), true),
        ("objective", json!("refactor"), false),
        (
            "objective_text",
            json!(format!("refactor safely {seed}")),
            false,
        ),
        ("targets", json!([{"file_id": file()}]), false),
        (
            "constraints",
            json!([format!("preserve constraint {seed}")]),
            true,
        ),
        (
            "change_context",
            json!({
                "paths": [format!("src/change-{seed}.rs")],
                "revision_range": format!("base-{seed}..head-{seed}")
            }),
            true,
        ),
        ("max_steps", bounded.clone(), true),
    ] {
        add(VerticalTool::PlanChange, field, value, optional);
    }
    add(
        VerticalTool::SourceRead,
        "references",
        json!([{"source_ref": wire_source_reference(12, 20, 3, 3)}]),
        false,
    );
    for field in ["context_lines_before", "context_lines_after"] {
        add(VerticalTool::SourceRead, field, json!(2), true);
    }
    for (field, value, optional) in [
        (
            "repository",
            json!({"repository_id": alternate_repository()}),
            false,
        ),
        ("generation", json!(alternate_generation()), true),
        ("cost_limit", json!(10_000_000), true),
        ("max_depth", json!((seed % 4) + 1), true),
        ("max_results", bounded, true),
        ("explain", json!(true), true),
    ] {
        add(VerticalTool::QueryAdvanced, field, value, optional);
    }
    let source_base = normalized_base_arguments(VerticalTool::SourceRead);
    cases.push(NormalizedDeltaCase {
        tool: VerticalTool::SourceRead,
        field: "repository",
        first: source_base,
        second: json!({
            "repository": {"repository_id": alternate_repository()},
            "references": [{
                "source_ref": wire_source_reference_for(
                    alternate_repository(),
                    generation(),
                    5,
                    10,
                    2,
                    2
                )
            }]
        }),
        optional: false,
    });
    cases.push(NormalizedDeltaCase {
        tool: VerticalTool::SourceRead,
        field: "generation",
        first: normalized_base_arguments(VerticalTool::SourceRead),
        second: json!({
            "repository": {"repository_id": repository()},
            "generation": alternate_generation(),
            "references": [{
                "source_ref": wire_source_reference_for(
                    repository(),
                    alternate_generation(),
                    5,
                    10,
                    2,
                    2
                )
            }]
        }),
        optional: true,
    });
    cases
}

fn decode_arguments<T: DeserializeOwned>(arguments: Value) -> T {
    serde_json::from_value(arguments).expect("effect fixture satisfies the typed input")
}

fn normalization_error() -> PublicError {
    PublicError::builder(ErrorCode::UnsupportedCapability, UNSUPPORTED_MESSAGE)
        .build()
        .expect("static normalization error is valid")
}

fn normalized_field_observation(tool: VerticalTool, field: &str, arguments: Value) -> Value {
    let unsupported = normalization_error();
    match tool {
        VerticalTool::RepoIndex => {
            let request = normalize_repository_index(
                decode_arguments(arguments),
                &unsupported,
                &normalization_error(),
            )
            .expect("accepted repository-index fixture normalizes");
            match field {
                "root" => json!(request.root()),
                "mode" => json!(format!("{:?}", request.mode())),
                "wait_ms" => json!(request.wait_ms()),
                "detached" => json!(request.detached()),
                _ => panic!("unknown repo.index observation field"),
            }
        }
        VerticalTool::RepoStatus => {
            let input: RepoStatusInput = decode_arguments(arguments);
            let request = RepositoryStatusPortRequest::new(
                repository_id(input.repository, &unsupported)
                    .expect("accepted repository selector normalizes"),
                client_generation(input.generation),
            );
            match field {
                "repository" => json!(request.repository()),
                "generation" => json!(format!("{:?}", request.generation())),
                _ => panic!("unknown repo.status observation field"),
            }
        }
        VerticalTool::OperationStatus => {
            let input: OperationStatusInput = decode_arguments(arguments);
            let request = OperationStatusPortRequest {
                operation: input.operation_id,
                action: match input.action.unwrap_or(OperationAction::Get) {
                    OperationAction::Get => RepositoryOperationAction::Get,
                    OperationAction::Cancel => RepositoryOperationAction::Cancel,
                },
                wait_ms: input.wait_ms,
                after_revision: input.after_revision,
            };
            match field {
                "operation_id" => json!(request.operation()),
                "action" => json!(format!("{:?}", request.action())),
                "wait_ms" => json!(request.wait_ms()),
                "after_revision" => json!(request.after_revision()),
                _ => panic!("unknown operation.status observation field"),
            }
        }
        VerticalTool::CodeLocate => {
            let request = normalize_code_locate(
                decode_arguments(arguments),
                &unsupported,
                &normalization_error(),
            )
            .expect("accepted locate fixture normalizes");
            match field {
                "repository" => json!(request.repository()),
                "generation" => json!(format!("{:?}", request.generation())),
                "query" => json!(request.query()),
                "languages" => json!(request.languages()),
                "kinds" => json!(request.kinds()),
                "scope" => json!({"paths": request.path_prefixes()}),
                "search_modes" => json!(format!("{:?}", request.mode())),
                "max_results" => json!(request.maximum_results()),
                _ => panic!("unknown code.locate observation field"),
            }
        }
        VerticalTool::SymbolExplain => {
            let request = normalize_symbol_explain(decode_arguments(arguments), &unsupported)
                .expect("accepted symbol explanation fixture normalizes");
            match field {
                "repository" => json!(request.repository()),
                "generation" => json!(format!("{:?}", request.generation())),
                "symbol_ids" => json!(request.symbols()),
                "include_provenance" => json!(format!("{:?}", request.provenance_level())),
                "sections" => json!(request.sections()),
                "relation_sample_limit" => json!(request.relation_sample_limit()),
                "source_preview_lines" => json!(request.source_preview_lines()),
                _ => panic!("unknown symbol.explain observation field"),
            }
        }
        VerticalTool::SymbolRelationships => {
            let request = normalize_symbol_relationships(decode_arguments(arguments), &unsupported)
                .expect("accepted relationship fixture normalizes");
            match field {
                "repository" => json!(request.repository()),
                "generation" => json!(format!("{:?}", request.generation())),
                "symbol_ids" => json!(request.seeds()),
                "relations" => json!(request.relations()),
                "direction" => json!(request.direction()),
                "min_confidence" => json!(request.min_confidence()),
                "max_results" => json!(request.max_results()),
                _ => panic!("unknown symbol.relationships observation field"),
            }
        }
        VerticalTool::FlowTrace => {
            let request = normalize_flow_trace(decode_arguments(arguments), &unsupported)
                .expect("accepted flow trace fixture normalizes");
            match field {
                "repository" => json!(request.repository()),
                "generation" => json!(format!("{:?}", request.generation())),
                "from" => json!(request.from()),
                "to" => json!(request.to()),
                "relations" => json!(request.relations()),
                "direction" => json!(request.direction()),
                "max_depth" => json!(request.max_depth()),
                "max_paths" => json!(request.max_paths()),
                "min_confidence" => json!(request.min_confidence()),
                _ => panic!("unknown flow.trace observation field"),
            }
        }
        VerticalTool::ChangeImpact => {
            let request = normalize_change_impact(decode_arguments(arguments), &unsupported)
                .expect("accepted impact fixture normalizes");
            match field {
                "repository" => json!(request.repository()),
                "generation" => json!(format!("{:?}", request.generation())),
                "change" => json!({
                    "symbols": request.changed_symbols(),
                    "paths": request.changed_paths(),
                    "working_tree": request.working_tree(),
                    "revision_range": request.revision_range()
                }),
                "scope" => json!({
                    "paths": request.scope_paths(),
                    "packages": request.scope_packages(),
                    "services": request.scope_services()
                }),
                "relation_policy" => json!(request.relation_policy()),
                "include_history" => json!(request.include_history()),
                "max_depth" => json!(request.max_depth()),
                "min_confidence" => json!(request.min_confidence()),
                "include_tests" => json!(request.include_tests()),
                _ => panic!("unknown change.impact observation field"),
            }
        }
        VerticalTool::TestsSelect => {
            let request = normalize_tests_select(decode_arguments(arguments), &unsupported)
                .expect("accepted test-selection fixture normalizes");
            match field {
                "repository" => json!(request.repository()),
                "generation" => json!(format!("{:?}", request.generation())),
                "seeds" => json!({
                    "symbols": request.seeds(),
                    "paths": request.seed_paths(),
                    "build_targets": request.seed_build_targets(),
                    "working_tree": request.change_working_tree(),
                    "revision_range": request.change_revision_range()
                }),
                "test_kinds" => json!(request.test_kinds()),
                "frameworks" => json!(request.frameworks()),
                "execution_budget" => json!({
                    "max_total_ms": request.max_total_ms(),
                    "max_slow_tests": request.max_slow_tests()
                }),
                "max_tests" => json!(request.max_tests()),
                "include_commands" => json!(request.include_commands()),
                _ => panic!("unknown tests.select observation field"),
            }
        }
        VerticalTool::ArchitectureOverview => {
            let request =
                normalize_architecture_overview(decode_arguments(arguments), &unsupported)
                    .expect("accepted architecture overview fixture normalizes");
            match field {
                "repository" => json!(request.repository()),
                "generation" => json!(format!("{:?}", request.generation())),
                "scope" => json!(request.contract().scope),
                "detail" => json!(request.contract().detail),
                "views" => json!(request.views()),
                "max_components" => json!(request.max_components()),
                "include_edges" => json!(request.include_edges()),
                "min_confidence" => json!(request.min_confidence()),
                _ => panic!("unknown architecture.overview observation field"),
            }
        }
        VerticalTool::ArchitectureCycles => {
            let request = normalize_architecture_cycles(decode_arguments(arguments), &unsupported)
                .expect("accepted architecture-cycle fixture normalizes");
            match field {
                "repository" => json!(request.repository()),
                "generation" => json!(format!("{:?}", request.generation())),
                "scope" => json!(request.contract().scope),
                "projection" => json!({
                    "relations": request.relations(),
                    "level": request.contract().level,
                }),
                "rank_by" => json!(request.contract().rank_by),
                "min_size" => json!(request.min_size()),
                "max_cycles" => json!(request.max_cycles()),
                "include_self_cycles" => json!(request.include_self_cycles()),
                _ => panic!("unknown architecture.cycles observation field"),
            }
        }
        VerticalTool::CodeDead => {
            let request = normalize_code_dead(decode_arguments(arguments), &unsupported)
                .expect("accepted dead-code fixture normalizes");
            match field {
                "repository" => json!(request.repository()),
                "generation" => json!(format!("{:?}", request.generation())),
                "scope" => json!(request.contract().scope),
                "entry_point_policy" => json!(request.entry_point_policy()),
                "include_exported" => json!(request.include_exported()),
                "include_tests" => json!(request.include_tests()),
                "min_confidence" => json!(request.min_confidence()),
                "max_candidates" => json!(request.max_candidates()),
                _ => panic!("unknown code.dead observation field"),
            }
        }
        VerticalTool::HistoryCompare => {
            let request = normalize_history_compare(decode_arguments(arguments), &unsupported)
                .expect("accepted history comparison fixture normalizes");
            match field {
                "repository" => json!(request.repository()),
                "base" => json!(format!("{:?}", request.base())),
                "head" => json!(format!("{:?}", request.head())),
                "change_kinds" => json!(request.change_kinds()),
                "max_results" => json!(request.max_results()),
                "scope" => json!({
                    "paths": &request.scope().paths,
                    "packages": &request.scope().packages,
                    "services": &request.scope().services,
                    "symbols": &request.scope().symbols
                }),
                _ => panic!("unknown history.compare observation field"),
            }
        }
        VerticalTool::PlanChange => {
            let request =
                rootlight_agent::change::normalize_plan_change(decode_arguments(arguments))
                    .expect("accepted change-plan fixture normalizes");
            match field {
                "repository" => json!(request.repository()),
                "generation" => json!(request.generation()),
                "objective" => json!(request.objective()),
                "objective_text" => json!(request.objective_text()),
                "targets" => json!({
                    "symbols": request.target_symbols(),
                    "files": request.target_files(),
                    "queries": request.target_queries()
                }),
                "constraints" => json!(request.constraints()),
                "change_context" => json!(request.change_context()),
                "max_steps" => json!(request.max_steps()),
                _ => panic!("unknown plan.change observation field"),
            }
        }
        VerticalTool::SourceRead => {
            let request = normalize_source_read(
                decode_arguments(arguments),
                &unsupported,
                &normalization_error(),
            )
            .expect("accepted source-read fixture normalizes");
            match field {
                "repository" => json!(request.repository()),
                "generation" => json!(format!("{:?}", request.generation())),
                "references" => json!(format!("{:?}", request.references())),
                "context_lines_before" => json!(request.context_lines_before()),
                "context_lines_after" => json!(request.context_lines_after()),
                _ => panic!("unknown source.read observation field"),
            }
        }
        VerticalTool::QueryAdvanced => {
            let request = normalize_query_advanced(decode_arguments(arguments), &unsupported)
                .expect("accepted advanced-query fixture normalizes");
            match field {
                "repository" => json!(request.repository()),
                "generation" => json!(format!("{:?}", request.generation())),
                "query" => serde_json::from_str(request.query_ast())
                    .expect("normalized query AST remains JSON"),
                "explain" => json!(request.explain()),
                "max_results" => json!(request.max_results()),
                "max_depth" => json!(request.max_depth()),
                "cost_limit" => json!(request.cost_limit()),
                _ => panic!("unknown query.advanced observation field"),
            }
        }
        VerticalTool::RepoList
        | VerticalTool::ContextPack
        | VerticalTool::QueryBatch
        | VerticalTool::SourceFind
        | VerticalTool::SourceEditorConfig
        | VerticalTool::CodeOccurrences => {
            panic!("tool uses a service-level effect oracle")
        }
    }
}

#[test]
fn every_normalized_field_case_changes_its_exact_observation() {
    let cases = normalized_delta_cases(0);
    for case in &cases {
        let first = normalized_field_observation(case.tool, case.field, case.first.clone());
        let second = normalized_field_observation(case.tool, case.field, case.second.clone());
        assert_ne!(
            first,
            second,
            "{}:{} produced no normalized delta",
            case.tool.name(),
            case.field
        );
    }

    let expected: std::collections::BTreeSet<_> = accepted_field_evidence()
        .into_iter()
        .filter(|evidence| evidence.oracle == AcceptedFieldOracle::NormalizedDelta)
        .flat_map(|evidence| {
            evidence
                .fields
                .iter()
                .copied()
                .map(move |field| (evidence.tool.name(), field))
        })
        .collect();
    let observed: std::collections::BTreeSet<_> = cases
        .iter()
        .map(|case| (case.tool.name(), case.field))
        .collect();
    assert_eq!(observed, expected);
    assert_eq!(cases.len(), observed.len(), "duplicate normalized case");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn optional_normalized_fields_preserve_a_property_level_delta(
        selected in any::<usize>(),
        seed in any::<u8>(),
    ) {
        let cases: Vec<_> = normalized_delta_cases(seed)
            .into_iter()
            .filter(|case| case.optional)
            .collect();
        let case = &cases[selected % cases.len()];
        let first = normalized_field_observation(case.tool, case.field, case.first.clone());
        let second = normalized_field_observation(case.tool, case.field, case.second.clone());
        prop_assert_ne!(
            first,
            second,
            "{}:{} produced no normalized delta",
            case.tool.name(),
            case.field
        );
    }

    #[test]
    fn any_lower_layer_truncation_survives_final_serialization(
        resource in prop_oneof![
            Just(client::LimitingResourceKind::Rows),
            Just(client::LimitingResourceKind::Edges),
            Just(client::LimitingResourceKind::Results),
            Just(client::LimitingResourceKind::Depth),
            Just(client::LimitingResourceKind::Paths),
            Just(client::LimitingResourceKind::SourceBytes),
            Just(client::LimitingResourceKind::ResponseBytes),
            Just(client::LimitingResourceKind::MemoryBytes),
            Just(client::LimitingResourceKind::Deadline),
            Just(client::LimitingResourceKind::EstimatedTokens),
            Just(client::LimitingResourceKind::Cancellation),
            Just(client::LimitingResourceKind::Capability),
            Just(client::LimitingResourceKind::Coverage),
            Just(client::LimitingResourceKind::PageSize),
        ],
    ) {
        let envelope = map_read_envelope(
            context(0, 0),
            metadata("completeness-property"),
            (),
            truncated_execution(resource, client::ContinuationGuidance::NarrowScope),
            None,
        )
        .expect("valid lower-layer truncation maps");
        let encoded = serde_json::to_value(envelope).expect("final envelope serializes");

        prop_assert_eq!(&encoded["truncated"], &json!(true));
        prop_assert_eq!(&encoded["completeness"]["state"], &json!("truncated"));
        prop_assert_eq!(
            encoded["completeness"]["limiting_resources"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );
        prop_assert!(encoded["next_cursor"].is_null());
    }
}

struct AdvancedAstCase {
    label: &'static str,
    query: Value,
}

fn scan_query() -> Value {
    json!({"op": "scan", "entity": "function"})
}

fn advanced_ast_cases() -> Vec<AdvancedAstCase> {
    let predicate_case = |label, predicate| AdvancedAstCase {
        label,
        query: json!({
            "op": "filter",
            "input": scan_query(),
            "predicate": predicate
        }),
    };
    let aggregate_case = |label, aggregation| AdvancedAstCase {
        label,
        query: json!({
            "op": "aggregate",
            "input": scan_query(),
            "group_by": ["module"],
            "aggregations": [aggregation]
        }),
    };

    vec![
        AdvancedAstCase {
            label: "operator.scan.filter",
            query: json!({
                "op": "scan",
                "entity": "function",
                "filter": {
                    "pred": "equals",
                    "field": "name",
                    "value": {"text": "entry"}
                }
            }),
        },
        AdvancedAstCase {
            label: "operator.scan.filter.predicates",
            query: json!({
                "op": "scan",
                "entity": "function",
                "filter": {
                    "pred": "and",
                    "predicates": [{
                        "pred": "equals",
                        "field": "name",
                        "value": {"text": "entry"}
                    }]
                }
            }),
        },
        AdvancedAstCase {
            label: "operator.scan.filter.value.boolean",
            query: json!({
                "op": "scan",
                "entity": "function",
                "filter": {
                    "pred": "equals",
                    "field": "exported",
                    "value": {"boolean": true}
                }
            }),
        },
        AdvancedAstCase {
            label: "operator.scan.filter.value.file",
            query: json!({
                "op": "scan",
                "entity": "function",
                "filter": {
                    "pred": "equals",
                    "field": "file",
                    "value": {"file": file()}
                }
            }),
        },
        AdvancedAstCase {
            label: "operator.scan.filter.value.integer",
            query: json!({
                "op": "scan",
                "entity": "function",
                "filter": {
                    "pred": "equals",
                    "field": "line",
                    "value": {"integer": 7}
                }
            }),
        },
        AdvancedAstCase {
            label: "operator.scan.filter.value.symbol",
            query: json!({
                "op": "scan",
                "entity": "function",
                "filter": {
                    "pred": "equals",
                    "field": "symbol",
                    "value": {"symbol": symbol()}
                }
            }),
        },
        AdvancedAstCase {
            label: "operator.scan.filter.values",
            query: json!({
                "op": "scan",
                "entity": "function",
                "filter": {
                    "pred": "in",
                    "field": "value",
                    "values": [
                        {"text": "entry"},
                        {"integer": 7},
                        {"boolean": true},
                        {"symbol": symbol()},
                        {"file": file()}
                    ]
                }
            }),
        },
        predicate_case(
            "predicate.equals.value.text",
            json!({
                "pred": "equals",
                "field": "name",
                "value": {"text": "entry"}
            }),
        ),
        predicate_case(
            "predicate.not_equals.value.integer",
            json!({
                "pred": "not_equals",
                "field": "line",
                "value": {"integer": 7}
            }),
        ),
        predicate_case(
            "predicate.in.value.boolean",
            json!({
                "pred": "in",
                "field": "value",
                "values": [
                    {"text": "entry"},
                    {"integer": 7},
                    {"boolean": true},
                    {"symbol": symbol()},
                    {"file": file()}
                ]
            }),
        ),
        predicate_case(
            "predicate.equals.value.boolean",
            json!({
                "pred": "equals",
                "field": "exported",
                "value": {"boolean": true}
            }),
        ),
        predicate_case(
            "predicate.equals.value.file",
            json!({
                "pred": "equals",
                "field": "file",
                "value": {"file": file()}
            }),
        ),
        predicate_case(
            "predicate.equals.value.symbol",
            json!({
                "pred": "equals",
                "field": "symbol",
                "value": {"symbol": symbol()}
            }),
        ),
        predicate_case(
            "predicate.and.value.symbol",
            json!({
                "pred": "and",
                "predicates": [{
                    "pred": "equals",
                    "field": "symbol",
                    "value": {"symbol": symbol()}
                }]
            }),
        ),
        predicate_case(
            "predicate.or.value.file",
            json!({
                "pred": "or",
                "predicates": [{
                    "pred": "equals",
                    "field": "file",
                    "value": {"file": file()}
                }]
            }),
        ),
        AdvancedAstCase {
            label: "operator.project",
            query: json!({
                "op": "project",
                "input": scan_query(),
                "columns": ["name", "symbol_id"]
            }),
        },
        AdvancedAstCase {
            label: "operator.join",
            query: json!({
                "op": "join",
                "left": scan_query(),
                "right": {"op": "scan", "entity": "file"},
                "on": "file_id"
            }),
        },
        aggregate_case("aggregate.count", json!({"fn": "count"})),
        aggregate_case("aggregate.sum", json!({"fn": "sum", "field": "line_count"})),
        aggregate_case("aggregate.min", json!({"fn": "min", "field": "line"})),
        aggregate_case("aggregate.max", json!({"fn": "max", "field": "line"})),
        AdvancedAstCase {
            label: "operator.traverse.seed",
            query: json!({
                "op": "traverse",
                "seed": symbol(),
                "relation": "calls",
                "direction": "outbound",
                "max_depth": 2
            }),
        },
        AdvancedAstCase {
            label: "operator.sort",
            query: json!({
                "op": "sort",
                "input": scan_query(),
                "by": [{"field": "name", "descending": true}]
            }),
        },
        AdvancedAstCase {
            label: "operator.limit",
            query: json!({
                "op": "limit",
                "input": scan_query(),
                "max_rows": 19
            }),
        },
    ]
}

#[test]
fn advanced_query_ast_branches_are_losslessly_normalized() {
    let registered: std::collections::BTreeSet<_> = accepted_field_evidence()
        .into_iter()
        .filter(|evidence| evidence.oracle == AcceptedFieldOracle::StructuredQueryAst)
        .flat_map(|evidence| {
            evidence
                .fields
                .iter()
                .copied()
                .map(move |field| (evidence.tool.name(), field))
        })
        .collect();
    assert_eq!(
        registered,
        std::collections::BTreeSet::from([
            ("query.advanced", "parameters"),
            ("query.advanced", "query"),
        ])
    );

    let unsupported = normalization_error();
    let mut observed_labels = std::collections::BTreeSet::new();
    for case in advanced_ast_cases() {
        let input: QueryAdvancedInput = decode_arguments(json!({
            "repository": {"repository_id": repository()},
            "query": case.query
        }));
        let expected =
            serde_json::to_value(&input.query).expect("typed query AST serializes canonically");
        let request = normalize_query_advanced(input, &unsupported)
            .expect("accepted query AST branch normalizes");
        let observed: Value =
            serde_json::from_str(request.query_ast()).expect("normalized query AST remains JSON");
        assert_eq!(
            observed, expected,
            "typed query AST serialization changed for {}",
            case.label
        );
        assert!(
            observed_labels.insert(case.label),
            "duplicate AST case label"
        );
    }

    let expected_labels = std::collections::BTreeSet::from([
        "aggregate.count",
        "aggregate.max",
        "aggregate.min",
        "aggregate.sum",
        "operator.join",
        "operator.limit",
        "operator.project",
        "operator.scan.filter",
        "operator.scan.filter.predicates",
        "operator.scan.filter.value.boolean",
        "operator.scan.filter.value.file",
        "operator.scan.filter.value.integer",
        "operator.scan.filter.value.symbol",
        "operator.scan.filter.values",
        "operator.sort",
        "operator.traverse.seed",
        "predicate.and.value.symbol",
        "predicate.equals.value.boolean",
        "predicate.equals.value.file",
        "predicate.equals.value.symbol",
        "predicate.equals.value.text",
        "predicate.in.value.boolean",
        "predicate.not_equals.value.integer",
        "predicate.or.value.file",
    ]);
    assert_eq!(observed_labels, expected_labels);

    let schema: Value = serde_json::from_str(VerticalTool::QueryAdvanced.input_schema_json())
        .expect("built-in query schema is valid");
    let query_paths: std::collections::BTreeSet<_> = generated_schema_paths(&schema)
        .into_iter()
        .filter(|path| capability_path_is_within(path, "query"))
        .collect();
    let structural_containers = std::collections::BTreeSet::from([
        "query",
        "query.aggregations",
        "query.aggregations[]",
        "query.by",
        "query.by[]",
        "query.columns",
        "query.filter",
        "query.filter.predicates",
        "query.filter.predicates[]",
        "query.filter.value",
        "query.filter.value.parameter",
        "query.filter.value.parameter.name",
        "query.filter.values",
        "query.filter.values[]",
        "query.filter.values[].parameter",
        "query.filter.values[].parameter.name",
        "query.group_by",
        "query.input",
        "query.left",
        "query.predicate",
        "query.predicate.predicates",
        "query.predicate.predicates[]",
        "query.predicate.value",
        "query.predicate.value.parameter",
        "query.predicate.value.parameter.name",
        "query.predicate.values",
        "query.predicate.values[]",
        "query.predicate.values[].parameter",
        "query.predicate.values[].parameter.name",
        "query.right",
    ]);
    let expected_descendants: std::collections::BTreeSet<_> = [
        "query.aggregations[].field",
        "query.aggregations[].fn",
        "query.by[].descending",
        "query.by[].field",
        "query.columns[]",
        "query.direction",
        "query.entity",
        "query.filter.field",
        "query.filter.pred",
        "query.filter.value.boolean",
        "query.filter.value.file",
        "query.filter.value.integer",
        "query.filter.value.symbol",
        "query.filter.value.text",
        "query.filter.values[].boolean",
        "query.filter.values[].file",
        "query.filter.values[].integer",
        "query.filter.values[].symbol",
        "query.filter.values[].text",
        "query.group_by[]",
        "query.max_depth",
        "query.max_rows",
        "query.on",
        "query.op",
        "query.predicate.field",
        "query.predicate.pred",
        "query.predicate.value.boolean",
        "query.predicate.value.file",
        "query.predicate.value.integer",
        "query.predicate.value.symbol",
        "query.predicate.value.text",
        "query.predicate.values[].boolean",
        "query.predicate.values[].file",
        "query.predicate.values[].integer",
        "query.predicate.values[].symbol",
        "query.predicate.values[].text",
        "query.relation",
        "query.seed",
    ]
    .into_iter()
    .collect();
    let schema_descendants: std::collections::BTreeSet<_> = query_paths
        .iter()
        .map(String::as_str)
        .filter(|path| !structural_containers.contains(path))
        .collect();
    assert_eq!(schema_descendants, expected_descendants);

    fn collect_value_paths(
        value: &Value,
        path: &str,
        paths: &mut std::collections::BTreeSet<String>,
    ) {
        match value {
            Value::Object(object) => {
                for (field, child) in object {
                    let child_path = format!("{path}.{field}");
                    paths.insert(child_path.clone());
                    collect_value_paths(child, &child_path, paths);
                }
            }
            Value::Array(items) => {
                let item_path = format!("{path}[]");
                paths.insert(item_path.clone());
                for item in items {
                    collect_value_paths(item, &item_path, paths);
                }
            }
            _ => {}
        }
    }

    let mut exercised_paths = std::collections::BTreeSet::new();
    for case in advanced_ast_cases() {
        collect_value_paths(&case.query, "query", &mut exercised_paths);
    }
    let exercised_descendants: std::collections::BTreeSet<_> = exercised_paths
        .iter()
        .map(String::as_str)
        .filter(|path| query_paths.contains(*path) && !structural_containers.contains(*path))
        .collect();
    assert_eq!(exercised_descendants, expected_descendants);
}

#[test]
fn advanced_query_parameters_are_bound_before_the_daemon_boundary() {
    let input: QueryAdvancedInput = decode_arguments(json!({
        "repository": {"repository_id": repository()},
        "query": {
            "op": "scan",
            "entity": "function",
            "filter": {
                "pred": "equals",
                "field": "name",
                "value": {"parameter": {"name": "needle"}}
            }
        },
        "parameters": {
            "needle": {"text": "handle_request"}
        }
    }));

    let request = normalize_query_advanced(input, &normalization_error())
        .expect("typed value parameter normalizes");
    let observed: Value =
        serde_json::from_str(request.query_ast()).expect("bound AST remains JSON");

    assert_eq!(
        observed["filter"]["value"],
        json!({"text": "handle_request"})
    );
    assert!(
        !request.query_ast().contains("parameter"),
        "parameter references must not cross the daemon boundary"
    );
}

#[test]
fn advanced_literal_and_parameter_forms_share_canonical_plan_identity() {
    let literal: QueryAdvancedInput = decode_arguments(json!({
        "repository": {"repository_id": repository()},
        "query": {
            "op": "scan",
            "entity": "function",
            "filter": {
                "pred": "equals",
                "field": "name",
                "value": {"text": "handle_request"}
            }
        },
        "max_results": 25,
        "max_depth": 3,
        "cost_limit": 50_000
    }));
    let parameterized: QueryAdvancedInput = decode_arguments(json!({
        "repository": {"repository_id": repository()},
        "query": {
            "op": "scan",
            "entity": "function",
            "filter": {
                "pred": "equals",
                "field": "name",
                "value": {"parameter": {"name": "needle"}}
            }
        },
        "parameters": {"needle": {"text": "handle_request"}},
        "max_results": 25,
        "max_depth": 3,
        "cost_limit": 50_000
    }));
    let literal = normalize_query_advanced(literal, &normalization_error())
        .expect("literal advanced query normalizes");
    let parameterized = normalize_query_advanced(parameterized, &normalization_error())
        .expect("parameterized advanced query normalizes");

    assert_eq!(parameterized.query_ast(), literal.query_ast());
    let literal_context =
        query_advanced_cursor_context(&literal, generation(), ExposureProfile::Developer, 7);
    let parameterized_context =
        query_advanced_cursor_context(&parameterized, generation(), ExposureProfile::Developer, 7);
    assert_eq!(
        parameterized_context.query_fingerprint,
        literal_context.query_fingerprint
    );
    assert_eq!(
        parameterized_context.plan_fingerprint,
        literal_context.plan_fingerprint
    );
}

fn adversarial_parameter_value() -> impl Strategy<Value = (Value, Value)> {
    let suspicious_text = prop_oneof![
        prop::sample::select(vec![
            "SELECT * FROM symbols".to_owned(),
            "MATCH (n) RETURN n".to_owned(),
            "rm -rf /".to_owned(),
            ".*.*".to_owned(),
            "{\"op\":\"shell\"}".to_owned(),
            "{\"field\":{\"parameter\":\"field\"}}".to_owned(),
        ]),
        "[ -~]{1,128}",
    ];
    suspicious_text.prop_map(|text| {
        let value = json!({"text": text});
        (value.clone(), value)
    })
}

fn mismatched_parameter_value() -> impl Strategy<Value = Value> {
    prop_oneof![
        any::<i64>().prop_map(|integer| json!({"integer": integer})),
        any::<bool>().prop_map(|boolean| json!({"boolean": boolean})),
        Just(json!({"symbol": symbol()})),
        Just(json!({"file": file()})),
    ]
}

fn advanced_campaign_cases() -> u32 {
    std::env::var("ROOTLIGHT_ADVANCED_GATE_CASES")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|cases| (1..=4_096).contains(cases))
        .unwrap_or(96)
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: advanced_campaign_cases(),
        max_shrink_iters: 256,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(202_607_220_042),
        ..ProptestConfig::default()
    })]

    #[test]
    fn advanced_typed_parameters_cannot_replace_fields_operators_or_functions(
        (wire_value, expected_value) in adversarial_parameter_value(),
    ) {
        let input: QueryAdvancedInput = decode_arguments(json!({
            "repository": {"repository_id": repository()},
            "query": {
                "op": "scan",
                "entity": "function",
                "filter": {
                    "pred": "equals",
                    "field": "name",
                    "value": {"parameter": {"name": "needle"}}
                }
            },
            "parameters": {"needle": wire_value}
        }));
        let request = normalize_query_advanced(input, &normalization_error())
            .expect("generated typed parameter normalizes");
        let observed: Value =
            serde_json::from_str(request.query_ast()).expect("bound AST remains JSON");

        prop_assert_eq!(&observed["op"], "scan");
        prop_assert_eq!(&observed["entity"], "function");
        prop_assert_eq!(&observed["filter"]["pred"], "equals");
        prop_assert_eq!(&observed["filter"]["field"], "name");
        prop_assert_eq!(&observed["filter"]["value"], &expected_value);
    }

    #[test]
    fn advanced_mismatched_typed_parameters_fail_before_serialization(
        wire_value in mismatched_parameter_value(),
    ) {
        let input: QueryAdvancedInput = decode_arguments(json!({
            "repository": {"repository_id": repository()},
            "query": {
                "op": "scan",
                "entity": "function",
                "filter": {
                    "pred": "equals",
                    "field": "name",
                    "value": {"parameter": {"name": "needle"}}
                }
            },
            "parameters": {"needle": wire_value}
        }));
        let error = normalize_query_advanced(input, &normalization_error())
            .expect_err("a non-text name predicate is rejected");

        prop_assert_eq!(
            error.public_error().map(PublicError::code),
            Some(ErrorCode::TypeMismatch),
        );
    }

    #[test]
    fn advanced_cursor_decoder_replays_bounded_wire_inputs_deterministically(
        wire in "[A-Za-z0-9_%-]{0,512}",
    ) {
        let first = AuthenticatedCursor::from_wire(&wire);
        let replay = AuthenticatedCursor::from_wire(&wire);

        prop_assert_eq!(replay.is_ok(), first.is_ok());
        if let Ok(cursor) = first {
            prop_assert_eq!(cursor.to_wire(), wire);
        }
    }
}

#[test]
fn structural_change_and_plan_variants_reach_distinct_normalized_targets() {
    let unsupported = normalization_error();
    let impact = normalize_change_impact(
        decode_arguments(json!({
            "repository": {"repository_id": repository()},
            "change": {"paths": ["src/lib.rs"]}
        })),
        &unsupported,
    )
    .expect("path-based change normalizes");
    assert!(impact.changed_symbols().is_empty());
    assert_eq!(impact.changed_paths(), &["src/lib.rs"]);

    let plan = rootlight_agent::change::normalize_plan_change(decode_arguments(json!({
        "repository": {"repository_id": repository()},
        "objective": "refactor",
        "objective_text": "refactor safely",
        "targets": [{"file_id": file()}]
    })))
    .expect("file-target change plan normalizes");
    assert!(plan.target_symbols().is_empty());
    assert_eq!(plan.target_files(), &[file()]);

    let textual_plan = rootlight_agent::change::normalize_plan_change(decode_arguments(json!({
        "repository": {"repository_id": repository()},
        "objective": "refactor",
        "objective_text": "refactor the package boundary safely",
        "targets": [
            {"package": "payments-core"},
            {"route": "POST /payments"},
            {"located": "locate-result:payments"}
        ],
        "constraints": ["preserve the REST route"],
        "change_context": {
            "paths": ["src/payments.rs"],
            "revision_range": "main..HEAD"
        }
    })))
    .expect("package, route, and located targets normalize");
    assert_eq!(
        textual_plan.target_queries(),
        &["payments-core", "POST /payments", "locate-result:payments"]
    );
    assert_eq!(textual_plan.constraints(), &["preserve the REST route"]);
    assert_eq!(
        textual_plan
            .change_context()
            .and_then(|context| context.paths.as_deref()),
        Some(["src/payments.rs".to_owned()].as_slice())
    );

    let source = normalize_source_read(
        decode_arguments(json!({
            "repository": {"repository_id": repository()},
            "references": [{"symbol_id": symbol()}]
        })),
        &unsupported,
        &normalization_error(),
    )
    .expect("symbol source selector normalizes");
    assert!(source.references().is_empty());
    assert_eq!(source.symbol_selectors, vec![(0, symbol())]);

    let expected: std::collections::BTreeSet<_> = accepted_field_evidence()
        .into_iter()
        .filter(|evidence| evidence.oracle == AcceptedFieldOracle::StructuredVariant)
        .flat_map(|evidence| {
            evidence
                .fields
                .iter()
                .copied()
                .map(move |field| (evidence.tool.name(), field))
        })
        .collect();
    assert_eq!(
        expected,
        std::collections::BTreeSet::from([
            ("change.impact", "change.paths"),
            ("plan.change", "targets[].file_id"),
            ("source.read", "references[].symbol_id")
        ])
    );
}

#[tokio::test]
async fn cycle_projection_levels_reach_the_exact_normalized_request() {
    let registered: std::collections::BTreeSet<_> = accepted_field_evidence()
        .into_iter()
        .filter(|evidence| evidence.oracle == AcceptedFieldOracle::FixedDiscriminator)
        .flat_map(|evidence| {
            evidence
                .fields
                .iter()
                .copied()
                .map(move |field| (evidence.tool.name(), field))
        })
        .collect();
    assert!(registered.is_empty());

    let accepted = json!({
        "repository": {"repository_id": repository()},
        "scope": {"packages": ["api"]},
        "projection": {"relations": ["calls"], "level": "module"},
        "rank_by": "break_cost"
    });
    validate_capability_input(
        VerticalTool::ArchitectureCycles,
        &accepted,
        CapabilityBindingPolicy::Materialized,
    )
    .expect("module projection is admitted");

    let harness = admission_harness(VerticalTool::ArchitectureCycles);
    execute(
        &harness.executor,
        VerticalTool::ArchitectureCycles,
        accepted,
    )
    .await
    .expect_err("admitted projection reaches the failing fake port");
    let ObservedCall::ArchitectureCycles(request) = harness.only_call() else {
        panic!("expected architecture cycles call");
    };
    assert_eq!(request.contract().level, "module");
    assert_eq!(request.contract().rank_by, "break_cost");
    assert_eq!(
        request.contract().scope,
        Some(client::AnalysisScope::Packages(vec!["api".to_owned()]))
    );
}

struct DefaultEquivalentCase {
    tool: VerticalTool,
    arguments: Value,
    field: &'static str,
    explicit_default: Value,
}

fn default_equivalent_cases() -> Vec<DefaultEquivalentCase> {
    let repository_selector = || json!({"repository_id": repository()});
    let source = wire_source_reference(5, 10, 2, 2);
    let cases = [
        (
            VerticalTool::RepoIndex,
            json!({"root": "C:/fixture"}),
            &[("detached", json!(true))][..],
        ),
        (
            VerticalTool::RepoStatus,
            json!({"repository": repository_selector(), "explain": true}),
            &[
                ("coverage_detail", json!("summary")),
                ("include_operations", json!(false)),
                ("require_freshness", json!("none")),
                ("response_profile", json!("compact")),
            ][..],
        ),
        (
            VerticalTool::RepoList,
            json!({"explain": true}),
            &[("response_profile", json!("compact"))][..],
        ),
        (
            VerticalTool::CodeLocate,
            json!({"repository": repository_selector(), "query": "publish", "explain": true}),
            &[("response_profile", json!("compact"))][..],
        ),
        (
            VerticalTool::SymbolExplain,
            json!({"repository": repository_selector(), "symbol_ids": [symbol()], "explain": true}),
            &[("response_profile", json!("compact"))][..],
        ),
        (
            VerticalTool::SymbolRelationships,
            json!({"repository": repository_selector(), "symbol_ids": [symbol()], "relations": ["calls"], "explain": true}),
            &[
                ("include_candidates", json!(false)),
                ("response_profile", json!("compact")),
            ][..],
        ),
        (
            VerticalTool::FlowTrace,
            json!({"repository": repository_selector(), "from": {"symbol_id": symbol()}, "relations": ["calls"], "explain": true}),
            &[
                ("cross_repository", json!(false)),
                ("response_profile", json!("compact")),
            ][..],
        ),
        (
            VerticalTool::ChangeImpact,
            json!({"repository": repository_selector(), "change": {"symbol_ids": [symbol()]}, "explain": true}),
            &[("profile", json!("compact"))][..],
        ),
        (
            VerticalTool::TestsSelect,
            json!({"repository": repository_selector(), "seeds": {"symbols": [symbol()]}, "explain": true}),
            &[("profile", json!("compact"))][..],
        ),
        (
            VerticalTool::ArchitectureOverview,
            json!({"repository": repository_selector(), "explain": true}),
            &[("response_profile", json!("compact"))][..],
        ),
        (
            VerticalTool::ArchitectureCycles,
            json!({"repository": repository_selector(), "projection": {"relations": ["calls"], "level": "symbol"}, "explain": true}),
            &[("response_profile", json!("compact"))][..],
        ),
        (
            VerticalTool::CodeDead,
            json!({"repository": repository_selector(), "explain": true}),
            &[
                ("entry_point_policy", json!("standard")),
                ("response_profile", json!("compact")),
            ][..],
        ),
        (
            VerticalTool::HistoryCompare,
            json!({"repository": repository_selector(), "base": parent_generation(), "head": generation(), "explain": true}),
            &[
                ("include_unchanged_context", json!(false)),
                ("profile", json!("compact")),
            ][..],
        ),
        (
            VerticalTool::PlanChange,
            json!({"repository": repository_selector(), "objective": "bug_fix", "objective_text": "fix the defect", "targets": [{"symbol_id": symbol()}], "explain": true}),
            &[("profile", json!("compact"))][..],
        ),
        (
            VerticalTool::SourceRead,
            json!({"repository": repository_selector(), "references": [{"source_ref": source}], "explain": true}),
            &[
                ("encoding", json!("utf8_lossless_when_valid")),
                ("include_line_numbers", json!(true)),
                ("merge_overlaps", json!(false)),
                ("response_profile", json!("compact")),
            ][..],
        ),
        (
            VerticalTool::QueryBatch,
            json!({
                "repository": repository_selector(),
                "operations": [{"id": "find", "tool": "code.locate", "arguments": {"query": "publish"}}],
                "explain": true
            }),
            &[
                ("generation", json!("active")),
                ("response_profile", json!("compact")),
            ][..],
        ),
    ];
    cases
        .into_iter()
        .flat_map(|(tool, arguments, fields)| {
            fields
                .iter()
                .cloned()
                .map(move |(field, explicit_default)| DefaultEquivalentCase {
                    tool,
                    arguments: arguments.clone(),
                    field,
                    explicit_default,
                })
        })
        .collect()
}

#[tokio::test]
async fn accepted_effect_defaults_match_omitted_values() {
    let cases = default_equivalent_cases();
    let observed: std::collections::BTreeSet<_> = cases
        .iter()
        .map(|case| (case.tool.name(), case.field))
        .collect();
    let expected: std::collections::BTreeSet<_> = accepted_field_evidence()
        .into_iter()
        .filter(|evidence| evidence.oracle == AcceptedFieldOracle::DefaultEquivalent)
        .flat_map(|evidence| {
            evidence
                .fields
                .iter()
                .copied()
                .map(move |field| (evidence.tool.name(), field))
        })
        .collect();
    assert_eq!(observed, expected);
    assert_eq!(cases.len(), observed.len(), "duplicate default oracle case");

    for case in cases {
        let outcome = match case.tool {
            VerticalTool::RepoIndex => {
                FakeOutcome::RepositoryIndex(Ok(RepositoryIndexPortResponse::new(
                    RepositoryIndex {
                        repository: repository(),
                        operation: operation(),
                        semantic_operation: None,
                        mode: client::RepositoryIndexMode::Structural,
                        selected_analysis_mode: None,
                        state: ClientOperationState::Succeeded,
                        revision: 8,
                        parent_generation: None,
                        published_generation: Some(generation()),
                        discovered_inputs: 1,
                        indexed_files: 1,
                        extracted_files: 0,
                        entities: 1,
                        elapsed_micros: 1,
                        estimated_disk_bytes: 1,
                        diagnostics: Vec::new(),
                    },
                    IndexPlanSummary {
                        scope: IndexPlanScope::Repository,
                        mode: IndexMode::Structural,
                        providers: vec!["treesitter-rust".to_owned()],
                        parent_generation: RequiredNullable(None),
                        estimated_disk_bytes: 1,
                    },
                    Vec::new(),
                )))
            }
            VerticalTool::RepoList => FakeOutcome::RepositoryList(Ok(RepositoryList {
                repositories: vec![RepositoryListEntry {
                    repository_id: repository(),
                    active_generation: generation(),
                    languages: vec!["rust".to_owned()],
                    structural_freshness: "current".to_owned(),
                    semantic_freshness: "current".to_owned(),
                    state: "ready".to_owned(),
                }],
            })),
            _ => FakeOutcome::RepositoryStatus(Ok(repository_status_response())),
        };
        let harness = Harness::new(outcome);
        let omitted = execute(&harness.executor, case.tool, case.arguments.clone())
            .await
            .unwrap_or_else(|error| {
                panic!("{} omitted default failed: {error:?}", case.tool.name())
            });
        let Value::Object(mut explicit_arguments) = case.arguments else {
            panic!("default-equivalence arguments are objects");
        };
        explicit_arguments.insert(case.field.to_owned(), case.explicit_default);
        let mut explicit = execute(
            &harness.executor,
            case.tool,
            Value::Object(explicit_arguments),
        )
        .await
        .unwrap_or_else(|error| {
            panic!(
                "{} explicit default {} failed: {error:?}",
                case.tool.name(),
                case.field
            )
        });
        let mut omitted = omitted;
        normalize_measured_usage(&mut explicit);
        normalize_measured_usage(&mut omitted);
        assert_eq!(
            explicit,
            omitted,
            "{} explicit default {} must normalize like omission",
            case.tool.name(),
            case.field
        );
    }
}

fn accepted_explain_cases() -> Vec<(VerticalTool, Value)> {
    let repository_selector = || json!({"repository_id": repository()});
    vec![
        (
            VerticalTool::RepoStatus,
            json!({"repository": repository_selector(), "explain": true}),
        ),
        (VerticalTool::RepoList, json!({"explain": true})),
        (
            VerticalTool::CodeLocate,
            json!({"repository": repository_selector(), "query": "publish", "explain": true}),
        ),
        (
            VerticalTool::SymbolExplain,
            json!({"repository": repository_selector(), "symbol_ids": [symbol()], "explain": true}),
        ),
        (
            VerticalTool::SymbolRelationships,
            json!({"repository": repository_selector(), "symbol_ids": [symbol()], "relations": ["calls"], "explain": true}),
        ),
        (
            VerticalTool::FlowTrace,
            json!({"repository": repository_selector(), "from": {"symbol_id": symbol()}, "relations": ["calls"], "explain": true}),
        ),
        (
            VerticalTool::ChangeImpact,
            json!({"repository": repository_selector(), "change": {"symbol_ids": [symbol()]}, "explain": true}),
        ),
        (
            VerticalTool::TestsSelect,
            json!({"repository": repository_selector(), "seeds": {"symbols": [symbol()]}, "explain": true}),
        ),
        (
            VerticalTool::ArchitectureOverview,
            json!({"repository": repository_selector(), "explain": true}),
        ),
        (
            VerticalTool::ArchitectureCycles,
            json!({"repository": repository_selector(), "projection": {"relations": ["calls"], "level": "symbol"}, "explain": true}),
        ),
        (
            VerticalTool::CodeDead,
            json!({"repository": repository_selector(), "explain": true}),
        ),
        (
            VerticalTool::HistoryCompare,
            json!({"repository": repository_selector(), "base": parent_generation(), "head": generation(), "explain": true}),
        ),
        (
            VerticalTool::PlanChange,
            json!({"repository": repository_selector(), "objective": "bug_fix", "objective_text": "fix the defect", "targets": [{"symbol_id": symbol()}], "explain": true}),
        ),
        (
            VerticalTool::ContextPack,
            json!({"repository": repository_selector(), "task": "fix a bug", "seeds": {"symbols": [symbol()]}, "token_budget": 1000, "explain": true}),
        ),
        (
            VerticalTool::SourceRead,
            json!({"repository": repository_selector(), "references": [{"source_ref": wire_source_reference(5, 10, 2, 2)}], "explain": true}),
        ),
        (
            VerticalTool::QueryBatch,
            json!({
                "repository": repository_selector(),
                "operations": [{
                    "id": "find",
                    "tool": "code.locate",
                    "arguments": {"query": "publish"}
                }],
                "explain": true
            }),
        ),
    ]
}

#[tokio::test]
async fn every_explain_oracle_returns_a_plan_without_a_subtool_call() {
    let cases = accepted_explain_cases();
    let observed: std::collections::BTreeSet<_> = cases
        .iter()
        .map(|(tool, _)| (tool.name(), "explain"))
        .collect();
    let expected: std::collections::BTreeSet<_> = accepted_field_evidence()
        .into_iter()
        .filter(|evidence| evidence.oracle == AcceptedFieldOracle::ExplainPlan)
        .flat_map(|evidence| {
            evidence
                .fields
                .iter()
                .copied()
                .map(move |field| (evidence.tool.name(), field))
        })
        .collect();
    assert_eq!(observed, expected);
    assert_eq!(cases.len(), observed.len(), "duplicate explain oracle");

    for (tool, arguments) in cases {
        let outcome = if tool == VerticalTool::RepoList {
            FakeOutcome::RepositoryList(Ok(RepositoryList {
                repositories: vec![RepositoryListEntry {
                    repository_id: repository(),
                    active_generation: generation(),
                    languages: vec!["rust".to_owned()],
                    structural_freshness: "current".to_owned(),
                    semantic_freshness: "current".to_owned(),
                    state: "ready".to_owned(),
                }],
            }))
        } else {
            FakeOutcome::RepositoryStatus(Ok(repository_status_response()))
        };
        let harness = Harness::new(outcome);
        let output = execute(&harness.executor, tool, arguments)
            .await
            .unwrap_or_else(|error| panic!("{} explain failed: {error:?}", tool.name()));
        let output = Value::Object(output);
        assert!(
            output
                .pointer("/data/explanation")
                .is_some_and(Value::is_object),
            "{} explain output omitted the plan",
            tool.name()
        );
        assert_eq!(
            harness.call_count.load(Ordering::Relaxed),
            1,
            "{} explain performed more than its metadata lookup",
            tool.name()
        );
        let expected_metadata_call = if tool == VerticalTool::RepoList {
            matches!(harness.only_call(), ObservedCall::RepositoryList(_))
        } else {
            matches!(harness.only_call(), ObservedCall::RepositoryStatus(_))
        };
        assert!(
            expected_metadata_call,
            "{} explain invoked a subtool",
            tool.name()
        );
        if tool == VerticalTool::ContextPack {
            let serialized =
                serde_json::to_vec(&output).expect("context explain response serializes");
            let measured = rootlight_mcp_contract::accounting::estimate_tokens(serialized.len());
            assert_eq!(output["usage"]["json_bytes"], json!(serialized.len()));
            assert_eq!(output["usage"]["estimated_tokens"], json!(measured));
            assert_eq!(
                output["data"]["token_accounting"]["estimated_total"],
                json!(measured)
            );
            let by_section = output["data"]["token_accounting"]["by_section"]
                .as_object()
                .expect("context accounting exposes sections");
            let section_total = by_section
                .values()
                .map(|value| value.as_u64().expect("section tokens are integers"))
                .sum::<u64>();
            assert_eq!(section_total, measured);
            assert!(measured <= 1_000);
        }
    }
}

#[tokio::test]
async fn expanded_response_profiles_execute_with_exact_public_accounting() {
    let expanded_tools = [
        VerticalTool::CodeLocate,
        VerticalTool::SymbolExplain,
        VerticalTool::SymbolRelationships,
        VerticalTool::FlowTrace,
        VerticalTool::ChangeImpact,
        VerticalTool::TestsSelect,
        VerticalTool::ArchitectureOverview,
        VerticalTool::ArchitectureCycles,
        VerticalTool::CodeDead,
        VerticalTool::PlanChange,
    ];

    for (tool, arguments) in accepted_explain_cases()
        .into_iter()
        .filter(|(tool, _)| expanded_tools.contains(tool))
    {
        for profile in ["standard", "evidence"] {
            let Value::Object(mut arguments) = arguments.clone() else {
                panic!("accepted explain arguments are objects");
            };
            let field = if matches!(
                tool,
                VerticalTool::ChangeImpact | VerticalTool::TestsSelect | VerticalTool::PlanChange
            ) {
                "profile"
            } else {
                "response_profile"
            };
            arguments.insert(field.to_owned(), json!(profile));

            let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(
                repository_status_response(),
            )));
            let output = execute(&harness.executor, tool, Value::Object(arguments))
                .await
                .unwrap_or_else(|error| {
                    panic!("{} {profile} profile failed: {error:?}", tool.name())
                });
            let serialized = serde_json::to_vec(&Value::Object(output.clone()))
                .expect("profiled response serializes");

            assert_eq!(
                output["usage"]["json_bytes"],
                u64::try_from(serialized.len()).expect("test response size fits u64"),
                "{} {profile} byte accounting drifted",
                tool.name()
            );
            assert_eq!(
                output["usage"]["estimated_tokens"],
                rootlight_mcp_contract::accounting::estimate_tokens(serialized.len()),
                "{} {profile} token accounting drifted",
                tool.name()
            );
            assert_eq!(
                harness.call_count.load(Ordering::Relaxed),
                1,
                "{} {profile} explain performed more than its metadata lookup",
                tool.name()
            );
        }
    }
}

#[tokio::test]
async fn accepted_effect_code_locate_controls_change_the_normalized_request() {
    let harness = Harness::new(FakeOutcome::CodeLocate(Ok(locate_response())));
    let base = json!({
        "repository": {"repository_id": repository()},
        "query": "publish"
    });
    for arguments in [
        base.clone(),
        json!({
            "repository": {"repository_id": repository()},
            "query": "publish",
            "search_modes": ["exact"]
        }),
        json!({
            "repository": {"repository_id": repository()},
            "query": "publish",
            "languages": ["Rust", "python"]
        }),
        json!({
            "repository": {"repository_id": repository()},
            "query": "publish",
            "scope": {"paths": ["tests/integration", "src"]}
        }),
        json!({
            "repository": {"repository_id": repository()},
            "query": "publish",
            "max_results": 7
        }),
        json!({
            "repository": {"repository_id": repository()},
            "query": "publish",
            "budget": {"max_results": 5}
        }),
    ] {
        execute(&harness.executor, VerticalTool::CodeLocate, arguments)
            .await
            .expect("accepted locate controls execute");
    }
    let calls = harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned");
    let requests: Vec<_> = calls
        .iter()
        .map(|call| {
            let ObservedCall::CodeLocate(request) = call else {
                panic!("expected only locate requests");
            };
            (
                request.mode(),
                request.languages().to_vec(),
                request.path_prefixes().to_vec(),
                request.maximum_results(),
            )
        })
        .collect();
    assert_eq!(
        requests,
        [
            (
                LocateMode::Text,
                Vec::<String>::new(),
                Vec::<String>::new(),
                20
            ),
            (LocateMode::Exact, Vec::new(), Vec::new(), 20),
            (
                LocateMode::Text,
                vec!["python".to_owned(), "rust".to_owned()],
                Vec::new(),
                20,
            ),
            (
                LocateMode::Text,
                Vec::new(),
                vec!["src".to_owned(), "tests/integration".to_owned()],
                20,
            ),
            (LocateMode::Text, Vec::new(), Vec::new(), 7),
            (LocateMode::Text, Vec::new(), Vec::new(), 5),
        ]
    );
}

#[tokio::test]
async fn accepted_effect_context_pack_token_budget_enforces_final_representation() {
    let registered: std::collections::BTreeSet<_> = accepted_field_evidence()
        .into_iter()
        .filter(|evidence| evidence.oracle == AcceptedFieldOracle::ContextRuntime)
        .flat_map(|evidence| {
            evidence
                .fields
                .iter()
                .copied()
                .map(move |field| (evidence.tool.name(), field))
        })
        .collect();
    assert_eq!(
        registered,
        std::collections::BTreeSet::from([
            ("context.pack", "diversity"),
            ("context.pack", "generation"),
            ("context.pack", "min_confidence"),
            ("context.pack", "repository"),
            ("context.pack", "response_profile"),
            ("context.pack", "sections"),
            ("context.pack", "seeds"),
            ("context.pack", "source_policy"),
            ("context.pack", "task"),
            ("context.pack", "token_budget"),
        ])
    );

    let mut response = explain_response(source_reference(4, 12, 2, 2));
    response.result.symbols[0].signature = Some("x".repeat(2_400));
    let harness = Harness::new(FakeOutcome::SymbolExplain(Ok(response)));
    let execute_with_budget = |token_budget| {
        execute(
            &harness.executor,
            VerticalTool::ContextPack,
            json!({
                "repository": {"repository_id": repository()},
                "task": "fix the duplicate payment bug",
                "seeds": {"symbols": [symbol()]},
                "token_budget": token_budget
            }),
        )
    };
    let smaller = execute_with_budget(500)
        .await
        .expect_err("smaller budget cannot fit the truthful final envelope");
    assert_eq!(
        smaller
            .public_error()
            .expect("budget exhaustion is checked")
            .code(),
        ErrorCode::BudgetExceeded
    );
    let larger: ContextPackOutput = decode(
        execute_with_budget(4_500)
            .await
            .expect("larger accepted token budget executes"),
    );
    let ToolResponse::Success(larger) = larger else {
        panic!("expected larger context pack success");
    };
    assert_eq!(larger.data.items.len(), 1);
    assert!(!larger.truncated);
}

#[tokio::test]
async fn context_pack_public_cursor_resumes_once_without_duplicate_evidence() {
    let second_symbol = SymbolId::from_bytes([9; 20]);
    let mut response = explain_response(source_reference(4, 12, 2, 2));
    response.result.symbols[0].signature = Some("a".repeat(900));
    let mut second = response.result.symbols[0].clone();
    second.symbol = second_symbol;
    second.display_name = "publish_secondary".to_owned();
    second.signature = Some("b".repeat(900));
    second.definition = source_reference(20, 32, 4, 5);
    response.result.symbols.push(second);
    response.result.unresolved_symbols.clear();

    let harness = Harness::new(FakeOutcome::SymbolExplainPerRequest(Ok(response)));
    let base = json!({
        "repository": {"repository_id": repository()},
        "task": "explain the publishing path",
        "seeds": {"symbols": [symbol(), second_symbol]},
        "token_budget": 1_530
    });
    let first: ContextPackOutput = decode(
        execute(&harness.executor, VerticalTool::ContextPack, base.clone())
            .await
            .expect("first public context page succeeds"),
    );
    let ToolResponse::Success(first) = first else {
        panic!("expected first public context success");
    };
    let cursor = first
        .next_cursor
        .0
        .clone()
        .expect("first public page emits an authenticated cursor");
    assert_eq!(first.data.items.len(), 1);

    let mut resume = base;
    resume
        .as_object_mut()
        .expect("context arguments are an object")
        .insert("continuation".to_owned(), json!(cursor.as_str()));
    let second: ContextPackOutput = decode(
        execute(&harness.executor, VerticalTool::ContextPack, resume)
            .await
            .expect("public context continuation resumes"),
    );
    let ToolResponse::Success(second) = second else {
        panic!("expected second public context success");
    };
    assert_eq!(second.data.items.len(), 1);
    assert_ne!(
        first.data.items[0].symbol_id,
        second.data.items[0].symbol_id
    );
    assert!(second.next_cursor.0.is_none());
}

#[tokio::test]
async fn context_pack_identity_task_and_seed_branches_have_runtime_effects() {
    let context_arguments =
        |repository_id, generation_selector: Option<GenerationId>, task, seeds| {
            let mut arguments = json!({
                "repository": {"repository_id": repository_id},
                "task": task,
                "seeds": seeds,
                "token_budget": 4_500
            });
            if let Some(generation_selector) = generation_selector {
                arguments
                    .as_object_mut()
                    .expect("context fixture is an object")
                    .insert("generation".to_owned(), json!(generation_selector));
            }
            arguments
        };

    let base_identity = Harness::new(FakeOutcome::RepositoryStatus(Ok(
        repository_status_response(),
    )));
    execute(
        &base_identity.executor,
        VerticalTool::ContextPack,
        context_arguments(
            repository(),
            None,
            "fix a bug",
            json!({"symbols": [symbol()]}),
        ),
    )
    .await
    .expect("provider absence produces a truthful empty context pack");
    let base_identity_call = {
        let calls = base_identity
            .calls
            .lock()
            .expect("fake call recorder is not poisoned");
        let ObservedCall::RepositoryStatus(request) = &calls[0] else {
            panic!("context identity starts with repository status");
        };
        request.clone()
    };

    let mut alternate_status = repository_status_response();
    alternate_status.repository_id = alternate_repository();
    let alternate_repository_harness =
        Harness::new(FakeOutcome::RepositoryStatus(Ok(alternate_status)));
    execute(
        &alternate_repository_harness.executor,
        VerticalTool::ContextPack,
        context_arguments(
            alternate_repository(),
            None,
            "fix a bug",
            json!({"symbols": [symbol()]}),
        ),
    )
    .await
    .expect("provider absence produces a truthful empty context pack");
    let alternate_repository_call = {
        let calls = alternate_repository_harness
            .calls
            .lock()
            .expect("fake call recorder is not poisoned");
        let ObservedCall::RepositoryStatus(request) = &calls[0] else {
            panic!("context identity starts with repository status");
        };
        request.clone()
    };
    assert_ne!(
        base_identity_call.repository(),
        alternate_repository_call.repository()
    );

    let mut alternate_generation_status = repository_status_response();
    alternate_generation_status.resolved_generation = alternate_generation();
    alternate_generation_status.parent_generation = None;
    alternate_generation_status.structural_freshness = "superseded".to_owned();
    alternate_generation_status.semantic_freshness = "superseded".to_owned();
    alternate_generation_status.publication_state = "retained".to_owned();
    let alternate_generation_harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(
        alternate_generation_status,
    )));
    execute(
        &alternate_generation_harness.executor,
        VerticalTool::ContextPack,
        context_arguments(
            repository(),
            Some(alternate_generation()),
            "fix a bug",
            json!({"symbols": [symbol()]}),
        ),
    )
    .await
    .expect("provider absence produces a truthful empty context pack");
    let (alternate_generation_call, alternate_child_generation) = {
        let calls = alternate_generation_harness
            .calls
            .lock()
            .expect("fake call recorder is not poisoned");
        let ObservedCall::RepositoryStatus(request) = &calls[0] else {
            panic!("context identity starts with repository status");
        };
        let ObservedCall::SymbolExplain(child) = &calls[1] else {
            panic!("resolved retained identity is passed to the retrieval child");
        };
        (request.clone(), child.generation())
    };
    assert_ne!(
        base_identity_call.generation(),
        alternate_generation_call.generation()
    );
    assert_eq!(
        alternate_child_generation,
        ClientGenerationSelector::Generation(alternate_generation()),
        "agent identity must pin the exact resolved retained generation"
    );

    let execute_explain = |task: &'static str, seeds: Value| async move {
        let harness = Harness::new(FakeOutcome::RepositoryStatus(Ok(
            repository_status_response(),
        )));
        let output: ContextPackOutput = decode(
            execute(
                &harness.executor,
                VerticalTool::ContextPack,
                json!({
                    "repository": {"repository_id": repository()},
                    "task": task,
                    "seeds": seeds,
                    "token_budget": 1_000,
                    "explain": true
                }),
            )
            .await
            .expect("context explain fixture executes"),
        );
        let ToolResponse::Success(output) = output else {
            panic!("expected context pack success");
        };
        output.data.pack_id
    };
    let first_task = execute_explain("fix a bug", json!({"symbols": [symbol()]})).await;
    let second_task = execute_explain("review a bug", json!({"symbols": [symbol()]})).await;
    assert_ne!(first_task, second_task);

    let symbol_seed_harness = Harness::new(FakeOutcome::SymbolExplain(Ok(explain_response(
        source_reference(4, 12, 2, 2),
    ))));
    execute(
        &symbol_seed_harness.executor,
        VerticalTool::ContextPack,
        context_arguments(
            repository(),
            None,
            "fix a bug",
            json!({"symbols": [symbol()]}),
        ),
    )
    .await
    .expect("symbol-seeded context pack executes");
    let symbol_request = {
        let calls = symbol_seed_harness
            .calls
            .lock()
            .expect("fake call recorder is not poisoned");
        let ObservedCall::SymbolExplain(request) = &calls[1] else {
            panic!("context retrieval uses symbol explanation");
        };
        request.clone()
    };

    let test_seed_harness = Harness::new(FakeOutcome::SymbolExplain(Ok(explain_response(
        source_reference(4, 12, 2, 2),
    ))));
    execute(
        &test_seed_harness.executor,
        VerticalTool::ContextPack,
        context_arguments(
            repository(),
            None,
            "fix a bug",
            json!({"tests": [missing_symbol()]}),
        ),
    )
    .await
    .expect("test-seeded context pack executes");
    let test_request = {
        let calls = test_seed_harness
            .calls
            .lock()
            .expect("fake call recorder is not poisoned");
        let ObservedCall::SymbolExplain(request) = &calls[1] else {
            panic!("test seeds are materialized as symbol explanation anchors");
        };
        request.clone()
    };
    assert_eq!(symbol_request.symbols(), &[symbol()]);
    assert_eq!(test_request.symbols(), &[missing_symbol()]);
}

#[tokio::test]
async fn accepted_effect_query_advanced_controls_change_the_normalized_request() {
    let response = QueryAdvancedPortResponse::new(
        ClientAdvancedQuery {
            context: context(1, 0),
            columns: vec![ClientAdvancedColumn {
                name: "id".to_owned(),
                column_type: "symbol_id".to_owned(),
            }],
            rows: vec![json!({"id": "sym"})],
            plan: None,
            completeness: "complete".to_owned(),
            next_page_offset: None,
            execution_completeness: complete_execution(),
        },
        metadata("query-advanced-controls"),
    );
    let harness = Harness::new(FakeOutcome::QueryAdvanced(Ok(response)));
    let base = json!({
        "repository": {"repository_id": repository()},
        "query": {"op": "scan", "entity": "function"}
    });
    for arguments in [
        base,
        json!({
            "repository": {"repository_id": repository()},
            "query": {"op": "scan", "entity": "function"},
            "max_results": 7
        }),
        json!({
            "repository": {"repository_id": repository()},
            "query": {"op": "scan", "entity": "function"},
            "max_depth": 2
        }),
        json!({
            "repository": {"repository_id": repository()},
            "query": {"op": "scan", "entity": "function"},
            "cost_limit": 10_000_000
        }),
        json!({
            "repository": {"repository_id": repository()},
            "query": {"op": "scan", "entity": "function"},
            "explain": true
        }),
    ] {
        execute(&harness.executor, VerticalTool::QueryAdvanced, arguments)
            .await
            .expect("accepted advanced-query control executes");
    }
    let calls = harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned");
    let requests: Vec<_> = calls
        .iter()
        .map(|call| {
            let ObservedCall::QueryAdvanced(request) = call else {
                panic!("expected only advanced-query requests");
            };
            (
                request.max_results(),
                request.max_depth(),
                request.cost_limit(),
                request.explain(),
            )
        })
        .collect();
    assert_eq!(
        requests,
        [
            (None, None, None, None),
            (Some(7), None, None, None),
            (None, Some(2), None, None),
            (None, None, Some(10_000_000), None),
            (None, None, None, Some(true)),
        ]
    );
}

#[tokio::test]
async fn accepted_effect_query_batch_failure_policy_changes_scheduling() {
    let registered: std::collections::BTreeSet<_> = accepted_field_evidence()
        .into_iter()
        .filter(|evidence| evidence.oracle == AcceptedFieldOracle::BatchRuntime)
        .flat_map(|evidence| {
            evidence
                .fields
                .iter()
                .copied()
                .map(move |field| (evidence.tool.name(), field))
        })
        .collect();
    assert_eq!(
        registered,
        std::collections::BTreeSet::from([
            ("query.batch", "budget"),
            ("query.batch", "failure_policy"),
            ("query.batch", "operations"),
            ("query.batch", "repository"),
        ])
    );

    let arguments = |failure_policy: Option<&str>| {
        let mut arguments = json!({
            "repository": {"repository_id": repository()},
            "operations": [
                {
                    "id": "z_independent",
                    "tool": "code.locate",
                    "arguments": {"query": "publish"}
                },
                {
                    "id": "a_unavailable",
                    "tool": "symbol.relationships",
                    "arguments": {"symbol_ids": [symbol()], "relations": ["calls"]}
                }
            ]
        });
        if let Some(failure_policy) = failure_policy {
            arguments["failure_policy"] = json!(failure_policy);
        }
        arguments
    };
    let default_harness = batch_harness();
    let default: QueryBatchOutput = decode(
        execute(
            &default_harness.executor,
            VerticalTool::QueryBatch,
            arguments(None),
        )
        .await
        .expect("default batch policy executes"),
    );
    let fail_fast_harness = batch_harness();
    let fail_fast: QueryBatchOutput = decode(
        execute(
            &fail_fast_harness.executor,
            VerticalTool::QueryBatch,
            arguments(Some("fail_fast")),
        )
        .await
        .expect("fail-fast batch policy executes"),
    );
    let ToolResponse::Success(default) = default else {
        panic!("expected default batch success envelope");
    };
    let ToolResponse::Success(fail_fast) = fail_fast else {
        panic!("expected fail-fast batch success envelope");
    };
    assert_eq!(
        default.data.operation_results[0].status,
        BatchOperationStatus::Ok
    );
    assert_eq!(
        fail_fast.data.operation_results[0].status,
        BatchOperationStatus::NotRunFailFast
    );
    assert_eq!(default.data.operation_results.len(), 2);
    assert_eq!(fail_fast.data.operation_results.len(), 2);

    let mut alternate_status = repository_status_response();
    alternate_status.repository_id = alternate_repository();
    let alternate_harness = Harness::new(FakeOutcome::Batch {
        status: Box::new(Ok(alternate_status)),
        locate: executor_failure(),
    });
    execute(
        &alternate_harness.executor,
        VerticalTool::QueryBatch,
        json!({
            "repository": {"repository_id": alternate_repository()},
            "operations": [{
                "id": "find",
                "tool": "code.locate",
                "arguments": {"query": "publish"}
            }]
        }),
    )
    .await
    .expect("alternate batch identity remains operation-local");
    let calls = alternate_harness
        .calls
        .lock()
        .expect("fake call recorder is not poisoned");
    let ObservedCall::RepositoryStatus(identity) = &calls[0] else {
        panic!("batch identity resolution is the first daemon call");
    };
    assert_eq!(identity.repository(), alternate_repository());
}

fn aggregate_client_recovery(file: FileId) -> client::SourceReadRecovery {
    client::SourceReadRecovery {
        cause: rootlight_ir::AggregateSourceRecovery {
            source_inventory: ContentHash::from_bytes([9; 32]),
            members: 10,
            derived_members: 1,
            stage: rootlight_ir::AggregateCapacityStage::StructuralAppend,
            resource: rootlight_ir::AggregateCapacityResource::Entities,
            observed: 11,
            limit: 10,
            text_snapshot_bytes: 8192,
        },
        files: vec![client::SourceRecoveryFile {
            file,
            text_search: client::SourceTextSearchCoverage::WholeSourceProjection,
        }],
    }
}

#[test]
fn aggregate_recovery_analysis_claims_stay_unknown_and_tier_d() {
    let recovery = aggregate_client_recovery(FileId::from_bytes([5; 20]));
    let mut value = context(1, 0);
    value.tier = client::AnalysisTier::TierD;
    value.coverage_status = client::CoverageStatus::Unknown;
    assert!(
        source_recovery::validate_analysis(
            Some(&recovery),
            &value,
            [client::AnalysisTier::TierD].into_iter()
        )
        .is_ok()
    );
    for mutation in 0..3 {
        let mut invalid = value.clone();
        let mut tier = client::AnalysisTier::TierD;
        match mutation {
            0 => invalid.tier = client::AnalysisTier::TierC,
            1 => invalid.coverage_status = client::CoverageStatus::Complete,
            _ => tier = client::AnalysisTier::TierC,
        }
        assert!(
            source_recovery::validate_analysis(Some(&recovery), &invalid, [tier].into_iter())
                .is_err()
        );
    }
    let ordinary = context(1, 0);
    assert!(
        source_recovery::validate_analysis(None, &ordinary, [ordinary.tier].into_iter()).is_ok()
    );
}

#[test]
fn aggregate_recovery_attachment_checks_the_actual_mapped_chunk_files() {
    let source = source_reference(4, 12, 2, 2);
    let source_ref = client_source_ref(&source).unwrap();
    let mut output = Map::from_iter([(
        "data".into(),
        serde_json::json!({
            "chunks": [{"source_ref": source_ref, "content": "xxxxxxxx"}],
        }),
    )]);
    let original_chunk = output["data"]["chunks"].clone();
    source_recovery::attach(&mut output, Some(aggregate_client_recovery(source.file()))).unwrap();
    assert_eq!(output["data"]["chunks"], original_chunk);
    assert!(output["data"].get("source_recovery").is_some());
    let mut invalid = aggregate_client_recovery(FileId::from_bytes([8; 20]));
    assert!(source_recovery::attach(&mut output, Some(invalid.clone())).is_err());
    invalid.files = vec![
        client::SourceRecoveryFile {
            file: source.file(),
            text_search: client::SourceTextSearchCoverage::MetadataOnlyCaptured,
        };
        2
    ];
    assert!(source_recovery::attach(&mut output, Some(invalid)).is_err());
}

#[test]
fn aggregate_recovery_retained_batch_error_selects_standalone_version() {
    let error = source_recovery::retained_contract_error();
    let error = error.public_error().unwrap();
    assert_eq!(error.code(), ErrorCode::ProtocolMismatch);
    assert_eq!(error.message(), "tool contract version is unsupported");
    assert_eq!(error.next_actions(), &[NextAction::SelectSupportedVersion]);
    assert_eq!(
        error
            .details()
            .get(&DetailKey::parse("supported_version").unwrap()),
        Some(&PublicValue::Label(SafeLabel::parse("1.4").unwrap()))
    );
}
