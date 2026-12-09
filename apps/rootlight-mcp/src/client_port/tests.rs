//! Focused tests for native MCP-to-daemon request and metadata mapping.
//!
//! A typed fake pins exact client calls while the real executor validates the
//! complete five-tool output contract and source-free failure classes.

use std::{
    path::Path,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use rootlight_client::{
    AdvancedColumn, AdvancedQuery, AnalysisTier as ClientAnalysisTier, ArchitectureCycles,
    ArchitectureCyclesOptions, ArchitectureOverview, ArchitectureOverviewOptions, ChangeImpact,
    ChangeImpactRiskSummary, ClientError, CodeDead, CodeDeadEntryPointSummary, CodeDeadOptions,
    CodeLocate, ContinuationAvailability, CoverageGap, CoverageStatus, CycleProjection, FlowTrace,
    FlowTraceFrontier, FlowTraceProjection, GenerationSelector, HistoryArchitectureDelta,
    HistoryCompare, HistoryCompareScope, HistoryMatchedStates, HistoryRevisionSelector, LocateHit,
    LocateMode, LogicalSnapshotIdentity as ClientLogicalSnapshotIdentity, OperationKind,
    OperationStage, OperationState, PlanChange, PlanChangeContext, PlanChangeContextPack,
    PlanChangeImpactSummary, QueryContext, QueryFreshness, QueryUsage, RecoveryClass,
    RepositoryCatalogEntry, RepositoryCatalogFreshness, RepositoryCatalogPage,
    RepositoryCatalogPageRequest, RepositoryCatalogSnapshotId, RepositoryCatalogState,
    RepositoryCoverageEntry, RepositoryIndex, RepositoryIndexAnalysisMode,
    RepositoryIndexDiagnostic, RepositoryIndexMode, RepositoryOperationAction,
    RepositoryOperationStatus, RepositoryStatus, RepositoryStatusRequest, RequestOptions,
    RequestTimeout, ResultCompleteness, ResultCompletenessState, SourceChunk, SourceRead,
    SourceReference, SourceTextReadOptions as ClientSourceTextReadOptions, SourceTextReadResult,
    SymbolExplain, SymbolExplanation, SymbolRelationships, TestsSelect,
    TestsSelectCoverageStrategy,
};
use rootlight_ids::{ContentHash, FileId, GenerationId, OperationId, RepositoryId, SymbolId};
use rootlight_ir::CoverageStatus as ContractCoverageStatus;
use rootlight_mcp_contract::{
    ErrorCode, ExposureProfile, OperationStatusOutput, PublicError, RepoIndexOutput, ToolResponse,
    VerticalTool,
    change::{ChangeImpactOutput, TestsSelectOutput},
    conditional_activity::{CodeLocateDataV1_10, SourceReadDataV1_2},
    vertical::{
        AnalysisTier, LanguageCoverage, OperationStatusToolResponse, OperationToolResponse,
        ReadEnvelope, SymbolExplainOutput,
    },
};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use tokio::sync::watch;

use super::{
    AsyncClientFuture, AsyncFirstSliceClient, AuthorizedRepositoryRoot, FIRST_SLICE_PROVIDER,
    NativeFirstSliceClientPort, PROJECT_SEMANTICS_PROVIDER, UnavailableFirstSliceClientPort,
    coverage_gap_warning, locate_languages, map_client_error, map_operation_client_error,
    read_metadata, service_languages, service_read_metadata, source_languages, symbol_languages,
};
use crate::{
    ClientPortError, FirstSliceClientPort, FirstSliceToolExecutor, RepositoryStatusPortRequest,
    RequestCancellation, ToolExecutionFailure, ToolExecutor,
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    RepositoryIndex {
        root: String,
        operation: OperationId,
        detached: bool,
        mode: RepositoryIndexMode,
        timeout: RequestTimeout,
    },
    OperationStatus {
        operation: OperationId,
        action: RepositoryOperationAction,
        wait_ms: Option<u32>,
        after_revision: Option<u64>,
        timeout: RequestTimeout,
    },
    CodeLocate {
        repository: RepositoryId,
        generation: GenerationSelector,
        query: String,
        mode: LocateMode,
        languages: Vec<String>,
        path_prefixes: Vec<String>,
        kinds: Option<Vec<String>>,
        maximum_results: u32,
        page_offset: u64,
        options: RequestOptions,
    },
    SymbolExplain {
        repository: RepositoryId,
        generation: GenerationSelector,
        symbols: Vec<SymbolId>,
        projection: rootlight_client::SymbolExplainProjection,
        options: RequestOptions,
    },
    SourceRead {
        repository: RepositoryId,
        generation: GenerationSelector,
        references: Vec<SourceReference>,
        projection: rootlight_client::SourceReadOptions,
        options: RequestOptions,
    },
    RepositoryCatalogPage {
        request: RepositoryCatalogPageRequest,
        timeout: RequestTimeout,
    },
    RepositoryStatus {
        repository: RepositoryId,
        generation: GenerationSelector,
        timeout: RequestTimeout,
    },
    SymbolRelationships {
        repository: RepositoryId,
        generation: GenerationSelector,
        seeds: Vec<SymbolId>,
        relations: Vec<String>,
        direction: Option<String>,
        min_confidence: Option<u16>,
        max_results: Option<u16>,
        page_offset: u64,
        options: RequestOptions,
    },
    FlowTrace {
        repository: RepositoryId,
        generation: GenerationSelector,
        from: SymbolId,
        to: Option<SymbolId>,
        relations: Vec<String>,
        direction: Option<String>,
        max_depth: Option<u8>,
        max_paths: Option<u16>,
        min_confidence: Option<u16>,
        cross_repository: bool,
        options: RequestOptions,
    },
    ArchitectureCycles {
        repository: RepositoryId,
        generation: GenerationSelector,
        relations: Vec<String>,
        min_size: Option<u8>,
        max_cycles: Option<u16>,
        include_self_cycles: Option<bool>,
        contract: ArchitectureCyclesOptions,
        options: RequestOptions,
    },
    CodeDead {
        repository: RepositoryId,
        generation: GenerationSelector,
        entry_point_policy: Option<String>,
        include_exported: Option<bool>,
        include_tests: Option<bool>,
        min_confidence: Option<u16>,
        max_candidates: Option<u16>,
        contract: CodeDeadOptions,
        options: RequestOptions,
    },
    ArchitectureOverview {
        repository: RepositoryId,
        generation: GenerationSelector,
        views: Vec<String>,
        max_components: Option<u16>,
        include_edges: Option<bool>,
        min_confidence: Option<u16>,
        contract: ArchitectureOverviewOptions,
        options: RequestOptions,
    },
    TestsSelect {
        repository: RepositoryId,
        generation: GenerationSelector,
        seeds: Vec<SymbolId>,
        test_kinds: Vec<String>,
        filters: rootlight_client::TestsSelectFilters,
        max_tests: Option<u16>,
        include_commands: Option<bool>,
        options: RequestOptions,
    },
    ChangeImpact {
        repository: RepositoryId,
        generation: GenerationSelector,
        changed_symbols: Vec<SymbolId>,
        changed_paths: Vec<String>,
        impact_options: rootlight_client::ChangeImpactOptions,
        max_depth: Option<u8>,
        min_confidence: Option<u16>,
        include_tests: Option<bool>,
        max_dependents: Option<u16>,
        options: RequestOptions,
    },
    PlanChange {
        repository: RepositoryId,
        generation: GenerationSelector,
        objective: String,
        objective_text: String,
        target_symbols: Vec<SymbolId>,
        target_files: Vec<FileId>,
        constraints: Vec<String>,
        change_context: Option<PlanChangeContext>,
        max_steps: Option<u8>,
        options: RequestOptions,
    },
    HistoryCompare {
        repository: RepositoryId,
        base: HistoryRevisionSelector,
        head: HistoryRevisionSelector,
        scope: HistoryCompareScope,
        change_kinds: Vec<String>,
        include_unchanged_context: bool,
        max_results: Option<u16>,
        options: RequestOptions,
    },
    QueryAdvanced {
        repository: RepositoryId,
        generation: GenerationSelector,
        query_ast: String,
        explain: Option<bool>,
        max_results: Option<u16>,
        max_depth: Option<u8>,
        cost_limit: Option<u64>,
        page_offset: u64,
        options: RequestOptions,
    },
}

#[derive(Clone, Default)]
struct FakeAsyncClient {
    calls: Arc<Mutex<Vec<Call>>>,
    index_error: Arc<Mutex<Option<ClientError>>>,
    index_state: Option<OperationState>,
    deep_rebuild: bool,
    resolve_symbols: bool,
}

fn complete_execution() -> ResultCompleteness {
    ResultCompleteness {
        state: ResultCompletenessState::Complete,
        limiting_resources: Vec::new(),
        continuation: ContinuationAvailability::NotApplicable,
        guidance: Vec::new(),
    }
}

impl FakeAsyncClient {
    fn with_pending_index() -> Self {
        Self {
            index_state: Some(OperationState::Running),
            ..Self::default()
        }
    }

    fn with_resolved_symbols() -> Self {
        Self {
            resolve_symbols: true,
            ..Self::default()
        }
    }

    fn with_deep_rebuild() -> Self {
        Self {
            deep_rebuild: true,
            ..Self::default()
        }
    }

    fn record(&self, call: Call) {
        self.calls
            .lock()
            .expect("fake call recorder is not poisoned")
            .push(call);
    }
}

impl AsyncFirstSliceClient for FakeAsyncClient {
    fn prepare(&self) -> AsyncClientFuture<()> {
        Box::pin(async { Ok(()) })
    }

    fn repository_index(
        &self,
        root: String,
        operation: OperationId,
        detached: bool,
        mode: RepositoryIndexMode,
        timeout: RequestTimeout,
    ) -> AsyncClientFuture<RepositoryIndex> {
        self.record(Call::RepositoryIndex {
            root,
            operation,
            detached,
            mode,
            timeout,
        });
        if let Some(error) = self.index_error.lock().expect("index error locks").take() {
            return Box::pin(async move { Err(error) });
        }
        let selected_mode = match mode {
            RepositoryIndexMode::Auto => RepositoryIndexMode::Structural,
            RepositoryIndexMode::Structural => RepositoryIndexMode::Structural,
            RepositoryIndexMode::Deep => RepositoryIndexMode::Deep,
            RepositoryIndexMode::Rebuild => RepositoryIndexMode::Rebuild,
        };
        let selected_analysis_mode = match selected_mode {
            RepositoryIndexMode::Rebuild if self.deep_rebuild => {
                Some(RepositoryIndexAnalysisMode::Deep)
            }
            RepositoryIndexMode::Rebuild => Some(RepositoryIndexAnalysisMode::Structural),
            RepositoryIndexMode::Auto
            | RepositoryIndexMode::Structural
            | RepositoryIndexMode::Deep => None,
        };
        let state = self.index_state.unwrap_or(OperationState::Succeeded);
        Box::pin(async move {
            Ok(RepositoryIndex {
                repository: repository(),
                operation,
                semantic_operation: None,
                mode: selected_mode,
                selected_analysis_mode,
                state,
                revision: 2,
                parent_generation: Some(parent_generation()),
                published_generation: (state == OperationState::Succeeded).then(generation),
                discovered_inputs: 1,
                indexed_files: 1,
                extracted_files: 0,
                entities: 1,
                elapsed_micros: 10,
                estimated_disk_bytes: 4_096,
                diagnostics: vec![RepositoryIndexDiagnostic {
                    code: "syntax-error-recovery".to_owned(),
                    message: "parser reported syntax-error-recovery".to_owned(),
                }],
            })
        })
    }

    fn operation_status(
        &self,
        operation: OperationId,
        action: RepositoryOperationAction,
        wait_ms: Option<u32>,
        after_revision: Option<u64>,
        timeout: RequestTimeout,
    ) -> AsyncClientFuture<RepositoryOperationStatus> {
        self.record(Call::OperationStatus {
            operation,
            action,
            wait_ms,
            after_revision,
            timeout,
        });
        Box::pin(async move {
            Ok(RepositoryOperationStatus {
                operation: rootlight_client::OperationStatus {
                    operation,
                    state: OperationState::Running,
                    revision: 4,
                    completed_units: 1,
                    total_units: 2,
                    error: None,
                    kind: OperationKind::RepositoryIndex,
                    stage: OperationStage::Executing,
                    plan_hash: [4; 32],
                    detached: true,
                    cancellation_requested: false,
                    deadline_unix_ms: None,
                    lease_expires_unix_ms: None,
                    recovery_class: RecoveryClass::NotApplicable,
                },
                published_generation: None,
                semantic_operation: None,
                started_unix_ms: 1_700_000_000_000,
                peak_rss_bytes: 0,
                written_bytes: 0,
                files_examined: 1,
                bytes_examined: 16,
                index_stage: "discovery".to_owned(),
                retry_after_ms: Some(10),
                planning: None,
                evidence: None,
            })
        })
    }

    fn code_locate(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        query: String,
        mode: LocateMode,
        languages: Vec<String>,
        path_prefixes: Vec<String>,
        kinds: Option<Vec<String>>,
        maximum_results: u32,
        page_offset: u64,
        options: RequestOptions,
    ) -> AsyncClientFuture<CodeLocate> {
        self.record(Call::CodeLocate {
            repository,
            generation,
            query,
            mode,
            languages,
            path_prefixes,
            kinds,
            maximum_results,
            page_offset,
            options,
        });
        Box::pin(async move {
            let mut context = query_context(repository, generation, true);
            context.semantic_freshness = rootlight_client::QueryFreshness::Stale;
            Ok(CodeLocate {
                conditional_activity: Vec::new(),
                context,
                hits: Vec::new(),
                matched_candidates: 0,
                truncated: false,
                next_page_offset: None,
                execution_completeness: complete_execution(),
            })
        })
    }

    fn symbol_explain(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        symbols: Vec<SymbolId>,
        projection: rootlight_client::SymbolExplainProjection,
        options: RequestOptions,
    ) -> AsyncClientFuture<SymbolExplain> {
        self.record(Call::SymbolExplain {
            repository,
            generation,
            symbols: symbols.clone(),
            projection,
            options,
        });
        let resolve_symbols = self.resolve_symbols;
        Box::pin(async move {
            let resolves_active_generation = matches!(generation, GenerationSelector::Active);
            let (symbols, unresolved_symbols) = if resolve_symbols {
                (
                    symbols
                        .into_iter()
                        .map(|symbol| SymbolExplanation {
                            symbol,
                            kind: "function".to_owned(),
                            display_name: "fixture".to_owned(),
                            qualified_name: "crate::fixture".to_owned(),
                            signature: None,
                            definition: source_reference(),
                            outbound_exact: 0,
                            outbound_candidates: 0,
                            inbound_exact: 0,
                            inbound_candidates: 0,
                            references_exact: 1,
                            container: None,
                            relation_samples: Vec::new(),
                            source_preview: None,
                            section_gaps: Vec::new(),
                            provider: FIRST_SLICE_PROVIDER.to_owned(),
                            evidence: "parser".to_owned(),
                            language: "rust".to_owned(),
                            tier: ClientAnalysisTier::TierB,
                            confidence: 1_000,
                            provenance_frontend_version: None,
                            provenance_rule: None,
                        })
                        .collect(),
                    Vec::new(),
                )
            } else {
                (Vec::new(), symbols)
            };
            Ok(SymbolExplain {
                context: query_context(repository, generation, resolves_active_generation),
                symbols,
                unresolved_symbols,
                truncated: false,
                execution_completeness: complete_execution(),
            })
        })
    }

    fn source_read(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        references: Vec<SourceReference>,
        projection: rootlight_client::SourceReadOptions,
        options: RequestOptions,
    ) -> AsyncClientFuture<SourceRead> {
        self.record(Call::SourceRead {
            repository,
            generation,
            references: references.clone(),
            projection,
            options,
        });
        Box::pin(async move {
            let chunks = references
                .into_iter()
                .map(|source| SourceChunk {
                    extracted_from: None,
                    source,
                    path: "src/lib.rs".to_owned(),
                    start_byte: 0,
                    end_byte: 0,
                    start_line: projection.include_line_numbers.then_some(1),
                    end_line: projection.include_line_numbers.then_some(1),
                    content: Vec::new(),
                    encoding: projection.encoding,
                    content_hash: content_hash(),
                    language: "rust".to_owned(),
                    tier: ClientAnalysisTier::TierB,
                    generated: false,
                })
                .collect();
            let mut context = query_context(repository, generation, true);
            context.coverage_gaps = vec![CoverageGap {
                reason: "unsupported".to_owned(),
                language: Some("css".to_owned()),
                files: 4,
            }];
            Ok(SourceRead {
                source_recovery: None,
                conditional_activity: Vec::new(),
                context,
                chunks,
                total_source_bytes: 0,
                truncated: false,
                execution_completeness: complete_execution(),
            })
        })
    }

    fn source_read_lossless_text(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        references: Vec<SourceReference>,
        projection: ClientSourceTextReadOptions,
        options: RequestOptions,
    ) -> AsyncClientFuture<SourceTextReadResult> {
        let future = self.source_read(
            repository,
            generation,
            references,
            rootlight_client::SourceReadOptions {
                context_lines_before: projection.context_lines_before,
                context_lines_after: projection.context_lines_after,
                merge_overlaps: projection.merge_overlaps,
                include_line_numbers: projection.include_line_numbers,
                encoding: rootlight_client::SourceEncoding::Utf8,
            },
            options,
        );
        Box::pin(async move {
            let legacy = future.await?;
            let chunks = legacy
                .chunks
                .into_iter()
                .map(|chunk| {
                    Ok(rootlight_client::SourceTextChunk {
                        extracted_from: chunk.extracted_from,
                        source: chunk.source,
                        path: chunk.path,
                        start_byte: chunk.start_byte,
                        end_byte: chunk.end_byte,
                        start_line: chunk.start_line,
                        end_line: chunk.end_line,
                        content: String::from_utf8(chunk.content)
                            .map_err(|_| ClientError::InvalidResponseCorrelation)?,
                        physical_encoding: rootlight_client::SourceTextEncoding::Utf8,
                        content_hash: chunk.content_hash,
                        language: chunk.language,
                        tier: chunk.tier,
                        generated: chunk.generated,
                    })
                })
                .collect::<Result<Vec<_>, ClientError>>()?;
            Ok(SourceTextReadResult {
                source_recovery: legacy.source_recovery,
                context: legacy.context,
                chunks,
                total_source_bytes: legacy.total_source_bytes,
                total_text_bytes: legacy.total_source_bytes,
                truncated: legacy.truncated,
                execution_completeness: legacy.execution_completeness,
                conditional_activity: legacy.conditional_activity,
            })
        })
    }

    fn repository_catalog_page(
        &self,
        request: RepositoryCatalogPageRequest,
        timeout: RequestTimeout,
    ) -> AsyncClientFuture<RepositoryCatalogPage> {
        let snapshot_id = request
            .snapshot_id()
            .unwrap_or(RepositoryCatalogSnapshotId::from_bytes([8; 32]));
        self.record(Call::RepositoryCatalogPage { request, timeout });
        Box::pin(async move {
            Ok(RepositoryCatalogPage {
                repositories: vec![RepositoryCatalogEntry {
                    repository_id: repository(),
                    display_name: "fixture".to_owned(),
                    alias: None,
                    root_path: None,
                    active_generation: Some(generation()),
                    generation_count: 1,
                    state: RepositoryCatalogState::Ready,
                    languages: vec!["rust".to_owned()],
                    structural_freshness: RepositoryCatalogFreshness::Current,
                    semantic_freshness: RepositoryCatalogFreshness::Current,
                    coverage: Vec::new(),
                }],
                snapshot_id,
                next_after: None,
                total_count: Some(1),
                truncated: false,
                sort_version: 1,
            })
        })
    }

    fn repository_status(
        &self,
        request: RepositoryStatusRequest,
        timeout: RequestTimeout,
    ) -> AsyncClientFuture<RepositoryStatus> {
        self.record(Call::RepositoryStatus {
            repository: request.repository(),
            generation: request.generation(),
            timeout,
        });
        Box::pin(async move {
            Ok(RepositoryStatus {
                repository_id: request.repository(),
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
                    hash: content_hash(),
                }),
                coverage: vec![RepositoryCoverageEntry {
                    language: "rust".to_owned(),
                    tier: "tier_a".to_owned(),
                    status: "complete".to_owned(),
                    discovered_files: 1,
                    indexed_files: 1,
                }],
                operations: Vec::new(),
            })
        })
    }

    fn symbol_relationships(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        seeds: Vec<SymbolId>,
        relations: Vec<String>,
        direction: Option<String>,
        min_confidence: Option<u16>,
        max_results: Option<u16>,
        page_offset: u64,
        options: RequestOptions,
    ) -> AsyncClientFuture<SymbolRelationships> {
        self.record(Call::SymbolRelationships {
            repository,
            generation,
            seeds,
            relations,
            direction,
            min_confidence,
            max_results,
            page_offset,
            options,
        });
        Box::pin(async move {
            Ok(SymbolRelationships {
                context: query_context(repository, generation, true),
                groups: Vec::new(),
                returned_edges: 0,
                total_edges: 0,
                exact: true,
                truncated: false,
                next_page_offset: None,
                execution_completeness: complete_execution(),
            })
        })
    }

    fn flow_trace(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        from: SymbolId,
        to: Option<SymbolId>,
        relations: Vec<String>,
        direction: Option<String>,
        max_depth: Option<u8>,
        max_paths: Option<u16>,
        min_confidence: Option<u16>,
        cross_repository: bool,
        options: RequestOptions,
    ) -> AsyncClientFuture<FlowTrace> {
        self.record(Call::FlowTrace {
            repository,
            generation,
            from,
            to,
            relations: relations.clone(),
            direction,
            max_depth,
            max_paths,
            min_confidence,
            cross_repository,
            options,
        });
        Box::pin(async move {
            Ok(FlowTrace {
                context: query_context(repository, generation, true),
                paths: Vec::new(),
                frontier: FlowTraceFrontier {
                    reached_nodes: 1,
                    examined_edges: 0,
                    truncated: false,
                    unresolved_boundaries: 0,
                },
                projection: FlowTraceProjection {
                    relations,
                    min_confidence: min_confidence.unwrap_or(0),
                },
                execution_completeness: complete_execution(),
            })
        })
    }

    fn architecture_cycles(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        relations: Vec<String>,
        min_size: Option<u8>,
        max_cycles: Option<u16>,
        include_self_cycles: Option<bool>,
        contract: ArchitectureCyclesOptions,
        options: RequestOptions,
    ) -> AsyncClientFuture<ArchitectureCycles> {
        self.record(Call::ArchitectureCycles {
            repository,
            generation,
            relations: relations.clone(),
            min_size,
            max_cycles,
            include_self_cycles,
            contract: contract.clone(),
            options,
        });
        Box::pin(async move {
            Ok(ArchitectureCycles {
                context: query_context(repository, generation, true),
                components: Vec::new(),
                cycles: Vec::new(),
                break_candidates: Vec::new(),
                projection: CycleProjection {
                    relations,
                    min_confidence: 0,
                    level: contract.level,
                    rank_by: contract.rank_by,
                    omitted_nodes: 0,
                },
                execution_completeness: complete_execution(),
            })
        })
    }

    fn code_dead(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        entry_point_policy: Option<String>,
        include_exported: Option<bool>,
        include_tests: Option<bool>,
        min_confidence: Option<u16>,
        max_candidates: Option<u16>,
        contract: CodeDeadOptions,
        options: RequestOptions,
    ) -> AsyncClientFuture<CodeDead> {
        self.record(Call::CodeDead {
            repository,
            generation,
            entry_point_policy: entry_point_policy.clone(),
            include_exported,
            include_tests,
            min_confidence,
            max_candidates,
            contract: contract.clone(),
            options,
        });
        let policy = entry_point_policy.unwrap_or_else(|| "standard".to_owned());
        Box::pin(async move {
            Ok(CodeDead {
                context: query_context(repository, generation, true),
                candidates: Vec::new(),
                entry_points: CodeDeadEntryPointSummary {
                    policy,
                    entry_point_count: u32::try_from(contract.explicit_entry_points.len())
                        .unwrap_or(u32::MAX),
                    complete: !contract.explicit_entry_points.is_empty(),
                    entry_symbols: contract.explicit_entry_points,
                },
                blind_spots: Vec::new(),
                false_positive_controls: Vec::new(),
                coverage_caveats: vec!["static_analysis_only".to_owned()],
                execution_completeness: complete_execution(),
            })
        })
    }

    fn architecture_overview(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        views: Vec<String>,
        max_components: Option<u16>,
        include_edges: Option<bool>,
        min_confidence: Option<u16>,
        contract: ArchitectureOverviewOptions,
        options: RequestOptions,
    ) -> AsyncClientFuture<ArchitectureOverview> {
        self.record(Call::ArchitectureOverview {
            repository,
            generation,
            views,
            max_components,
            include_edges,
            min_confidence,
            contract,
            options,
        });
        Box::pin(async move {
            Ok(ArchitectureOverview {
                context: query_context(repository, generation, true),
                components: Vec::new(),
                connections: Vec::new(),
                hotspots: Vec::new(),
                communities: Vec::new(),
                views: Vec::new(),
                execution_completeness: complete_execution(),
            })
        })
    }

    fn tests_select(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        seeds: Vec<SymbolId>,
        test_kinds: Vec<String>,
        filters: rootlight_client::TestsSelectFilters,
        max_tests: Option<u16>,
        include_commands: Option<bool>,
        options: RequestOptions,
    ) -> AsyncClientFuture<TestsSelect> {
        self.record(Call::TestsSelect {
            repository,
            generation,
            seeds,
            test_kinds,
            filters,
            max_tests,
            include_commands,
            options,
        });
        Box::pin(async move {
            Ok(TestsSelect {
                context: query_context(repository, generation, true),
                tests: Vec::new(),
                coverage_strategy: TestsSelectCoverageStrategy {
                    direct_edges: false,
                    transitive_signals: false,
                    history_signals: false,
                    build_target_signals: false,
                    file_colocation_signals: false,
                },
                gaps: Vec::new(),
                execution_completeness: complete_execution(),
            })
        })
    }

    fn change_impact(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        changed_symbols: Vec<SymbolId>,
        changed_paths: Vec<String>,
        impact_options: rootlight_client::ChangeImpactOptions,
        max_depth: Option<u8>,
        min_confidence: Option<u16>,
        include_tests: Option<bool>,
        max_dependents: Option<u16>,
        options: RequestOptions,
    ) -> AsyncClientFuture<ChangeImpact> {
        self.record(Call::ChangeImpact {
            repository,
            generation,
            changed_symbols,
            changed_paths,
            impact_options,
            max_depth,
            min_confidence,
            include_tests,
            max_dependents,
            options,
        });
        Box::pin(async move {
            Ok(ChangeImpact {
                context: query_context(repository, generation, true),
                resolved_changes: Vec::new(),
                impacted: Vec::new(),
                service_impacts: Vec::new(),
                tests: Vec::new(),
                risk_summary: ChangeImpactRiskSummary {
                    level: "none".to_owned(),
                    reasons: Vec::new(),
                    coverage: "unknown".to_owned(),
                    breaking_surface: false,
                    fanout: 0,
                    dynamic_blind_spots: true,
                },
                execution_completeness: complete_execution(),
            })
        })
    }

    fn plan_change(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        objective: String,
        objective_text: String,
        target_symbols: Vec<SymbolId>,
        target_files: Vec<FileId>,
        constraints: Vec<String>,
        change_context: Option<PlanChangeContext>,
        max_steps: Option<u8>,
        options: RequestOptions,
    ) -> AsyncClientFuture<PlanChange> {
        self.record(Call::PlanChange {
            repository,
            generation,
            objective,
            objective_text,
            target_symbols,
            target_files,
            constraints,
            change_context,
            max_steps,
            options,
        });
        Box::pin(async move {
            Ok(PlanChange {
                context: query_context(repository, generation, true),
                plan: Vec::new(),
                affected_scope: PlanChangeImpactSummary {
                    affected_symbols: 0,
                    affected_files: 0,
                    risk_level: "none".to_owned(),
                    touches_public_surface: false,
                },
                test_plan: Vec::new(),
                open_decisions: Vec::new(),
                context_pack_request: PlanChangeContextPack {
                    symbols: Vec::new(),
                    files: Vec::new(),
                },
                execution_completeness: complete_execution(),
            })
        })
    }

    fn history_compare(
        &self,
        repository: RepositoryId,
        base: HistoryRevisionSelector,
        head: HistoryRevisionSelector,
        scope: HistoryCompareScope,
        change_kinds: Vec<String>,
        include_unchanged_context: bool,
        max_results: Option<u16>,
        options: RequestOptions,
    ) -> AsyncClientFuture<HistoryCompare> {
        self.record(Call::HistoryCompare {
            repository,
            base: base.clone(),
            head: head.clone(),
            scope,
            change_kinds,
            include_unchanged_context,
            max_results,
            options,
        });
        let base_generation = match base {
            HistoryRevisionSelector::Generation(generation) => generation,
            HistoryRevisionSelector::Git(_) => parent_generation(),
        };
        let head_generation = match head {
            HistoryRevisionSelector::Generation(generation) => generation,
            HistoryRevisionSelector::Git(_) => generation(),
        };
        Box::pin(async move {
            Ok(HistoryCompare {
                context: query_context(
                    repository,
                    GenerationSelector::Generation(head_generation),
                    false,
                ),
                matched_states: HistoryMatchedStates {
                    base_generation,
                    head_generation,
                    coverage: "complete".to_owned(),
                },
                changes: Vec::new(),
                architecture_delta: HistoryArchitectureDelta {
                    new_cross_service_edges: 0,
                    removed_cross_service_edges: 0,
                    new_boundaries: 0,
                    removed_boundaries: 0,
                },
                breaking_candidates: Vec::new(),
                lineage: Vec::new(),
                execution_completeness: complete_execution(),
            })
        })
    }

    fn query_advanced(
        &self,
        repository: RepositoryId,
        generation: GenerationSelector,
        query_ast: String,
        explain: Option<bool>,
        max_results: Option<u16>,
        max_depth: Option<u8>,
        cost_limit: Option<u64>,
        page_offset: u64,
        options: RequestOptions,
    ) -> AsyncClientFuture<AdvancedQuery> {
        self.record(Call::QueryAdvanced {
            repository,
            generation,
            query_ast,
            explain,
            max_results,
            max_depth,
            cost_limit,
            page_offset,
            options,
        });
        Box::pin(async move {
            Ok(AdvancedQuery {
                context: query_context(repository, generation, false),
                columns: vec![AdvancedColumn {
                    name: "id".to_owned(),
                    column_type: "symbol_id".to_owned(),
                }],
                rows: Vec::new(),
                plan: None,
                completeness: "complete".to_owned(),
                next_page_offset: None,
                execution_completeness: complete_execution(),
            })
        })
    }
}

#[tokio::test]
async fn native_port_maps_all_five_calls_without_blocking_adapters() {
    let fixture = tempfile::tempdir().expect("repository fixture is available");
    let canonical_root = fixture
        .path()
        .canonicalize()
        .expect("repository fixture canonicalizes");
    let root = path_argument(&canonical_root);
    let fake = FakeAsyncClient::default();
    let calls = Arc::clone(&fake.calls);
    let executor = FirstSliceToolExecutor::new(NativeFirstSliceClientPort::with_client(
        fake,
        authorized_root(&canonical_root),
    ))
    .expect("executor initializes");

    let index: RepoIndexOutput = execute(
        &executor,
        VerticalTool::RepoIndex,
        json!({"root": root, "mode": "auto", "detached": false}),
    )
    .await;
    let OperationToolResponse::Success(index) = index else {
        panic!("index succeeds");
    };
    assert_eq!(index.data.accepted_plan.providers, [FIRST_SLICE_PROVIDER]);
    assert_eq!(index.data.accepted_plan.estimated_disk_bytes, 4_096);
    assert_eq!(
        index.data.accepted_plan.parent_generation.0,
        Some(parent_generation())
    );
    assert_eq!(index.data.diagnostics.len(), 1);
    assert_eq!(
        index.data.diagnostics[0].code.as_str(),
        "syntax-error-recovery"
    );
    assert_eq!(
        index.data.diagnostics[0].message.as_str(),
        "parser reported syntax-error-recovery"
    );
    let indexed_operation = index.data.operation_id;

    let status: OperationStatusOutput = execute(
        &executor,
        VerticalTool::OperationStatus,
        json!({
            "operation_id": operation(),
            "action": "cancel",
            "wait_ms": 20,
            "after_revision": 3
        }),
    )
    .await;
    assert!(matches!(status, OperationStatusToolResponse::Success(_)));

    let locate: ToolResponse<ReadEnvelope<CodeLocateDataV1_10>> = execute(
        &executor,
        VerticalTool::CodeLocate,
        json!({
            "repository": {"repository_id": repository()},
            "generation": "active",
            "query": "answer",
            "kinds": ["function"],
            "search_modes": ["exact"],
            "languages": ["Rust"],
            "max_results": 7
        }),
    )
    .await;
    let ToolResponse::Success(locate) = locate else {
        panic!("locate succeeds");
    };
    assert!(
        locate.generation.structural_freshness
            == rootlight_mcp_contract::vertical::Freshness::Current
    );
    assert_eq!(
        locate.generation.semantic_freshness,
        rootlight_mcp_contract::vertical::Freshness::Stale
    );
    assert!(locate.data.query_interpretation.tokens.is_empty());
    assert!(locate.coverage.languages.is_empty());
    assert!(locate.usage.trace_id.starts_with("bridge-"));

    let explain: SymbolExplainOutput = execute(
        &executor,
        VerticalTool::SymbolExplain,
        json!({
            "repository": {"repository_id": repository()},
            "generation": parent_generation(),
            "symbol_ids": [symbol()],
            "sections": ["signature", "source_preview"],
            "relation_sample_limit": 4,
            "source_preview_lines": 12,
            "include_provenance": "full"
        }),
    )
    .await;
    let ToolResponse::Success(explain) = explain else {
        panic!("explain succeeds");
    };
    assert_eq!(
        explain.generation.structural_freshness,
        rootlight_mcp_contract::vertical::Freshness::Superseded
    );
    assert!(explain.coverage.languages.is_empty());

    let source: ToolResponse<ReadEnvelope<SourceReadDataV1_2>> = execute(
        &executor,
        VerticalTool::SourceRead,
        json!({
            "repository": {"repository_id": repository()},
            "generation": generation(),
            "references": [{
                "source_ref": {
                    "repository": repository(),
                    "generation": generation(),
                    "span": {
                        "file": file(),
                        "start_byte": 0,
                        "end_byte": 0
                    },
                    "content_hash": content_hash(),
                    "line_hint": {
                        "start_line": 1,
                        "end_line": 1
                    }
                }
            }]
        }),
    )
    .await;
    let ToolResponse::Success(source) = source else {
        panic!("source read succeeds");
    };
    assert_eq!(source.coverage.languages.len(), 1);
    assert_eq!(source.coverage.languages[0].language, "rust");
    assert_eq!(source.warnings.len(), 1);
    assert_eq!(source.warnings[0].code.as_str(), "coverage_unsupported");
    assert_eq!(
        source.warnings[0].message.as_str(),
        "recognized source language has partial structural coverage affected-files 4 language css"
    );

    let calls = calls.lock().expect("fake call recorder is not poisoned");
    assert_eq!(calls.len(), 5);
    let Call::RepositoryIndex {
        root,
        operation: first_operation,
        detached,
        ..
    } = &calls[0]
    else {
        panic!("first call is repository index");
    };
    assert_eq!(root, &path_argument(&canonical_root));
    assert!(!*detached);
    assert_eq!(*first_operation, indexed_operation);
    assert!(matches!(
        &calls[1],
        Call::OperationStatus {
            operation: observed,
            action: RepositoryOperationAction::Cancel,
            wait_ms: Some(20),
            after_revision: Some(3),
            ..
        } if *observed == operation()
    ));
    assert!(matches!(
        &calls[2],
        Call::CodeLocate {
            repository: observed,
            generation: GenerationSelector::Active,
            query,
            mode: LocateMode::Exact,
            languages,
            maximum_results: 7,
            kinds,
            options,
            ..
        } if *observed == repository()
            && query == "answer"
            && languages == &["rust".to_owned()]
            && kinds.as_deref() == Some(["closure".to_owned(), "function".to_owned()].as_slice())
            && options.timeout().is_some()
            && options.effective_budget().is_some()
    ));
    assert!(matches!(
        &calls[3],
        Call::SymbolExplain {
            generation: GenerationSelector::Generation(observed),
            symbols,
            projection,
            options,
            ..
        } if *observed == parent_generation()
            && symbols == &[symbol()]
            && projection.sections == ["signature", "source_preview"]
            && projection.relation_sample_limit == Some(4)
            && projection.source_preview_lines == Some(12)
            && projection.include_provenance == "full"
            && options.timeout().is_some()
            && options.effective_budget().is_some()
    ));
    assert!(matches!(
        &calls[4],
        Call::SourceRead {
            generation: GenerationSelector::Generation(observed),
            references,
            options,
            ..
        } if *observed == generation()
            && references.len() == 1
            && options.timeout().is_none()
            && options.effective_budget().is_some_and(|budget|
                budget.source_verification_duration_explicit() == Some(false))
    ));
}

#[tokio::test]
async fn native_port_source_read_preserves_explicit_default_duration() {
    let fake = FakeAsyncClient::default();
    let calls = Arc::clone(&fake.calls);
    let executor =
        FirstSliceToolExecutor::new(native_port_with_client(fake)).expect("executor initializes");
    let source_ref = rootlight_ir::SourceRef::new(
        repository(),
        generation(),
        rootlight_ir::SourceSpan::new(file(), 0, 0).unwrap(),
        content_hash(),
        Some(rootlight_ir::LineRange::new(1, 1).unwrap()),
    );
    let output: ToolResponse<ReadEnvelope<SourceReadDataV1_2>> = execute(
        &executor,
        VerticalTool::SourceRead,
        json!({
            "repository": {"repository_id": repository()},
            "generation": generation(),
            "references": [{"source_ref": source_ref}],
            "budget": {"timeout_ms": 2000}
        }),
    )
    .await;
    assert!(matches!(output, ToolResponse::Success(_)));

    let calls = calls.lock().expect("fake call recorder is not poisoned");
    let [Call::SourceRead { options, .. }] = calls.as_slice() else {
        panic!("one source request reaches the native client");
    };
    let budget = options.effective_budget().unwrap();
    assert_eq!(budget.source_verification_duration_explicit(), Some(true));
    assert_eq!(budget.limits().duration, std::time::Duration::from_secs(2));
    assert_eq!(
        options.timeout().unwrap().duration(),
        std::time::Duration::from_secs(3)
    );
}

#[tokio::test]
async fn repository_index_is_limited_to_the_canonical_authorized_tree() {
    let fixture = tempfile::tempdir().expect("authorization fixture is available");
    let allowed = fixture.path().join("allowed");
    let child = allowed.join("child");
    let sibling = fixture.path().join("sibling");
    std::fs::create_dir_all(&child).expect("allowed child is created");
    std::fs::create_dir_all(&sibling).expect("sibling is created");

    let fake = FakeAsyncClient::default();
    let calls = Arc::clone(&fake.calls);
    let executor = FirstSliceToolExecutor::new(NativeFirstSliceClientPort::with_client(
        fake,
        authorized_root(&allowed),
    ))
    .expect("executor initializes");

    for root in [&allowed, &child] {
        let output: RepoIndexOutput = execute(
            &executor,
            VerticalTool::RepoIndex,
            json!({"root": path_argument(root)}),
        )
        .await;
        assert!(matches!(output, OperationToolResponse::Success(_)));
    }

    let linked_escape = allowed.join("linked-escape");
    let mut denied = vec![
        sibling.clone(),
        child.join("..").join("..").join("sibling"),
        allowed.join("missing"),
    ];
    if create_directory_link(&sibling, &linked_escape).is_ok() {
        denied.push(linked_escape);
    }
    for root in denied {
        let error = executor
            .execute(
                VerticalTool::RepoIndex,
                object(json!({"root": path_argument(&root)})),
                ExposureProfile::Developer,
                cancellation(),
            )
            .await
            .expect_err("path outside the authorized tree is rejected");
        let public = error
            .public_error()
            .expect("invalid repository roots remain checked public errors");
        assert_eq!(public.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            public.next_actions(),
            &[rootlight_mcp_contract::NextAction::CorrectField {
                field: rootlight_mcp_contract::DetailKey::parse("root")
                    .expect("static detail key is valid"),
            }]
        );
    }

    let calls = calls.lock().expect("fake call recorder is not poisoned");
    let forwarded_roots = calls
        .iter()
        .map(|call| match call {
            Call::RepositoryIndex { root, .. } => root.as_str(),
            _ => panic!("only authorized repository calls reach the client"),
        })
        .collect::<Vec<_>>();
    assert_eq!(
        forwarded_roots,
        [
            path_argument(&allowed.canonicalize().expect("allowed root canonicalizes")),
            path_argument(&child.canonicalize().expect("allowed child canonicalizes")),
        ]
    );
}

#[tokio::test]
async fn repository_clean_rebuild_reaches_the_client_and_preserves_the_public_json_shape() {
    let fixture = tempfile::tempdir().expect("repository fixture is available");
    let canonical_root = fixture
        .path()
        .canonicalize()
        .expect("repository fixture canonicalizes");
    let fake = FakeAsyncClient::default();
    let calls = Arc::clone(&fake.calls);
    let executor = FirstSliceToolExecutor::new(NativeFirstSliceClientPort::with_client(
        fake,
        authorized_root(&canonical_root),
    ))
    .expect("executor initializes");

    let output: RepoIndexOutput = execute(
        &executor,
        VerticalTool::RepoIndex,
        json!({
            "root": path_argument(&canonical_root),
            "mode": "rebuild"
        }),
    )
    .await;
    let encoded = serde_json::to_value(output).expect("repo.index output serializes");
    assert_eq!(encoded["schema_version"], "1.3");
    assert_eq!(encoded["data"]["accepted_plan"]["mode"], "rebuild");
    assert_eq!(
        encoded["data"]["accepted_plan"]["providers"],
        json!([FIRST_SLICE_PROVIDER])
    );

    let calls = calls.lock().expect("fake call recorder is not poisoned");
    assert!(matches!(
        calls.as_slice(),
        [Call::RepositoryIndex {
            mode: RepositoryIndexMode::Rebuild,
            ..
        }]
    ));
}

#[tokio::test]
async fn repository_deep_clean_rebuild_advertises_project_semantics_in_the_accepted_plan() {
    let fixture = tempfile::tempdir().expect("repository fixture is available");
    let canonical_root = fixture
        .path()
        .canonicalize()
        .expect("repository fixture canonicalizes");
    let executor = FirstSliceToolExecutor::new(NativeFirstSliceClientPort::with_client(
        FakeAsyncClient::with_deep_rebuild(),
        authorized_root(&canonical_root),
    ))
    .expect("executor initializes");

    let output: RepoIndexOutput = execute(
        &executor,
        VerticalTool::RepoIndex,
        json!({
            "root": path_argument(&canonical_root),
            "mode": "rebuild"
        }),
    )
    .await;
    let encoded = serde_json::to_value(output).expect("repo.index output serializes");
    assert_eq!(encoded["data"]["accepted_plan"]["mode"], "rebuild");
    assert_eq!(
        encoded["data"]["accepted_plan"]["providers"],
        json!([FIRST_SLICE_PROVIDER, PROJECT_SEMANTICS_PROVIDER])
    );
}

#[tokio::test]
async fn native_port_forwards_test_filters_and_change_impact_policy_options() {
    let fake = FakeAsyncClient::default();
    let calls = Arc::clone(&fake.calls);
    let executor =
        FirstSliceToolExecutor::new(native_port_with_client(fake)).expect("executor initializes");

    let tests: TestsSelectOutput = execute(
        &executor,
        VerticalTool::TestsSelect,
        json!({
            "repository": {"repository_id": repository()},
            "generation": generation(),
            "seeds": {
                "symbols": [symbol()],
                "paths": ["src/lib.rs"],
                "change": {"revision_range": "HEAD~1..HEAD"},
                "build_targets": ["rootlight-query"]
            },
            "test_kinds": ["integration", "contract"],
            "frameworks": ["rust-test"],
            "max_tests": 8,
            "execution_budget": {"max_total_ms": 15_000, "max_slow_tests": 2},
            "include_commands": true
        }),
    )
    .await;
    assert!(matches!(tests, ToolResponse::Success(_)));

    let impact: ChangeImpactOutput = execute(
        &executor,
        VerticalTool::ChangeImpact,
        json!({
            "repository": {"repository_id": repository()},
            "generation": generation(),
            "change": {
                "symbol_ids": [symbol()],
                "paths": ["src/lib.rs"],
                "working_tree": "staged"
            },
            "scope": {
                "paths": ["src"],
                "packages": ["rootlight-query"],
                "services": ["query-service"]
            },
            "relation_policy": "conservative",
            "include_history": true,
            "include_tests": true,
            "max_depth": 4,
            "min_confidence": 650
        }),
    )
    .await;
    assert!(matches!(impact, ToolResponse::Success(_)));

    let calls = calls.lock().expect("fake call recorder is not poisoned");
    let Call::TestsSelect {
        seeds,
        test_kinds,
        filters,
        max_tests,
        include_commands,
        ..
    } = &calls[0]
    else {
        panic!("first call is tests.select");
    };
    assert_eq!(seeds, &[symbol()]);
    assert_eq!(test_kinds, &["contract", "integration"]);
    assert_eq!(filters.seed_paths, ["src/lib.rs"]);
    assert_eq!(filters.seed_build_targets, ["rootlight-query"]);
    assert_eq!(filters.frameworks, ["rust-test"]);
    assert_eq!(filters.max_total_ms, Some(15_000));
    assert_eq!(filters.max_slow_tests, Some(2));
    assert_eq!(
        filters.change_revision_range.as_deref(),
        Some("HEAD~1..HEAD")
    );
    assert_eq!(*max_tests, Some(8));
    assert_eq!(*include_commands, Some(true));

    let Call::ChangeImpact {
        changed_symbols,
        changed_paths,
        impact_options,
        max_depth,
        min_confidence,
        include_tests,
        ..
    } = &calls[1]
    else {
        panic!("second call is change.impact");
    };
    assert_eq!(changed_symbols, &[symbol()]);
    assert_eq!(changed_paths, &["src/lib.rs"]);
    assert_eq!(impact_options.working_tree.as_deref(), Some("staged"));
    assert_eq!(impact_options.scope_paths, ["src"]);
    assert_eq!(impact_options.scope_packages, ["rootlight-query"]);
    assert_eq!(impact_options.scope_services, ["query-service"]);
    assert_eq!(impact_options.relation_policy, "conservative");
    assert!(impact_options.include_history);
    assert_eq!(*max_depth, Some(4));
    assert_eq!(*min_confidence, Some(650));
    assert_eq!(*include_tests, Some(true));
}

#[tokio::test]
async fn repository_index_replays_transient_contention_with_the_same_identity_and_budget() {
    let fixture = tempfile::tempdir().expect("repository fixture is available");
    let fake = FakeAsyncClient::default();
    let busy = PublicError::builder(ErrorCode::Busy, "repository index is still running")
        .retryable()
        .build()
        .expect("retryable admission");
    *fake.index_error.lock().expect("index error locks") =
        Some(ClientError::Public(Box::new(busy)));
    let calls = Arc::clone(&fake.calls);
    let executor = FirstSliceToolExecutor::new(NativeFirstSliceClientPort::with_client(
        fake,
        authorized_root(fixture.path()),
    ))
    .expect("executor initializes");
    let output: RepoIndexOutput = execute(
        &executor,
        VerticalTool::RepoIndex,
        json!({"root": path_argument(fixture.path()), "mode": "deep", "detached": true}),
    )
    .await;
    assert!(matches!(output, OperationToolResponse::Success(_)));
    let calls = calls.lock().expect("calls lock");
    assert!(matches!(calls.as_slice(), [
        Call::RepositoryIndex { root, operation, detached: true, mode: RepositoryIndexMode::Deep, timeout },
        Call::RepositoryIndex { root: retry_root, operation: retry_operation, detached: true, mode: RepositoryIndexMode::Deep, timeout: retry_timeout }
    ] if root == retry_root && operation == retry_operation && retry_timeout.duration() < timeout.duration()));
}

#[tokio::test]
async fn repository_index_preserves_persistent_busy_cancellation_and_deadline() {
    let timeout = RequestTimeout::new(Duration::from_secs(5)).expect("valid timeout");
    for (delay_ms, cancelled, expected_attempts) in [(1, false, 2), (1, true, 1), (5_000, false, 1)]
    {
        let attempts = AtomicUsize::new(0);
        let (_sender, receiver) = watch::channel(cancelled);
        let error =
            super::submit_index_with_retry(timeout, RequestCancellation { receiver }, |_| {
                attempts.fetch_add(1, Ordering::Relaxed);
                Box::pin(async move {
                    let error =
                        PublicError::builder(ErrorCode::Busy, "repository index is still running")
                            .retry_after(Duration::from_millis(delay_ms))
                            .operation(operation())
                            .build()
                            .expect("busy response");
                    Err(ClientError::Public(Box::new(error)))
                })
            })
            .await
            .expect_err("persistent contention stays visible");
        assert_eq!(attempts.load(Ordering::Relaxed), expected_attempts);
        let public = error.as_public_error().expect("public error is preserved");
        assert_eq!(public.operation(), Some(operation()));
        assert_eq!(public.retry_after_ms(), Some(delay_ms));
    }
}

#[tokio::test]
async fn repository_index_does_not_replay_transport_timeouts_or_permanent_errors() {
    let invalid = PublicError::builder(ErrorCode::InvalidArgument, "invalid argument")
        .build()
        .expect("public error");
    for error in [
        ClientError::RequestTimedOut,
        ClientError::Public(Box::new(invalid)),
    ] {
        let expected_kind = std::mem::discriminant(&error);
        let expected_public = error.as_public_error().cloned();
        let reply = Mutex::new(Some(error));
        let result = super::submit_index_with_retry(
            super::request_timeout().expect("valid timeout"),
            cancellation(),
            |_| {
                let error = reply
                    .lock()
                    .expect("reply locks")
                    .take()
                    .expect("a single submission");
                Box::pin(async move { Err(error) })
            },
        )
        .await
        .expect_err("the original error remains visible");
        assert_eq!(std::mem::discriminant(&result), expected_kind);
        assert_eq!(result.as_public_error(), expected_public.as_ref());
    }
}

#[tokio::test]
async fn repository_index_waits_for_progress_when_the_initial_operation_is_pending() {
    let fixture = tempfile::tempdir().expect("repository fixture is available");
    let root = path_argument(fixture.path());
    let fake = FakeAsyncClient::with_pending_index();
    let calls = Arc::clone(&fake.calls);
    let executor = FirstSliceToolExecutor::new(NativeFirstSliceClientPort::with_client(
        fake,
        authorized_root(fixture.path()),
    ))
    .expect("executor initializes");

    let output: RepoIndexOutput = execute(
        &executor,
        VerticalTool::RepoIndex,
        json!({"root": root, "wait_ms": 250}),
    )
    .await;
    let OperationToolResponse::Success(output) = output else {
        panic!("pending repository index remains a successful operation response");
    };
    assert_eq!(
        output.data.state,
        rootlight_mcp_contract::vertical::OperationState::Running
    );

    let calls = calls.lock().expect("fake call recorder is not poisoned");
    assert!(matches!(
        calls.as_slice(),
        [
            Call::RepositoryIndex { operation, .. },
            Call::OperationStatus {
                operation: observed,
                action: RepositoryOperationAction::Get,
                wait_ms: Some(250),
                after_revision: Some(2),
                ..
            }
        ] if operation == observed
    ));
}

#[tokio::test]
async fn source_read_resolves_an_advertised_symbol_selector_before_reading() {
    let fake = FakeAsyncClient::with_resolved_symbols();
    let calls = Arc::clone(&fake.calls);
    let executor =
        FirstSliceToolExecutor::new(native_port_with_client(fake)).expect("executor initializes");

    let output: ToolResponse<ReadEnvelope<SourceReadDataV1_2>> = execute(
        &executor,
        VerticalTool::SourceRead,
        json!({
            "repository": {"repository_id": repository()},
            "generation": "active",
            "references": [{"symbol_id": symbol()}],
            "response_profile": "evidence"
        }),
    )
    .await;
    let ToolResponse::Success(output) = output else {
        panic!("schema-valid symbol source selector is executable");
    };
    assert_eq!(output.data.chunks.len(), 1);
    assert_eq!(output.data.chunks[0].source_ref, {
        rootlight_ir::SourceRef::new(
            repository(),
            generation(),
            rootlight_ir::SourceSpan::new(file(), 0, 0).expect("source span is valid"),
            content_hash(),
            Some(rootlight_ir::LineRange::new(1, 1).expect("line range is valid")),
        )
    });

    let calls = calls.lock().expect("fake call recorder is not poisoned");
    assert!(matches!(
        calls.as_slice(),
        [
            Call::SymbolExplain {
                generation: GenerationSelector::Active,
                symbols,
                ..
            },
            Call::SourceRead {
                generation: GenerationSelector::Generation(observed_generation),
                references,
                ..
            }
        ] if symbols == &[symbol()]
            && *observed_generation == generation()
            && references == &[source_reference()]
    ));
}

#[tokio::test]
async fn native_port_forwards_the_typed_catalog_continuation() {
    let fake = FakeAsyncClient::default();
    let calls = Arc::clone(&fake.calls);
    let port = native_port_with_client(fake);
    let mut sort_key = Vec::new();
    sort_key.extend_from_slice(&1_u16.to_le_bytes());
    sort_key.push(b'x');
    sort_key.extend_from_slice(repository().as_bytes());
    let request = RepositoryCatalogPageRequest::new(
        37,
        Some("Straße"),
        Some(&[RepositoryCatalogState::Ready]),
        Some(RepositoryCatalogSnapshotId::from_bytes([8; 32])),
        Some(
            rootlight_client::RepositoryCatalogSortKey::from_bytes(&sort_key)
                .expect("test sort key is valid"),
        ),
    )
    .expect("test catalog request is valid");

    let response =
        FirstSliceClientPort::repository_catalog_page(&port, request.clone(), cancellation())
            .await
            .expect("native port forwards the catalog request");
    assert_eq!(
        response.snapshot_id,
        RepositoryCatalogSnapshotId::from_bytes([8; 32])
    );
    let calls = calls.lock().expect("fake call recorder is not poisoned");
    assert!(matches!(
        calls.as_slice(),
        [Call::RepositoryCatalogPage {
            request: observed,
            ..
        }] if observed == &request
    ));
}

#[tokio::test]
async fn native_port_preserves_the_logical_snapshot_identity() {
    let fake = FakeAsyncClient::default();
    let port = native_port_with_client(fake);
    let request = RepositoryStatusPortRequest::new(repository(), GenerationSelector::Active);

    let response = FirstSliceClientPort::repository_status(&port, request, cancellation())
        .await
        .expect("native port forwards repository status");
    let logical_snapshot = response
        .logical_snapshot
        .expect("fixture exposes a logical snapshot identity");

    assert_eq!(logical_snapshot.schema_version, "1.0");
    assert_eq!(logical_snapshot.hash, content_hash());
}

#[tokio::test]
async fn deferred_port_connects_only_for_tool_calls_and_retries_transient_failures() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let connector_attempts = Arc::clone(&attempts);
    let port = NativeFirstSliceClientPort::connect_on_first_request(
        current_authorized_root(),
        move || {
            connector_attempts.fetch_add(1, Ordering::SeqCst);
            Err(ClientError::DaemonUnavailable)
        },
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 0);

    for expected_attempts in 1..=2 {
        let result = FirstSliceClientPort::prepare(&port, cancellation()).await;
        assert!(matches!(result, Err(crate::ClientPortError::Transport)));
        assert_eq!(attempts.load(Ordering::SeqCst), expected_attempts);
    }
}

#[tokio::test]
async fn unavailable_port_returns_transport_for_every_tool() {
    let executor =
        FirstSliceToolExecutor::new(UnavailableFirstSliceClientPort).expect("executor initializes");
    for (tool, arguments) in valid_inputs() {
        let error = executor
            .execute(
                tool,
                object(arguments),
                ExposureProfile::Developer,
                cancellation(),
            )
            .await
            .expect_err("unavailable port rejects every call");
        assert_eq!(error.failure(), Some(ToolExecutionFailure::Transport));
    }
}

#[test]
fn read_metadata_preserves_safe_non_rust_languages() {
    let context = query_context(repository(), GenerationSelector::Active, true);
    let locate = CodeLocate {
        conditional_activity: Vec::new(),
        context: context.clone(),
        hits: vec![LocateHit {
            extracted_from: None,
            signature: None,
            signature_truncated: false,
            symbol: Some(symbol()),
            file: file(),
            identifier: "DenoWorkspace".to_owned(),
            qualified_name: "tools/release/deno_workspace.ts::DenoWorkspace".to_owned(),
            path: "tools/release/deno_workspace.ts".to_owned(),
            kind: "class".to_owned(),
            language: "typescript".to_owned(),
            tier: ClientAnalysisTier::TierB,
            generated: false,
            score: 1_000,
            source: None,
        }],
        matched_candidates: 1,
        truncated: false,
        next_page_offset: None,
        execution_completeness: complete_execution(),
    };
    let locate_coverage = locate_languages(&locate).expect("TypeScript locate metadata validates");
    assert_eq!(locate_coverage.len(), 1);
    assert_eq!(locate_coverage[0].language, "typescript");
    assert_eq!(locate_coverage[0].tier, AnalysisTier::B);

    let source = SourceReference::new(
        repository(),
        generation(),
        file(),
        0..16,
        content_hash(),
        Some(1..=1),
    )
    .expect("source reference validates");
    let read = SourceRead {
        source_recovery: None,
        conditional_activity: Vec::new(),
        context,
        chunks: vec![SourceChunk {
            extracted_from: None,
            source,
            path: "Lib/venv/__init__.py".to_owned(),
            start_byte: 0,
            end_byte: 16,
            start_line: Some(1),
            end_line: Some(1),
            content: b"class EnvBuilder".to_vec(),
            encoding: rootlight_client::SourceEncoding::Utf8,
            content_hash: content_hash(),
            language: "python".to_owned(),
            tier: ClientAnalysisTier::TierB,
            generated: false,
        }],
        total_source_bytes: 16,
        truncated: false,
        execution_completeness: complete_execution(),
    };
    let source_coverage = source_languages(&read).expect("Python source metadata validates");
    assert_eq!(source_coverage.len(), 1);
    assert_eq!(source_coverage[0].language, "python");
    assert_eq!(source_coverage[0].tier, AnalysisTier::B);

    let explained = SymbolExplain {
        context: read.context.clone(),
        symbols: vec![SymbolExplanation {
            symbol: symbol(),
            kind: "class".to_owned(),
            display_name: "EnvBuilder".to_owned(),
            qualified_name: "example.EnvBuilder".to_owned(),
            signature: None,
            definition: read.chunks[0].source.clone(),
            outbound_exact: 0,
            outbound_candidates: 0,
            inbound_exact: 0,
            inbound_candidates: 0,
            references_exact: 1,
            container: None,
            relation_samples: Vec::new(),
            source_preview: None,
            section_gaps: Vec::new(),
            provider: FIRST_SLICE_PROVIDER.to_owned(),
            evidence: "parser".to_owned(),
            language: "python".to_owned(),
            tier: ClientAnalysisTier::TierB,
            confidence: 1_000,
            provenance_frontend_version: None,
            provenance_rule: None,
        }],
        unresolved_symbols: Vec::new(),
        truncated: false,
        execution_completeness: complete_execution(),
    };
    let symbol_coverage = symbol_languages(&explained).expect("Python symbol metadata validates");
    assert_eq!(symbol_coverage.len(), 1);
    assert_eq!(symbol_coverage[0].language, "python");
    assert_eq!(symbol_coverage[0].tier, AnalysisTier::B);
}

#[test]
fn every_partial_coverage_reason_has_a_stable_mcp_warning() {
    for (reason, expected) in [
        ("unsupported", "coverage_unsupported"),
        ("unrecognized", "coverage_unrecognized"),
        ("excluded", "coverage_excluded"),
        ("oversized", "coverage_oversized"),
        ("binary", "coverage_binary"),
        ("parse-error", "coverage_parse_error"),
        ("adapter-failed", "coverage_adapter_failed"),
        ("truncated", "coverage_truncated"),
        ("generated", "coverage_generated"),
        ("stale", "coverage_stale"),
    ] {
        let gap = CoverageGap {
            reason: reason.to_owned(),
            language: Some("css".to_owned()),
            files: 3,
        };
        let warning = coverage_gap_warning(&gap).expect("installed coverage reason maps");
        assert_eq!(warning.code.as_str(), expected);
        assert!(
            warning
                .message
                .as_str()
                .ends_with("affected-files 3 language css")
        );
    }
    assert!(
        coverage_gap_warning(&CoverageGap {
            reason: "future-reason".to_owned(),
            language: None,
            files: 1,
        })
        .is_err()
    );
    assert!(
        coverage_gap_warning(&CoverageGap {
            reason: "binary".to_owned(),
            language: None,
            files: 0,
        })
        .is_err()
    );

    let mut context = query_context(repository(), GenerationSelector::Active, true);
    context.coverage_gaps = vec![
        CoverageGap {
            reason: "unsupported".to_owned(),
            language: Some("css".to_owned()),
            files: 1,
        },
        CoverageGap {
            reason: "binary".to_owned(),
            language: None,
            files: 2,
        },
    ];
    let metadata = read_metadata(&context, Vec::new()).expect("partial read metadata maps");
    let warning_codes = metadata
        .warnings()
        .iter()
        .map(|warning| warning.code.as_str())
        .collect::<Vec<_>>();
    assert_eq!(warning_codes, ["coverage_unsupported", "coverage_binary"]);
    assert_eq!(
        metadata.warnings()[0].message.as_str(),
        "recognized source language has partial structural coverage affected-files 1 language css"
    );
    assert_eq!(
        metadata.warnings()[1].message.as_str(),
        "binary inputs were omitted from text analysis affected-files 2 language repository-wide"
    );

    context.omitted_coverage_gap_groups = 2;
    let metadata = read_metadata(&context, Vec::new()).expect("omitted groups remain visible");
    assert_eq!(metadata.warnings().len(), 3);
    assert_eq!(
        metadata.warnings()[2].code.as_str(),
        "coverage_gap_list_truncated"
    );
    assert_eq!(
        metadata.warnings()[2].message.as_str(),
        "2 coverage reason groups were omitted - narrow the query by language or path to inspect them"
    );
}

#[test]
fn empty_results_do_not_invent_language_coverage() {
    let context = query_context(repository(), GenerationSelector::Active, true);
    let locate = CodeLocate {
        conditional_activity: Vec::new(),
        context: context.clone(),
        hits: Vec::new(),
        matched_candidates: 0,
        truncated: false,
        next_page_offset: None,
        execution_completeness: complete_execution(),
    };
    assert!(
        locate_languages(&locate)
            .expect("empty locate metadata validates")
            .is_empty()
    );

    let explained = SymbolExplain {
        context,
        symbols: Vec::new(),
        unresolved_symbols: vec![symbol()],
        truncated: false,
        execution_completeness: complete_execution(),
    };
    assert!(
        symbol_languages(&explained)
            .expect("unresolved symbol metadata validates")
            .is_empty()
    );
}

#[test]
fn service_language_metadata_preserves_typed_rows_and_unrelated_query_state() {
    let mut context = query_context(
        repository(),
        GenerationSelector::Generation(generation()),
        false,
    );
    context.semantic_freshness = QueryFreshness::Stale;
    context.coverage_status = CoverageStatus::Unknown;
    context.language_coverage = Some(vec![
        rootlight_client::LanguageCoverage {
            language: "assembly".to_owned(),
            tier: ClientAnalysisTier::TierD,
            status: CoverageStatus::Unknown,
        },
        rootlight_client::LanguageCoverage {
            language: "c++".to_owned(),
            tier: ClientAnalysisTier::TierD,
            status: CoverageStatus::Unknown,
        },
        rootlight_client::LanguageCoverage {
            language: "cobol-free".to_owned(),
            tier: ClientAnalysisTier::TierD,
            status: CoverageStatus::Bounded,
        },
        rootlight_client::LanguageCoverage {
            language: "rust".to_owned(),
            tier: ClientAnalysisTier::TierB,
            status: CoverageStatus::Complete,
        },
        rootlight_client::LanguageCoverage {
            language: "typescript".to_owned(),
            tier: ClientAnalysisTier::TierC,
            status: CoverageStatus::Sampled,
        },
    ]);
    let original = context.clone();
    assert_eq!(
        service_languages(&context).unwrap(),
        vec![
            LanguageCoverage {
                language: "assembly".to_owned(),
                tier: AnalysisTier::D,
                status: ContractCoverageStatus::Unknown
            },
            LanguageCoverage {
                language: "c++".to_owned(),
                tier: AnalysisTier::D,
                status: ContractCoverageStatus::Unknown
            },
            LanguageCoverage {
                language: "cobol-free".to_owned(),
                tier: AnalysisTier::D,
                status: ContractCoverageStatus::Bounded
            },
            LanguageCoverage {
                language: "rust".to_owned(),
                tier: AnalysisTier::B,
                status: ContractCoverageStatus::Complete
            },
            LanguageCoverage {
                language: "typescript".to_owned(),
                tier: AnalysisTier::C,
                status: ContractCoverageStatus::Sampled
            },
        ]
    );
    assert!(
        service_read_metadata(&context)
            .unwrap()
            .warnings()
            .is_empty()
    );
    assert_eq!(context, original);
    assert_eq!(context.coverage_status, CoverageStatus::Unknown);
    assert_eq!(context.usage.results, 0);
}

#[test]
fn unavailable_language_projection_warns_without_hiding_global_coverage_gaps() {
    let mut context = query_context(repository(), GenerationSelector::Active, true);
    context.coverage_status = CoverageStatus::Unknown;
    context.coverage_gaps = vec![
        rootlight_client::CoverageGap {
            reason: "unsupported".to_owned(),
            language: Some("cobol-free".to_owned()),
            files: 5,
        },
        rootlight_client::CoverageGap {
            reason: "stale".to_owned(),
            language: None,
            files: 17,
        },
    ];
    let unavailable = service_read_metadata(&context).unwrap();
    assert!(service_languages(&context).unwrap().is_empty());
    assert_eq!(unavailable.warnings().len(), 3);
    assert_eq!(
        unavailable.warnings()[0].code.as_str(),
        "language_coverage_unavailable"
    );
    assert_eq!(
        unavailable.warnings()[1].code.as_str(),
        "coverage_unsupported"
    );
    assert_eq!(unavailable.warnings()[2].code.as_str(), "coverage_stale");
    context.language_coverage = Some(Vec::new());
    let explicit_empty = service_read_metadata(&context).unwrap();
    assert_eq!(explicit_empty.warnings(), &unavailable.warnings()[1..]);
    assert_eq!(context.coverage_status, CoverageStatus::Unknown);
}

#[test]
fn service_language_projection_rejects_invalid_or_excessive_domain_rows() {
    let row = rootlight_client::LanguageCoverage {
        language: "rust".to_owned(),
        tier: ClientAnalysisTier::TierB,
        status: CoverageStatus::Complete,
    };
    let mut context = query_context(repository(), GenerationSelector::Active, true);
    for invalid in [
        vec![row.clone(), row.clone()],
        vec![rootlight_client::LanguageCoverage {
            language: "bad label".to_owned(),
            ..row.clone()
        }],
        vec![rootlight_client::LanguageCoverage {
            language: "c#".to_owned(),
            ..row.clone()
        }],
        vec![rootlight_client::LanguageCoverage {
            language: "x".repeat(65),
            ..row.clone()
        }],
        (0..65)
            .map(|index| rootlight_client::LanguageCoverage {
                language: format!("language-{index:03}"),
                ..row.clone()
            })
            .collect(),
    ] {
        context.language_coverage = Some(invalid);
        assert!(matches!(
            service_languages(&context),
            Err(ClientPortError::InvalidResponse)
        ));
    }
}

#[test]
fn client_errors_map_to_source_free_port_classes() {
    let public = PublicError::builder(ErrorCode::NotFound, "requested entity was not found")
        .build()
        .expect("public fixture validates");
    assert_eq!(
        map_client_error(ClientError::Public(Box::new(public.clone()))),
        crate::ClientPortError::Public(Box::new(public))
    );
    assert_eq!(
        map_client_error(ClientError::UnexpectedResponse),
        crate::ClientPortError::InvalidResponse
    );
    assert_eq!(
        map_client_error(ClientError::InvalidResponseCorrelation),
        crate::ClientPortError::InvalidResponse
    );
    assert_eq!(
        map_client_error(ClientError::ResponseAllocationFailed),
        crate::ClientPortError::Executor
    );
    assert_eq!(
        map_client_error(ClientError::RequestTimedOut),
        crate::ClientPortError::Public(Box::new(
            PublicError::builder(ErrorCode::Busy, "daemon request timed out")
                .retryable()
                .next_action(rootlight_mcp_contract::NextAction::Retry)
                .build()
                .expect("timeout error validates")
        ))
    );
    let timed_out_operation = operation();
    assert_eq!(
        map_operation_client_error(ClientError::RequestTimedOut, timed_out_operation),
        crate::ClientPortError::Public(Box::new(
            PublicError::builder(ErrorCode::Busy, "daemon request timed out")
                .retryable()
                .operation(timed_out_operation)
                .next_action(rootlight_mcp_contract::NextAction::InspectOperation)
                .next_action(rootlight_mcp_contract::NextAction::Retry)
                .build()
                .expect("correlated timeout error validates")
        ))
    );
    assert_eq!(
        map_client_error(ClientError::DaemonLaunchCleanupTimedOut),
        crate::ClientPortError::Transport
    );
    assert_eq!(
        map_client_error(ClientError::InvalidFirstSliceRequest),
        crate::ClientPortError::Executor
    );
    assert_eq!(
        map_client_error(ClientError::InvalidRepositoryCatalogRequest),
        crate::ClientPortError::Executor
    );
}

#[test]
fn source_metadata_quote_old_client_is_typed_unsupported_only_for_quote() {
    let error =
        super::map_source_metadata_quote_client_error(ClientError::ProtocolFeatureUnavailable);
    let ClientPortError::Public(error) = error else {
        panic!("an older quote client is a typed capability omission");
    };
    assert_eq!(error.code(), ErrorCode::UnsupportedCapability);
    assert_eq!(
        map_client_error(ClientError::ProtocolFeatureUnavailable),
        ClientPortError::Transport
    );
}

fn authorized_root(path: &Path) -> AuthorizedRepositoryRoot {
    AuthorizedRepositoryRoot::new(path).expect("authorized repository root is valid")
}

fn current_authorized_root() -> AuthorizedRepositoryRoot {
    authorized_root(&std::env::current_dir().expect("test process working directory is available"))
}

fn native_port_with_client(client: impl AsyncFirstSliceClient) -> NativeFirstSliceClientPort {
    NativeFirstSliceClientPort::with_client(client, current_authorized_root())
}

fn path_argument(path: &Path) -> String {
    path.to_str()
        .expect("test repository path is UTF-8")
        .to_owned()
}

#[cfg(unix)]
fn create_directory_link(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn create_directory_link(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_dir(target, link)
}

async fn execute<T: DeserializeOwned>(
    executor: &FirstSliceToolExecutor<NativeFirstSliceClientPort>,
    tool: VerticalTool,
    arguments: Value,
) -> T {
    let output = executor
        .execute(
            tool,
            object(arguments),
            ExposureProfile::Developer,
            cancellation(),
        )
        .await
        .expect("native adapter maps response");
    serde_json::from_value(Value::Object(output)).expect("mapped output decodes")
}

fn object(value: Value) -> Map<String, Value> {
    value
        .as_object()
        .cloned()
        .expect("test tool input is an object")
}

fn cancellation() -> RequestCancellation {
    static SENDER: OnceLock<watch::Sender<bool>> = OnceLock::new();
    let sender = SENDER.get_or_init(|| watch::channel(false).0);
    RequestCancellation {
        receiver: sender.subscribe(),
    }
}

fn valid_inputs() -> [(VerticalTool, Value); 5] {
    [
        (VerticalTool::RepoIndex, json!({"root": "C:/fixture"})),
        (
            VerticalTool::OperationStatus,
            json!({"operation_id": operation()}),
        ),
        (
            VerticalTool::CodeLocate,
            json!({
                "repository": {"repository_id": repository()},
                "query": "answer"
            }),
        ),
        (
            VerticalTool::SymbolExplain,
            json!({
                "repository": {"repository_id": repository()},
                "symbol_ids": [symbol()]
            }),
        ),
        (
            VerticalTool::SourceRead,
            json!({
                "repository": {"repository_id": repository()},
                "generation": generation(),
                "references": [{
                    "source_ref": {
                        "repository": repository(),
                        "generation": generation(),
                        "span": {
                            "file": file(),
                            "start_byte": 0,
                            "end_byte": 0
                        },
                        "content_hash": content_hash(),
                        "line_hint": {
                            "start_line": 1,
                            "end_line": 1
                        }
                    }
                }]
            }),
        ),
    ]
}

fn query_context(
    repository: RepositoryId,
    selector: GenerationSelector,
    active_generation: bool,
) -> QueryContext {
    let resolved_generation = match selector {
        GenerationSelector::Active => generation(),
        GenerationSelector::Generation(generation) => generation,
    };
    let freshness = if active_generation {
        rootlight_client::QueryFreshness::Current
    } else {
        rootlight_client::QueryFreshness::Superseded
    };
    QueryContext {
        repository,
        generation: resolved_generation,
        parent_generation: (resolved_generation != parent_generation())
            .then_some(parent_generation()),
        active_generation,
        structural_freshness: freshness,
        semantic_freshness: freshness,
        tier: ClientAnalysisTier::TierC,
        coverage_status: CoverageStatus::Complete,
        skipped_inputs: 0,
        coverage_gaps: Vec::new(),
        omitted_coverage_gap_groups: 0,
        language_coverage: None,
        usage: QueryUsage {
            rows: 1,
            edges: 0,
            results: 0,
            source_bytes: 0,
            json_bytes: 0,
            estimated_tokens: 0,
            token_accounting: None,
            memory_bytes: None,
            elapsed_micros: 1,
        },
    }
}

const fn repository() -> RepositoryId {
    RepositoryId::from_bytes([1; 16])
}

const fn operation() -> OperationId {
    OperationId::from_bytes([2; 16])
}

const fn parent_generation() -> GenerationId {
    GenerationId::from_bytes([3; 20])
}

const fn generation() -> GenerationId {
    GenerationId::from_bytes([4; 20])
}

const fn symbol() -> SymbolId {
    SymbolId::from_bytes([5; 20])
}

const fn file() -> FileId {
    FileId::from_bytes([6; 20])
}

const fn content_hash() -> ContentHash {
    ContentHash::from_bytes([7; 32])
}

fn source_reference() -> SourceReference {
    SourceReference::new(
        repository(),
        generation(),
        file(),
        0..0,
        content_hash(),
        Some(1..=1),
    )
    .expect("test source reference is valid")
}
