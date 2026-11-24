//! Bounded daemon-independent intent plans for the first secure query slice.
//!
//! Plans pin one immutable generation and compose normalized IR, lexical
//! retrieval, and capability-confined source reads without exposing SQL or an
//! MCP transport contract.

#![forbid(unsafe_code)]

mod conditional_activity;
mod dql_query;
pub mod editorconfig;
mod model;
mod projection;
mod rdf_statement;
mod service;
mod source_metadata_quote;
mod source_occurrences;
mod source_text;
mod store;
mod typescript_object_key_expression;
mod typescript_object_spread;

pub use conditional_activity::{
    ConditionalActivityAssessment, ConditionalActivityBasis, ConditionalActivityInventory,
    ConditionalActivityReason, ConditionalActivityScope, ConditionalActivityState,
};
pub use dql_query::{
    DqlQueryPage, DqlQueryReadError, DqlQueryReadRequest, DqlQueryReadUsage, DqlQueryRecord,
    read_dql_query_page,
};
pub use model::{
    ADVANCED_DEFAULT_MAX_DEPTH, ADVANCED_DEFAULT_MAX_RESULTS, ADVANCED_MAX_DEPTH,
    ADVANCED_MAX_ESTIMATED_COST, ADVANCED_MAX_RESULTS, ADVANCED_MAX_TRAVERSAL,
    AdvancedAggregateFunction, AdvancedAstNode, AdvancedColumnSchema, AdvancedColumnType,
    AdvancedCompleteness, AdvancedEntityKind, AdvancedOperator, AdvancedPlanExplanation,
    AdvancedPredicate, AdvancedQueryPlan, AdvancedQueryResult, AdvancedRelationKind,
    AdvancedSortKey, AdvancedTraverseDirection, AdvancedValue, AnalysisScope,
    ArchitectureCommunity, ArchitectureComponent, ArchitectureConnection, ArchitectureCyclesPlan,
    ArchitectureCyclesProjection, ArchitectureCyclesResult, ArchitectureHotspot,
    ArchitectureOverviewDerivedView, ArchitectureOverviewDetail, ArchitectureOverviewPlan,
    ArchitectureOverviewResult, ArchitectureOverviewView, BreakingCandidateRecord,
    ChangeImpactClassification, ChangeImpactPlan, ChangeImpactRelationPolicy, ChangeImpactResult,
    ChangeImpactRiskLevel, ChangeImpactRiskSummary, ChangeImpactTestCandidate, CodeDeadBlindSpot,
    CodeDeadEntryPointPolicy, CodeDeadEntryPointSummary, CodeDeadPlan, CodeDeadResult,
    CodeDeadSuppressionRule, CodeLocatePlan, CodeLocateResult, CycleBreak, CycleComponent,
    CyclePath, CycleProjectionLevel, CycleRankBy, DeadCodeCandidate, DeadCodeClassification,
    DeadCodeReachabilitySummary, ExecutionCompleteness, ExecutionCompletenessState, FlowTraceEdge,
    FlowTraceFrontier, FlowTracePath, FlowTracePlan, FlowTraceProjection, FlowTraceResult,
    HistoryArchitectureDelta, HistoryChangeKind, HistoryComparePlan, HistoryCompareResult,
    HistoryCompareScope, HistorySemanticChangeKind, ImpactEntryRecord, ImpactGroupRecord,
    LineageMatchRecord, LocateHit, LocateMode, PlanChangeContextPack, PlanChangeDecision,
    PlanChangeImpactSummary, PlanChangeObjective, PlanChangePlan, PlanChangeResult,
    PlanChangeStepRecord, PlanEstimate, PlanExplanation, PlanKind, QueryBudget, QueryError,
    QueryOperator, QueryResource, QueryResponse, QueryUsage, RankedTestSelection,
    RelationDirection, RelationFamily, RelationshipEdgeTarget, RelationshipGroup,
    RepositoryDataTrust, ResolvedChangeRecord, SemanticChangeRecord, SourceChunkEncoding,
    SourceChunkResult, SourceReadPlan, SourceReadQueryResult, SourceTextPrefixReadPlan,
    SourceTextReadPlan, SymbolExplainPlan, SymbolExplainRelationEndpoints, SymbolExplainResult,
    SymbolRelationshipsPlan, SymbolRelationshipsResult, TestsSelectCoverage, TestsSelectGap,
    TestsSelectKind, TestsSelectPlan, TestsSelectResult, TokenAccountingProfile,
};
pub use projection::{
    LexicalProjectionBuilder, SOURCE_FALLBACK_TEXT_BYTES, ScopedTextProjectionObservation,
    project_lexical_documents, project_lexical_documents_with_all_sources,
    project_lexical_documents_with_full_source_terms, project_lexical_documents_with_sources,
    project_scoped_lexical_documents_for_query,
    project_scoped_lexical_documents_for_query_with_observation,
    project_scoped_lexical_documents_with_source, project_source_document_with_full_terms,
    project_source_fallback_document, project_source_fallback_document_with_text_limit,
    project_source_metadata_document,
};
pub use rdf_statement::{
    RdfStatementPage, RdfStatementReadError, RdfStatementReadRequest, RdfStatementReadUsage,
    RdfStatementRecord, read_rdf_statement_global_page, read_rdf_statement_page,
};
pub use service::QueryService;
pub use source_metadata_quote::{
    SourceTextPrefixFixedUpper, SourceTextPrefixMetadataQuoteEntry,
    SourceTextPrefixMetadataQuoteQueryResult,
};
pub use source_occurrences::{
    OccurrenceProducer, SourceOccurrencesReadError, SourceOccurrencesReadRequest,
    SourceOccurrencesReadResult, SourceOccurrencesReadUsage, read_source_occurrences,
};
pub use source_text::{
    QuerySourceTextChunk, SourceTextPrefixReadQueryResult, SourceTextReadQueryResult,
};
pub use store::{GenerationLease, GenerationSet, RdfGenerationLease};
pub use typescript_object_key_expression::{
    TypeScriptObjectKeyExpressionPage, TypeScriptObjectKeyExpressionReadError,
    TypeScriptObjectKeyExpressionReadRequest, TypeScriptObjectKeyExpressionReadUsage,
    TypeScriptObjectKeyExpressionRecord, read_typescript_object_key_expression_page,
};

pub use typescript_object_spread::{
    TypeScriptObjectSpreadPage, TypeScriptObjectSpreadReadError, TypeScriptObjectSpreadReadRequest,
    TypeScriptObjectSpreadReadUsage, TypeScriptObjectSpreadRecord,
    read_typescript_object_spread_page,
};

/// Exact source reads that do not require lexical or semantic graph residency.
pub use service::read_source_authority;
