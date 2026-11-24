//! Canonical capability registry for Rootlight's public MCP boundary.
//!
//! The registry records tool-level discovery facts and field/value-level
//! runtime dispositions. The capability gate combines these declarations with
//! the generated input schemas, so adding a field or enum value without
//! reviewing its runtime behavior fails deterministically. Declarations remain
//! an honest inventory, not a substitute for process-level acceptance tests.

use crate::ErrorCode;
use crate::batch::{BATCH_TOOL_REGISTRY, batch_descriptor_for_tool};
use crate::catalog::{ExposureProfile, McpTool};
use crate::vertical::ResponseProfile;
use serde::Serialize;

/// Namespaced MCP `_meta` key carrying Rootlight capability discovery.
pub const DISCOVERY_METADATA_KEY: &str = "rootlight/capabilities";

/// How a public capability is currently satisfied at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityStatus {
    /// Fully implemented and accepted with process evidence.
    Implemented,
    /// Rejected before execution with the attached stable public error.
    UnsupportedStableError,
    /// Available only within the attached bounded fallback.
    FallbackLimited,
    /// Accepted by the schema but not safely or observably implemented.
    Blocked,
}

impl CapabilityStatus {
    /// Returns the stable machine-readable status name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Implemented => "implemented",
            Self::UnsupportedStableError => "unsupported_stable_error",
            Self::FallbackLimited => "fallback_limited",
            Self::Blocked => "blocked",
        }
    }
}

/// An exception to a tool's default field disposition.
///
/// Rules use generated-schema paths such as `budget.max_tokens` and
/// `operations[].local_budget`. A value of `None` applies to the field and its
/// descendants; a value-specific rule takes precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityRule {
    /// Generated-schema field path.
    pub path: &'static str,
    /// Optional JSON enum, const, or boolean value.
    pub value: Option<&'static str>,
    /// Runtime disposition for this field or value.
    pub status: CapabilityStatus,
    /// Stable public error returned before execution, when applicable.
    pub error_code: Option<ErrorCode>,
    /// Source-free explanation of the limitation or supported behavior.
    pub summary: &'static str,
}

impl CapabilityRule {
    /// Reports whether discovery should expose this rule as a limitation.
    ///
    /// Explicit accepted ancestors are review markers for fail-closed
    /// admission, not user-facing limitations.
    #[must_use]
    fn is_public_limitation(self) -> bool {
        self.status != CapabilityStatus::Implemented
            && !(self.status == CapabilityStatus::FallbackLimited
                && self.summary == ACCEPTED_FALLBACK_SUMMARY)
    }
}

/// Pagination behavior advertised for one tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaginationSemantics {
    /// The operation does not return a read result.
    NotApplicable,
    /// The cursor is authenticated and bound to the request shape.
    AuthenticatedCursor,
    /// The result is complete within its fixed construction bound.
    BoundedComplete,
    /// Truncation is explicit and callers must narrow the request.
    ExplicitTruncation,
    /// More detail is retrieved through a separately authenticated handle.
    ProgressiveHandle,
    /// Batch children preserve their own continuation semantics.
    ChildContinuations,
}

impl PaginationSemantics {
    /// Returns the stable machine-readable pagination name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotApplicable => "not_applicable",
            Self::AuthenticatedCursor => "authenticated_cursor",
            Self::BoundedComplete => "bounded_complete",
            Self::ExplicitTruncation => "explicit_truncation",
            Self::ProgressiveHandle => "progressive_handle",
            Self::ChildContinuations => "child_continuations",
        }
    }
}

/// Generation behavior advertised for one tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationSemantics {
    /// The operation is not generation-bound.
    None,
    /// The operation creates and may publish a new generation.
    CreatesGeneration,
    /// The request selects an active or explicit immutable generation.
    SelectsGeneration,
    /// The request accepts a selector, but the current adapter returns active.
    ActiveGenerationFallback,
    /// Two immutable generations are selected for structural comparison.
    ComparesGenerations,
    /// A batch resolves and pins one selector for its nested operations.
    ///
    /// Field rules separately describe whether explicit historical selectors
    /// are currently available.
    BatchInherited,
}

impl GenerationSemantics {
    /// Returns the stable machine-readable generation name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::CreatesGeneration => "creates_generation",
            Self::SelectsGeneration => "selects_generation",
            Self::ActiveGenerationFallback => "active_generation_fallback",
            Self::ComparesGenerations => "compares_generations",
            Self::BatchInherited => "batch_inherited",
        }
    }
}

/// Budget behavior advertised for one tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetSemantics {
    /// The public input has no budget control.
    None,
    /// At least one request budget dimension is enforced.
    PerRequest,
    /// A dedicated token budget bounds the assembled response.
    TokenBudget,
    /// A schema-level budget exists but is rejected by the current executor.
    Unsupported,
}

impl BudgetSemantics {
    /// Returns the stable machine-readable budget name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::PerRequest => "per_request",
            Self::TokenBudget => "token_budget",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Public input field used to select a response representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseProfileField {
    /// Canonical response-profile field spelling.
    ResponseProfile,
    /// Legacy field spelling retained by change-domain contracts.
    Profile,
}

impl ResponseProfileField {
    /// Returns the exact field name accepted by the tool's current wire contract.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ResponseProfile => "response_profile",
            Self::Profile => "profile",
        }
    }
}

/// Response representations truthfully available for one public tool.
///
/// Fixed tools have no profile selector. Selectable tools advertise the exact
/// current wire field, omission default, and closed set of accepted values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(
    tag = "mode",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum ResponseProfileSupport {
    /// The tool always returns one fixed representation.
    Fixed {
        /// Representation applied to every successful response.
        representation: ResponseProfile,
    },
    /// The caller may select from a closed set of representations.
    Selectable {
        /// Exact input field accepted by the current contract version.
        wire_field: ResponseProfileField,
        /// Closed set of accepted response profiles.
        supported: &'static [ResponseProfile],
        /// Profile applied when the selector is omitted.
        default: ResponseProfile,
    },
}

/// Safe machine-readable capability metadata exposed through MCP discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryCapabilityMetadata {
    /// Public tool contract version.
    pub contract_version: &'static str,
    /// Fingerprint of the reviewed generated input shape.
    pub input_shape_hash: &'static str,
    /// Aggregate runtime disposition.
    pub status: &'static str,
    /// Profiles in which the tool may be discovered.
    pub profiles: Vec<&'static str>,
    /// Response representations available independently of exposure profiles.
    pub response_profiles: ResponseProfileSupport,
    /// Whether the tool may be nested in a public batch.
    pub batch_eligible: bool,
    /// Whether bounded explain mode is served.
    pub explain_supported: bool,
    /// Pagination behavior.
    pub pagination: &'static str,
    /// Immutable-generation behavior.
    pub generation: &'static str,
    /// Request-budget behavior.
    pub budget: &'static str,
    /// Whether nested operations share one enforced child-execution budget.
    pub batch_shared_budget: bool,
    /// Concise source-free aggregate limitation.
    pub fallback_summary: &'static str,
    /// Versioned lifecycle semantics for tools that create operations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<DiscoveryLifecycleMetadata>,
    /// Reviewed field or value limitations.
    pub limitations: Vec<DiscoveryCapabilityLimit>,
}

/// Machine-readable lifecycle semantics for an operation-creating tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryLifecycleMetadata {
    /// Version of this discovery-only lifecycle profile.
    pub version: &'static str,
    /// Whether an existing repository identity may select an update target.
    pub update_by_repository_id: bool,
    /// Closed indexing modes accepted by the fallback.
    pub accepted_modes: Vec<&'static str>,
    /// Closed indexing scope accepted by the fallback.
    pub scope: &'static str,
    /// Whether a successful call always returns a terminal result.
    pub synchronous_terminal: bool,
    /// Maximum attached call lifetime.
    pub max_wait_ms: u32,
    /// Whether work may outlive the submitting connection.
    pub detached: bool,
    /// Idempotency guarantee at the public tool boundary.
    pub public_idempotency: &'static str,
    /// Whether retrying the same internal operation identity is idempotent.
    pub internal_operation_retry: bool,
    /// Persistence scope for operation and generation state.
    pub state_persistence: &'static str,
    /// Required recovery action after process restart.
    pub restart_behavior: &'static str,
    /// Visibility guarantee for successful publication.
    pub publication: &'static str,
}

/// One safe field/value limitation exposed through discovery metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryCapabilityLimit {
    /// Generated-schema field path.
    pub field: &'static str,
    /// Closed value when the rule applies to one value only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<&'static str>,
    /// Runtime disposition.
    pub status: &'static str,
    /// Stable pre-execution error when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ErrorCode>,
    /// Concise source-free explanation.
    pub summary: &'static str,
}

/// One tool's canonical capability entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolCapability {
    /// The tool this entry describes.
    pub tool: McpTool,
    /// Contract schema version this entry is written against.
    pub contract_version: &'static str,
    /// SHA-256 of sorted generated input field paths and closed values.
    pub input_shape_hash: &'static str,
    /// Profiles that expose this tool, in ascending privilege order.
    pub profiles: &'static [ExposureProfile],
    /// Response representations accepted by the current public contract.
    pub response_profiles: ResponseProfileSupport,
    /// Whether the tool may appear inside a public `query.batch`.
    pub batch_eligible: bool,
    /// Whether the tool exposes a source-free explain plan.
    pub explain_supported: bool,
    /// Internal process handler used to route the public tool.
    ///
    /// This path is retained in evidence artifacts and is intentionally omitted
    /// from public discovery metadata.
    pub handler_path: Option<&'static str>,
    /// Honest aggregate runtime disposition.
    pub status: CapabilityStatus,
    /// Disposition inherited by fields without a more specific rule.
    pub default_field_status: CapabilityStatus,
    /// Field and value exceptions reviewed against the current executor.
    pub rules: &'static [CapabilityRule],
    /// Public pagination behavior.
    pub pagination: PaginationSemantics,
    /// Public generation behavior.
    pub generation: GenerationSemantics,
    /// Public budget behavior.
    pub budget: BudgetSemantics,
    /// Whether `query.batch` enforces one shared child-execution budget.
    pub batch_shared_budget: bool,
    /// Source-free, concise fallback description safe for discovery.
    pub fallback_summary: &'static str,
}

impl ToolCapability {
    /// Resolves the reviewed disposition for one generated field or value.
    ///
    /// Value-specific rules win over exact field rules, and exact field rules
    /// win over ancestor rules. Unlisted fields inherit the conservative tool
    /// default, while the shape hash ensures that schema additions still
    /// require an explicit registry review.
    #[must_use]
    pub fn disposition(self, path: &str, value: Option<&str>) -> CapabilityRule {
        if let Some(value) = value
            && let Some(rule) = self
                .rules
                .iter()
                .find(|rule| rule.path == path && rule.value == Some(value))
        {
            return *rule;
        }
        if let ResponseProfileSupport::Selectable {
            wire_field,
            supported,
            ..
        } = self.response_profiles
            && path == wire_field.name()
            && let Some((profile, name)) = match value {
                Some("compact") => Some((ResponseProfile::Compact, "compact")),
                Some("standard") => Some((ResponseProfile::Standard, "standard")),
                Some("evidence") => Some((ResponseProfile::Evidence, "evidence")),
                _ => None,
            }
            && !supported.contains(&profile)
        {
            // Schema-excluded profiles have no field/value rule to advertise.
            return CapabilityRule {
                path: wire_field.name(),
                value: Some(name),
                status: CapabilityStatus::UnsupportedStableError,
                error_code: Some(ErrorCode::InvalidArgument),
                summary: "the response profile is outside the current input contract",
            };
        }
        if let Some(rule) = self
            .rules
            .iter()
            .filter(|rule| rule.value.is_none() && path_is_within(path, rule.path))
            .max_by_key(|rule| rule.path.len())
        {
            return *rule;
        }
        CapabilityRule {
            path: "",
            value: None,
            status: self.default_field_status,
            error_code: None,
            summary: self.fallback_summary,
        }
    }
}

fn path_is_within(path: &str, ancestor: &str) -> bool {
    path == ancestor
        || path
            .strip_prefix(ancestor)
            .is_some_and(|suffix| suffix.starts_with('.') || suffix.starts_with("[]"))
}

const SCOUT_PROFILES: &[ExposureProfile] = &[
    ExposureProfile::Scout,
    ExposureProfile::Analysis,
    ExposureProfile::Developer,
];
const ANALYSIS_PROFILES: &[ExposureProfile] =
    &[ExposureProfile::Analysis, ExposureProfile::Developer];
const DEVELOPER_PROFILES: &[ExposureProfile] = &[ExposureProfile::Developer];
const COMPACT_RESPONSE_PROFILES: &[ResponseProfile] = &[ResponseProfile::Compact];
const ANALYTICAL_RESPONSE_PROFILES: &[ResponseProfile] = &[
    ResponseProfile::Compact,
    ResponseProfile::Standard,
    ResponseProfile::Evidence,
];

const fn unsupported(path: &'static str, summary: &'static str) -> CapabilityRule {
    CapabilityRule {
        path,
        value: None,
        status: CapabilityStatus::UnsupportedStableError,
        error_code: Some(ErrorCode::UnsupportedCapability),
        summary,
    }
}

const fn unsupported_value(
    path: &'static str,
    value: &'static str,
    summary: &'static str,
) -> CapabilityRule {
    CapabilityRule {
        path,
        value: Some(value),
        status: CapabilityStatus::UnsupportedStableError,
        error_code: Some(ErrorCode::UnsupportedCapability),
        summary,
    }
}

const fn implemented(path: &'static str, summary: &'static str) -> CapabilityRule {
    CapabilityRule {
        path,
        value: None,
        status: CapabilityStatus::Implemented,
        error_code: None,
        summary,
    }
}

const fn implemented_value(
    path: &'static str,
    value: &'static str,
    summary: &'static str,
) -> CapabilityRule {
    CapabilityRule {
        path,
        value: Some(value),
        status: CapabilityStatus::Implemented,
        error_code: None,
        summary,
    }
}

const fn fallback_limited(path: &'static str, summary: &'static str) -> CapabilityRule {
    CapabilityRule {
        path,
        value: None,
        status: CapabilityStatus::FallbackLimited,
        error_code: None,
        summary,
    }
}

const ACCEPTED_FALLBACK_SUMMARY: &str =
    "accepted with the tool's documented bounded fallback semantics";

const fn accepted_fallback(path: &'static str) -> CapabilityRule {
    fallback_limited(path, ACCEPTED_FALLBACK_SUMMARY)
}

const REPO_INDEX_RULES: &[CapabilityRule] = &[
    accepted_fallback("root"),
    accepted_fallback("mode"),
    implemented(
        "detached",
        "selects attached execution or durable work independent of the requesting transport",
    ),
    implemented_value(
        "detached",
        "true",
        "continues durable indexing after the requesting transport disconnects",
    ),
    implemented_value("detached", "false", "selects attached execution"),
    implemented_value(
        "mode",
        "auto",
        "selects the strongest analysis available in the connected daemon",
    ),
    implemented_value(
        "mode",
        "structural",
        "selects audited in-process structural analysis",
    ),
    implemented_value(
        "mode",
        "deep",
        "selects native-isolated whole-project semantic analysis",
    ),
    implemented_value(
        "mode",
        "rebuild",
        "constructs a clean generation without reusing retained index artifacts",
    ),
    implemented(
        "wait_ms",
        "waits up to the requested bound for operation progress or completion",
    ),
];

const REPO_STATUS_RULES: &[CapabilityRule] = &[
    accepted_fallback("repository"),
    implemented(
        "generation",
        "selects the active or one retained exact repository generation",
    ),
    implemented(
        "coverage_detail",
        "summary is the default and language returns bounded per-language coverage",
    ),
    implemented_value(
        "coverage_detail",
        "summary",
        "returns aggregate repository coverage",
    ),
    implemented_value(
        "coverage_detail",
        "language",
        "returns aggregate and bounded per-language coverage",
    ),
    unsupported_value(
        "coverage_detail",
        "project",
        "project coverage is not served because project boundaries are not indexed",
    ),
    unsupported_value(
        "coverage_detail",
        "file",
        "file coverage is not served because repo status has no file scope",
    ),
    implemented(
        "include_operations",
        "true returns bounded current and recent repository index operations",
    ),
    implemented(
        "require_freshness",
        "enforces structural or semantic freshness before returning status",
    ),
    accepted_fallback("response_profile"),
    implemented("explain", "returns a deterministic source-free plan"),
    unsupported("budget", "custom response budgets are not served"),
    unsupported_value(
        "response_profile",
        "evidence",
        "only compact response projection is served",
    ),
    unsupported_value(
        "response_profile",
        "standard",
        "only compact response projection is served",
    ),
];

const REPO_LIST_RULES: &[CapabilityRule] = &[
    accepted_fallback("max_results"),
    accepted_fallback("response_profile"),
    implemented("explain", "returns a deterministic source-free plan"),
    implemented("cursor", "uses an authenticated request-bound continuation"),
    implemented(
        "query",
        "filters canonical display names and aliases before pagination",
    ),
    implemented(
        "states",
        "filters canonical lifecycle states before pagination",
    ),
    unsupported_value(
        "response_profile",
        "evidence",
        "only compact response projection is served",
    ),
    unsupported_value(
        "response_profile",
        "standard",
        "only compact response projection is served",
    ),
];

const OPERATION_STATUS_RULES: &[CapabilityRule] = &[
    implemented("operation_id", "selects the repository operation"),
    implemented("action", "selects status retrieval or cancellation"),
    implemented("wait_ms", "bounds the operation status wait"),
    implemented("after_revision", "waits for a newer operation revision"),
];

const CODE_LOCATE_RULES: &[CapabilityRule] = &[
    accepted_fallback("repository"),
    accepted_fallback("generation"),
    accepted_fallback("query"),
    accepted_fallback("search_modes"),
    implemented(
        "languages",
        "filters lexical candidates by canonical language",
    ),
    accepted_fallback("max_results"),
    implemented("budget", "reduces the common hard execution budget"),
    implemented(
        "response_profile",
        "selects compact, standard, or bounded evidence representation",
    ),
    implemented("explain", "returns a deterministic source-free plan"),
    implemented("cursor", "uses an authenticated request-bound continuation"),
    implemented(
        "kinds",
        "filters entity kind unions before candidate counting and pagination",
    ),
    implemented(
        "scope",
        "selects bounded path scope while unsupported scope dimensions remain typed",
    ),
    implemented(
        "scope.paths",
        "filters lexical candidates by canonical repository-relative path prefixes before ranking",
    ),
    unsupported("scope.packages", "package scope filtering is not served"),
    unsupported(
        "scope.build_targets",
        "build-target scope filtering is not served",
    ),
    unsupported("scope.symbols", "symbol scope filtering is not served"),
    unsupported(
        "related_to",
        "relationship-constrained lookup is not served",
    ),
    unsupported("min_confidence", "confidence filtering is not served"),
    unsupported("budget.evidence_level", "evidence projection is not served"),
    unsupported_value(
        "search_modes[]",
        "docs",
        "documentation search is not served",
    ),
    implemented_value(
        "search_modes[]",
        "path",
        "searches normalized source paths by bounded prefix",
    ),
    unsupported_value(
        "search_modes[]",
        "semantic",
        "semantic search is not served",
    ),
    unsupported_value(
        "search_modes[]",
        "structural",
        "structural search is not served",
    ),
];

const SYMBOL_EXPLAIN_RULES: &[CapabilityRule] = &[
    implemented("repository", "selects the owning indexed repository"),
    implemented(
        "generation",
        "selects an active or retained immutable generation",
    ),
    implemented(
        "symbol_ids",
        "selects one to sixteen stable symbol identities",
    ),
    implemented(
        "include_provenance",
        "selects none, compact, or full bounded provenance",
    ),
    implemented(
        "response_profile",
        "selects compact, standard, or bounded evidence representation",
    ),
    implemented("explain", "returns a deterministic source-free plan"),
    implemented("sections", "selects bounded explanation sections"),
    implemented(
        "relation_sample_limit",
        "bounds typed relation samples per relation predicate",
    ),
    implemented(
        "source_preview_lines",
        "bounds generation-pinned untrusted source preview lines",
    ),
    implemented("budget", "reduces the common hard execution budget"),
    implemented(
        "budget.evidence_level",
        "caps optional provenance detail without weakening correctness metadata",
    ),
    implemented_value(
        "include_provenance",
        "full",
        "returns available frontend-version and resolver-rule provenance",
    ),
];

const SYMBOL_RELATIONSHIPS_RULES: &[CapabilityRule] = &[
    accepted_fallback("repository"),
    accepted_fallback("generation"),
    accepted_fallback("symbol_ids"),
    implemented(
        "relations",
        "selects one or more explicitly supported static relation families",
    ),
    accepted_fallback("direction"),
    accepted_fallback("min_confidence"),
    accepted_fallback("include_candidates"),
    accepted_fallback("max_results"),
    implemented(
        "response_profile",
        "selects compact, standard, or bounded evidence representation",
    ),
    implemented("explain", "returns a deterministic source-free plan"),
    implemented("cursor", "uses an authenticated request-bound continuation"),
    unsupported("scope", "structural scope filtering is not served"),
    unsupported_value(
        "include_candidates",
        "true",
        "ambiguous candidate projection is not served",
    ),
    implemented_value("relations[]", "calls", "serves direct call edges"),
    implemented_value(
        "relations[]",
        "called_by",
        "serves inbound direct call edges",
    ),
    implemented_value("relations[]", "references", "serves static reference edges"),
    implemented_value("relations[]", "types", "serves static type edges"),
    implemented_value(
        "relations[]",
        "implements",
        "serves static implementation edges",
    ),
    implemented_value("relations[]", "imports", "serves static import edges"),
    implemented_value(
        "relations[]",
        "tests",
        "serves test-to-production edges; use inbound traversal from production symbols",
    ),
    unsupported_value(
        "relations[]",
        "ownership",
        "ownership relations are not served",
    ),
    unsupported_value(
        "relations[]",
        "service_call",
        "service-call relations are not served",
    ),
    implemented_value(
        "relations[]",
        "calls_route",
        "serves outward handler-to-route relations when indexed",
    ),
    unsupported_value(
        "relations[]",
        "messaging",
        "messaging relations are not served",
    ),
    unsupported_value(
        "relations[]",
        "reads_table",
        "database-read relations are not served",
    ),
    unsupported_value(
        "relations[]",
        "writes_table",
        "database-write relations are not served",
    ),
    unsupported_value(
        "relations[]",
        "build_dependency",
        "build-dependency relations are not served",
    ),
    unsupported_value(
        "relations[]",
        "data_flow",
        "data-flow relations are not served",
    ),
    unsupported_value("relations[]", "history", "history relations are not served"),
    implemented("budget", "reduces the common hard execution budget"),
    unsupported("budget.evidence_level", "evidence projection is not served"),
];

const FLOW_TRACE_RULES: &[CapabilityRule] = &[
    accepted_fallback("repository"),
    accepted_fallback("generation"),
    accepted_fallback("from"),
    accepted_fallback("to"),
    accepted_fallback("relations"),
    accepted_fallback("direction"),
    accepted_fallback("max_depth"),
    accepted_fallback("max_paths"),
    accepted_fallback("min_confidence"),
    implemented(
        "cross_repository",
        "stitches target-directed paths across active repository generations",
    ),
    implemented(
        "response_profile",
        "selects compact, standard, or bounded evidence representation",
    ),
    implemented("explain", "returns a deterministic source-free plan"),
    unsupported(
        "path_policy",
        "explicit path selection policy is not served",
    ),
    implemented("budget", "reduces the common hard execution budget"),
    unsupported("budget.evidence_level", "evidence projection is not served"),
    unsupported("from.route_id", "route endpoints are not served"),
    unsupported("from.service_id", "service endpoints are not served"),
    unsupported(
        "from.database_object_id",
        "database endpoints are not served",
    ),
    unsupported("to.route_id", "route endpoints are not served"),
    unsupported("to.service_id", "service endpoints are not served"),
    unsupported("to.database_object_id", "database endpoints are not served"),
    implemented_value("relations[]", "calls", "serves direct call edges"),
    implemented_value("relations[]", "references", "serves static reference edges"),
    implemented_value("relations[]", "types", "serves static type edges"),
    implemented_value(
        "relations[]",
        "implements",
        "serves static implementation edges",
    ),
    implemented_value("relations[]", "imports", "serves static import edges"),
    unsupported_value(
        "relations[]",
        "called_by",
        "use calls with inbound direction instead",
    ),
    implemented_value(
        "relations[]",
        "tests",
        "traverses test-to-production edges; use inbound traversal from production symbols",
    ),
    unsupported_value(
        "relations[]",
        "ownership",
        "ownership relations are not served",
    ),
    unsupported_value(
        "relations[]",
        "service_call",
        "service-call relations are not served",
    ),
    implemented_value(
        "relations[]",
        "calls_route",
        "traverses outward handler-to-route relations when indexed",
    ),
    unsupported_value(
        "relations[]",
        "messaging",
        "messaging relations are not served",
    ),
    unsupported_value(
        "relations[]",
        "reads_table",
        "database-read relations are not served",
    ),
    unsupported_value(
        "relations[]",
        "writes_table",
        "database-write relations are not served",
    ),
    unsupported_value(
        "relations[]",
        "build_dependency",
        "build-dependency relations are not served",
    ),
    unsupported_value(
        "relations[]",
        "data_flow",
        "data-flow relations are not served",
    ),
    unsupported_value("relations[]", "history", "history relations are not served"),
];

const CHANGE_IMPACT_RULES: &[CapabilityRule] = &[
    implemented("repository", "selects the owning indexed repository"),
    implemented(
        "generation",
        "selects an active or retained immutable generation",
    ),
    implemented(
        "change",
        "resolves bounded explicit, working-tree, and revision-range changes",
    ),
    implemented(
        "relation_policy",
        "selects standard, conservative, or direct-only propagation",
    ),
    implemented("max_depth", "bounds transitive propagation depth"),
    implemented("include_tests", "selects bounded related test candidates"),
    implemented(
        "include_history",
        "selects bounded indexed historical signals",
    ),
    implemented("min_confidence", "filters propagated impacts by confidence"),
    implemented(
        "profile",
        "selects compact, standard, or bounded evidence representation",
    ),
    implemented("explain", "returns a deterministic source-free plan"),
    implemented(
        "scope",
        "bounds impacts by path, package, and service identities",
    ),
    implemented("budget", "reduces the common hard execution budget"),
    implemented(
        "budget.evidence_level",
        "accepts an evidence ceiling while retaining mandatory risk and coverage truth",
    ),
    implemented(
        "change.working_tree",
        "collects a read-only bounded staged, unstaged, or combined Git diff",
    ),
    implemented(
        "change.revision_range",
        "collects a read-only bounded explicit Git revision diff",
    ),
    implemented_value(
        "include_history",
        "true",
        "uses indexed bounded history and reports its absence in risk reasons",
    ),
    implemented_value(
        "relation_policy",
        "conservative",
        "adds bounded service, data, ownership, test, and history relation families",
    ),
];

const TESTS_SELECT_RULES: &[CapabilityRule] = &[
    implemented("repository", "selects the owning indexed repository"),
    implemented(
        "generation",
        "selects an active or retained immutable generation",
    ),
    implemented(
        "seeds",
        "resolves bounded symbol, path, change, and build-target seeds",
    ),
    implemented(
        "test_kinds",
        "filters all declared test-kind classifications",
    ),
    implemented("max_tests", "bounds deterministic ranked candidates"),
    implemented(
        "include_commands",
        "returns inert declarative command metadata",
    ),
    implemented(
        "profile",
        "selects compact, standard, or bounded evidence representation",
    ),
    implemented("explain", "returns a deterministic source-free plan"),
    implemented("budget", "reduces the common hard execution budget"),
    implemented(
        "budget.evidence_level",
        "accepts an evidence ceiling while retaining mandatory selection rationale and gaps",
    ),
    implemented(
        "execution_budget",
        "bounds aggregate estimated cost and slow candidates",
    ),
    implemented("frameworks", "filters normalized observed test frameworks"),
    implemented(
        "seeds.paths",
        "resolves exact indexed repository-relative paths",
    ),
    implemented(
        "seeds.change",
        "derives path and symbol seeds from bounded change selectors",
    ),
    implemented(
        "seeds.build_targets",
        "resolves indexed build-target identities",
    ),
    implemented_value(
        "test_kinds[]",
        "integration",
        "selects integration-test candidates",
    ),
    implemented_value("test_kinds[]", "e2e", "selects end-to-end test candidates"),
    implemented_value(
        "test_kinds[]",
        "contract",
        "selects contract-test candidates",
    ),
    implemented_value("test_kinds[]", "static", "selects static-check candidates"),
    implemented_value("test_kinds[]", "build", "selects build-check candidates"),
];

const ARCHITECTURE_OVERVIEW_RULES: &[CapabilityRule] = &[
    implemented("repository", "selects the owning indexed repository"),
    implemented(
        "generation",
        "selects an active or retained immutable generation",
    ),
    implemented(
        "scope",
        "bounds components by path, package, build-target, or symbol identities",
    ),
    implemented("views", "selects all declared architecture projections"),
    implemented(
        "detail",
        "selects summary, standard, or detailed bounded component evidence",
    ),
    implemented(
        "max_components",
        "bounds deterministic component and connection projection",
    ),
    implemented(
        "include_edges",
        "selects aggregated directed architecture connections",
    ),
    implemented(
        "min_confidence",
        "filters heuristic architecture connections and hotspots",
    ),
    implemented(
        "response_profile",
        "selects compact, standard, or bounded evidence representation",
    ),
    implemented("explain", "returns a deterministic source-free plan"),
    implemented("budget", "reduces the common hard execution budget"),
    implemented(
        "budget.evidence_level",
        "accepts an evidence ceiling while retaining coverage and trust caveats",
    ),
    implemented_value("views[]", "modules", "serves module decomposition"),
    implemented_value("views[]", "packages", "serves package decomposition"),
    implemented_value("views[]", "services", "serves service boundaries"),
    implemented_value(
        "views[]",
        "data",
        "serves normalized data-object structure when indexed",
    ),
    implemented_value("views[]", "build", "serves normalized build targets"),
    implemented_value(
        "views[]",
        "ownership",
        "reports ownership projection coverage without inventing owners",
    ),
    implemented_value(
        "views[]",
        "communities",
        "serves deterministic structural communities",
    ),
    implemented_value(
        "views[]",
        "hotspots",
        "serves bounded structural hotspot signals",
    ),
    implemented_value("detail", "summary", "serves count-oriented summaries"),
    implemented_value(
        "detail",
        "standard",
        "serves components and aggregated connections",
    ),
    implemented_value(
        "detail",
        "detailed",
        "serves bounded generation-pinned component evidence",
    ),
];

const ARCHITECTURE_CYCLES_RULES: &[CapabilityRule] = &[
    implemented("repository", "selects the owning indexed repository"),
    implemented(
        "generation",
        "selects an active or retained immutable generation",
    ),
    implemented(
        "scope",
        "bounds the cycle graph by path, package, build-target, or symbol identities",
    ),
    implemented(
        "projection",
        "selects bounded relation families and aggregation level",
    ),
    implemented("min_size", "filters strongly connected components by size"),
    implemented("max_cycles", "bounds deterministic ranked cycle results"),
    implemented(
        "include_self_cycles",
        "selects size-one strongly connected components with self edges",
    ),
    implemented(
        "rank_by",
        "orders components by size, edge weight, change risk, or break cost",
    ),
    implemented(
        "response_profile",
        "selects compact, standard, or bounded evidence representation",
    ),
    implemented("explain", "returns a deterministic source-free plan"),
    implemented("budget", "reduces the common hard execution budget"),
    implemented(
        "budget.evidence_level",
        "accepts an evidence ceiling while retaining minimal cycle and gap evidence",
    ),
    implemented_value(
        "projection.level",
        "symbol",
        "detects cycles between symbols",
    ),
    implemented_value(
        "projection.level",
        "module",
        "detects cycles between normalized modules",
    ),
    implemented_value(
        "projection.level",
        "package",
        "detects cycles between normalized packages",
    ),
    implemented_value(
        "projection.level",
        "build_target",
        "detects cycles between normalized build targets",
    ),
    implemented_value(
        "projection.level",
        "service",
        "detects cycles between normalized services",
    ),
    implemented_value(
        "projection.relations[]",
        "calls",
        "serves direct call edges",
    ),
    implemented_value(
        "projection.relations[]",
        "references",
        "serves static reference edges",
    ),
    implemented_value(
        "projection.relations[]",
        "types",
        "serves static type edges",
    ),
    implemented_value(
        "projection.relations[]",
        "implements",
        "serves static implementation edges",
    ),
    implemented_value(
        "projection.relations[]",
        "imports",
        "serves static import edges",
    ),
    implemented_value(
        "projection.relations[]",
        "called_by",
        "serves reversed direct call edges",
    ),
    implemented_value(
        "projection.relations[]",
        "tests",
        "serves normalized test relations when indexed",
    ),
    implemented_value(
        "projection.relations[]",
        "ownership",
        "admits ownership relations while reporting unavailable adapter coverage",
    ),
    implemented_value(
        "projection.relations[]",
        "service_call",
        "serves normalized service-call relations",
    ),
    implemented_value(
        "projection.relations[]",
        "calls_route",
        "serves normalized route-call relations",
    ),
    implemented_value(
        "projection.relations[]",
        "messaging",
        "serves normalized publish and consume relations",
    ),
    implemented_value(
        "projection.relations[]",
        "reads_table",
        "serves normalized database-read relations",
    ),
    implemented_value(
        "projection.relations[]",
        "writes_table",
        "serves normalized database-write relations",
    ),
    implemented_value(
        "projection.relations[]",
        "build_dependency",
        "serves normalized build-dependency relations",
    ),
    implemented_value(
        "projection.relations[]",
        "data_flow",
        "serves normalized data read and write relations",
    ),
    implemented_value(
        "projection.relations[]",
        "history",
        "serves normalized co-change relations",
    ),
    implemented_value("rank_by", "size", "ranks larger components first"),
    implemented_value(
        "rank_by",
        "edge_weight",
        "ranks higher aggregate-confidence components first",
    ),
    implemented_value(
        "rank_by",
        "change_risk",
        "ranks components with more internal history edges first",
    ),
    implemented_value(
        "rank_by",
        "break_cost",
        "ranks more expensive minimum break candidates first",
    ),
];

const CODE_DEAD_RULES: &[CapabilityRule] = &[
    implemented("repository", "selects the owning indexed repository"),
    implemented(
        "generation",
        "selects an active or retained immutable generation",
    ),
    implemented(
        "scope",
        "bounds observations by path, package, build-target, or symbol identities",
    ),
    implemented(
        "entry_point_policy",
        "selects a named policy or a bounded caller-supplied stable root set",
    ),
    implemented(
        "include_exported",
        "controls exported-symbol candidate suppression",
    ),
    implemented(
        "include_tests",
        "controls test-symbol candidate suppression",
    ),
    implemented(
        "min_confidence",
        "sets the minimum admitted static reachability edge confidence",
    ),
    implemented(
        "max_candidates",
        "bounds deterministic confidence-ranked observations",
    ),
    implemented(
        "response_profile",
        "selects compact, standard, or bounded evidence representation",
    ),
    implemented("explain", "returns a deterministic source-free plan"),
    implemented_value(
        "entry_point_policy",
        "standard",
        "uses a disclosed mixed static entry-point model",
    ),
    implemented_value(
        "entry_point_policy",
        "library",
        "uses the normalized exported library surface",
    ),
    implemented_value(
        "entry_point_policy",
        "application",
        "uses normalized application mains and registered handlers",
    ),
    implemented_value(
        "entry_point_policy",
        "framework_specific",
        "uses normalized routes, services, and framework registrations",
    ),
    implemented("budget", "reduces the common hard execution budget"),
    implemented(
        "budget.evidence_level",
        "accepts an evidence ceiling while retaining reachability uncertainty and caveats",
    ),
];

const HISTORY_COMPARE_RULES: &[CapabilityRule] = &[
    implemented(
        "repository",
        "selects the repository containing both states",
    ),
    implemented(
        "base",
        "resolves a retained generation or a Git ref matching the indexed tree",
    ),
    implemented(
        "head",
        "resolves a retained generation or a Git ref matching the indexed tree",
    ),
    implemented("scope", "combines path package service and symbol bounds"),
    implemented(
        "change_kinds",
        "filters entity signature relation architecture ownership test route and data deltas",
    ),
    implemented(
        "max_results",
        "bounds deterministic significance-ranked changes",
    ),
    implemented(
        "include_unchanged_context",
        "includes stable identity lineage context when requested",
    ),
    implemented(
        "profile",
        "selects compact standard or bounded evidence representation",
    ),
    implemented("explain", "returns a deterministic source-free plan"),
    implemented("budget", "reduces the common hard execution budget"),
    implemented(
        "budget.evidence_level",
        "reduces optional evidence representation without changing detected deltas",
    ),
];

const PLAN_CHANGE_RULES: &[CapabilityRule] = &[
    implemented("repository", "selects the repository to plan against"),
    implemented(
        "generation",
        "pins every provider to one immutable generation",
    ),
    implemented(
        "objective",
        "selects the objective-specific ordered plan policy",
    ),
    implemented(
        "objective_text",
        "is preserved as a caller-authored outcome to validate in the first plan step",
    ),
    implemented(
        "targets",
        "resolves symbols files packages routes and located-result handles",
    ),
    implemented(
        "constraints",
        "adds a bounded caller-constraint verification step",
    ),
    implemented(
        "change_context",
        "expands impact evidence and targets from working-tree Git or hypothetical changes",
    ),
    implemented(
        "max_steps",
        "bounds the valid dependency-ordered plan prefix",
    ),
    implemented(
        "profile",
        "selects compact, standard, or bounded evidence representation",
    ),
    implemented("explain", "returns a deterministic source-free plan"),
    implemented("budget", "reduces the common hard execution budget"),
    implemented(
        "budget.evidence_level",
        "bounds provider evidence retained in plan rationales",
    ),
];

const CONTEXT_PACK_RULES: &[CapabilityRule] = &[
    implemented(
        "repository",
        "selects the repository containing pack evidence",
    ),
    implemented(
        "generation",
        "pins all evidence providers to one immutable generation",
    ),
    implemented(
        "task",
        "drives objective inference and required-role policy",
    ),
    implemented(
        "seeds",
        "resolves symbol path route test located change and plan anchors",
    ),
    implemented("explain", "returns a deterministic source-free plan"),
    implemented(
        "source_policy",
        "controls references, signatures, or bounded source snippets",
    ),
    implemented("sections", "selects compatible typed evidence roles"),
    implemented(
        "diversity",
        "biases optional evidence without displacing required roles",
    ),
    implemented(
        "min_confidence",
        "filters evidence below the inclusive confidence threshold",
    ),
    implemented(
        "response_profile",
        "selects compact, standard, or evidence source representation",
    ),
    implemented(
        "continuation",
        "resumes authenticated request-bound evidence frontiers",
    ),
    implemented("token_budget", "bounds assembled context tokens"),
];

const SOURCE_READ_RULES: &[CapabilityRule] = &[
    accepted_fallback("repository"),
    accepted_fallback("generation"),
    accepted_fallback("references"),
    implemented(
        "merge_overlaps",
        "canonically merges overlapping immutable ranges",
    ),
    implemented(
        "include_line_numbers",
        "selects optional one-based line metadata",
    ),
    implemented(
        "encoding",
        "selects lossless physical-encoding-aware text, exact UTF-8 or explicit base64 bytes",
    ),
    implemented(
        "response_profile",
        "selects compact, standard, or evidence representation without changing source bytes",
    ),
    implemented("explain", "returns a deterministic source-free plan"),
    implemented(
        "context_lines_before",
        "expands UTF-8 selections by bounded leading lines",
    ),
    implemented(
        "context_lines_after",
        "expands UTF-8 selections by bounded trailing lines",
    ),
    implemented(
        "references[].symbol_id",
        "resolves the symbol definition in the pinned generation before reading source",
    ),
    implemented("max_source_bytes", "reduces the common source-byte ceiling"),
    implemented("budget", "reduces the common hard execution budget"),
    unsupported("budget.evidence_level", "evidence projection is not served"),
];

const SOURCE_EDITORCONFIG_RULES: &[CapabilityRule] = &[
    implemented("source", "authenticates the entire immutable physical file"),
    implemented(
        "budget",
        "enforces complete-or-error limits through final serialization",
    ),
    unsupported(
        "budget.evidence_level",
        "all declarations and provenance are preserved",
    ),
];

const CODE_OCCURRENCES_RULES: &[CapabilityRule] = &[
    implemented(
        "source",
        "authenticates an exact immutable SourceRef in a retained canonical generation",
    ),
    implemented(
        "roles",
        "preserves omitted all-role and present empty-role unions after source validation",
    ),
    implemented(
        "budget",
        "complete evidence or explicit resource refusal including final serialization",
    ),
    implemented(
        "budget.max_source_bytes",
        "authored source text consumption is zero",
    ),
    implemented(
        "budget.max_traversal_facts",
        "graph expansion consumption is zero",
    ),
    implemented(
        "budget.max_depth",
        "graph traversal depth consumption is zero",
    ),
    implemented(
        "budget.max_paths",
        "graph path expansion consumption is zero",
    ),
    unsupported(
        "budget.evidence_level",
        "every retained occurrence target and actual producer is preserved",
    ),
];

const SOURCE_FIND_RULES: &[CapabilityRule] = &[
    accepted_fallback("repository"),
    accepted_fallback("generation"),
    accepted_fallback("file_id"),
    accepted_fallback("literal"),
    accepted_fallback("maximum_scan_bytes"),
    accepted_fallback("maximum_matches"),
    accepted_fallback("cursor"),
    accepted_fallback("budget"),
    fallback_limited(
        "response_profile",
        "only compact source references are served",
    ),
];

const QUERY_ADVANCED_RULES: &[CapabilityRule] = &[
    accepted_fallback("repository"),
    accepted_fallback("generation"),
    accepted_fallback("query"),
    implemented("explain", "returns a deterministic source-free plan"),
    implemented("cursor", "uses an authenticated request-bound continuation"),
    implemented(
        "parameters",
        "binds typed scalars only at AST value positions before execution",
    ),
    implemented(
        "cost_limit",
        "rejects plans above the requested static cost ceiling",
    ),
    implemented("max_results", "bounds returned query rows"),
    implemented("max_depth", "bounds accepted query nesting"),
];

const QUERY_BATCH_RULES: &[CapabilityRule] = &[
    accepted_fallback("repository"),
    accepted_fallback("operations"),
    accepted_fallback("failure_policy"),
    implemented(
        "response_profile",
        "propagates compact, standard, or evidence representation to compatible child tools",
    ),
    implemented("explain", "returns a deterministic source-free plan"),
    fallback_limited(
        "generation",
        "active is resolved and pinned once; non-active explicit generations fail closed until retained-generation lookup is available",
    ),
    implemented_value(
        "generation",
        "active",
        "resolves and pins the active generation once for all nested operations",
    ),
    implemented(
        "budget",
        "enforces one server-bounded ledger across child work, orchestration, and final serialization",
    ),
    unsupported(
        "budget.evidence_level",
        "evidence representation is selected only through response_profile",
    ),
    implemented(
        "operations[].local_budget",
        "intersects every selected child dimension with the shared and server ceilings before work",
    ),
    unsupported(
        "operations[].local_budget.evidence_level",
        "child evidence representation is inherited from response_profile",
    ),
];

/// The closed set of tools permitted inside a public `query.batch`.
pub const BATCH_ELIGIBLE: [McpTool; 12] = build_batch_eligible();

const fn build_batch_eligible() -> [McpTool; 12] {
    let mut tools = [McpTool::CodeLocate; 12];
    let mut index = 0;
    while index < BATCH_TOOL_REGISTRY.len() {
        tools[index] = BATCH_TOOL_REGISTRY[index].tool;
        index += 1;
    }
    tools
}

/// Reports whether a tool is permitted inside a public batch.
#[must_use]
pub const fn is_batch_eligible(tool: McpTool) -> bool {
    match batch_descriptor_for_tool(tool) {
        Some(descriptor) => descriptor.eligible,
        None => false,
    }
}

/// The canonical capability registry, one entry per tool in catalog order.
pub const CAPABILITIES: [ToolCapability; 22] = build_capabilities();

/// Returns the canonical capability entry for one catalog tool.
#[must_use]
pub const fn capability_for(tool: McpTool) -> &'static ToolCapability {
    &CAPABILITIES[tool_as_u8(tool) as usize]
}

/// Builds the source-free capability metadata served through `tools/list`.
#[must_use]
pub fn discovery_metadata(tool: McpTool) -> DiscoveryCapabilityMetadata {
    let capability = capability_for(tool);
    let limitations = capability
        .rules
        .iter()
        .filter(|rule| rule.is_public_limitation())
        .map(|rule| DiscoveryCapabilityLimit {
            field: rule.path,
            value: rule.value,
            status: rule.status.name(),
            error_code: rule.error_code,
            summary: rule.summary,
        })
        .collect();
    DiscoveryCapabilityMetadata {
        contract_version: capability.contract_version,
        input_shape_hash: capability.input_shape_hash,
        status: capability.status.name(),
        profiles: capability
            .profiles
            .iter()
            .map(|profile| profile.name())
            .collect(),
        response_profiles: capability.response_profiles,
        batch_eligible: capability.batch_eligible,
        explain_supported: capability.explain_supported,
        pagination: capability.pagination.name(),
        generation: capability.generation.name(),
        budget: capability.budget.name(),
        batch_shared_budget: capability.batch_shared_budget,
        fallback_summary: capability.fallback_summary,
        lifecycle: lifecycle_metadata(tool),
        limitations,
    }
}

fn lifecycle_metadata(tool: McpTool) -> Option<DiscoveryLifecycleMetadata> {
    (tool == McpTool::RepoIndex).then_some(DiscoveryLifecycleMetadata {
        version: "1.0",
        update_by_repository_id: false,
        accepted_modes: vec!["auto", "structural", "deep"],
        scope: "whole_repository",
        synchronous_terminal: true,
        max_wait_ms: 30_000,
        detached: true,
        public_idempotency: "none",
        internal_operation_retry: true,
        state_persistence: "durable",
        restart_behavior: "status_and_generation_recovered",
        publication: "durable_atomic_on_terminal_success",
    })
}

const fn build_capabilities() -> [ToolCapability; 22] {
    let mut entries = [tool_capability(McpTool::RepoIndex); 22];
    let mut index = 0;
    while index < McpTool::ALL.len() {
        entries[index] = tool_capability(McpTool::ALL[index]);
        index += 1;
    }
    entries
}

const fn tool_capability(tool: McpTool) -> ToolCapability {
    ToolCapability {
        tool,
        contract_version: tool.contract_version(),
        input_shape_hash: input_shape_hash(tool),
        profiles: tool_profiles(tool),
        response_profiles: response_profile_support(tool),
        batch_eligible: is_batch_eligible(tool),
        explain_supported: !matches!(
            tool,
            McpTool::RepoIndex
                | McpTool::OperationStatus
                | McpTool::SourceFind
                | McpTool::CodeOccurrences
                | McpTool::SourceEditorConfig
        ),
        handler_path: Some(handler_path(tool)),
        status: tool_status(tool),
        default_field_status: CapabilityStatus::Blocked,
        rules: tool_rules(tool),
        pagination: pagination_semantics(tool),
        generation: generation_semantics(tool),
        budget: budget_semantics(tool),
        batch_shared_budget: matches!(tool, McpTool::QueryBatch),
        fallback_summary: tool_fallback_summary(tool),
    }
}

const fn handler_path(tool: McpTool) -> &'static str {
    match tool {
        McpTool::RepoIndex => "rootlight-mcp::executor::execute_repository_index",
        McpTool::RepoStatus => "rootlight-mcp::executor::execute_repo_status",
        McpTool::RepoList => "rootlight-mcp::executor::execute_repo_list",
        McpTool::OperationStatus => "rootlight-mcp::executor::execute_operation_status",
        McpTool::CodeLocate => "rootlight-mcp::executor::execute_code_locate",
        McpTool::SymbolExplain => "rootlight-mcp::executor::execute_symbol_explain",
        McpTool::SymbolRelationships => "rootlight-mcp::executor::execute_symbol_relationships",
        McpTool::FlowTrace => "rootlight-mcp::executor::execute_flow_trace",
        McpTool::ChangeImpact => "rootlight-mcp::executor::execute_change_impact",
        McpTool::TestsSelect => "rootlight-mcp::executor::execute_tests_select",
        McpTool::ArchitectureOverview => "rootlight-mcp::executor::execute_architecture_overview",
        McpTool::ArchitectureCycles => "rootlight-mcp::executor::execute_architecture_cycles",
        McpTool::CodeDead => "rootlight-mcp::executor::execute_code_dead",
        McpTool::HistoryCompare => "rootlight-mcp::executor::execute_history_compare",
        McpTool::PlanChange => "rootlight-mcp::executor::execute_plan_change",
        McpTool::ContextPack => "rootlight-mcp::executor::execute_context_pack",
        McpTool::SourceRead => "rootlight-mcp::executor::execute_source_read",
        McpTool::QueryAdvanced => "rootlight-mcp::executor::execute_query_advanced",
        McpTool::QueryBatch => "rootlight-mcp::executor::execute_query_batch",
        McpTool::SourceFind => "rootlight-mcp::executor::execute_source_find",
        McpTool::CodeOccurrences => "rootlight-mcp::executor::execute_code_occurrences",
        McpTool::SourceEditorConfig => "rootlight-mcp::executor::execute_source_editorconfig",
    }
}

const fn tool_status(tool: McpTool) -> CapabilityStatus {
    match tool {
        McpTool::OperationStatus
        | McpTool::SymbolExplain
        | McpTool::ChangeImpact
        | McpTool::TestsSelect
        | McpTool::ArchitectureOverview
        | McpTool::ArchitectureCycles
        | McpTool::CodeDead
        | McpTool::HistoryCompare
        | McpTool::PlanChange
        | McpTool::ContextPack => CapabilityStatus::Implemented,
        _ => CapabilityStatus::FallbackLimited,
    }
}

const fn tool_profiles(tool: McpTool) -> &'static [ExposureProfile] {
    match tool {
        McpTool::RepoStatus
        | McpTool::CodeLocate
        | McpTool::SymbolExplain
        | McpTool::ContextPack
        | McpTool::SourceRead
        | McpTool::QueryBatch
        | McpTool::SourceFind
        | McpTool::CodeOccurrences
        | McpTool::SourceEditorConfig => SCOUT_PROFILES,
        McpTool::SymbolRelationships
        | McpTool::FlowTrace
        | McpTool::ChangeImpact
        | McpTool::TestsSelect
        | McpTool::ArchitectureOverview
        | McpTool::ArchitectureCycles
        | McpTool::CodeDead => ANALYSIS_PROFILES,
        _ => DEVELOPER_PROFILES,
    }
}

const fn response_profile_support(tool: McpTool) -> ResponseProfileSupport {
    match tool {
        McpTool::RepoIndex
        | McpTool::OperationStatus
        | McpTool::QueryAdvanced
        | McpTool::CodeOccurrences
        | McpTool::SourceEditorConfig => ResponseProfileSupport::Fixed {
            representation: ResponseProfile::Compact,
        },
        McpTool::RepoStatus | McpTool::RepoList | McpTool::SourceFind => {
            ResponseProfileSupport::Selectable {
                wire_field: ResponseProfileField::ResponseProfile,
                supported: COMPACT_RESPONSE_PROFILES,
                default: ResponseProfile::Compact,
            }
        }
        McpTool::SourceRead => ResponseProfileSupport::Selectable {
            wire_field: ResponseProfileField::ResponseProfile,
            supported: ANALYTICAL_RESPONSE_PROFILES,
            default: ResponseProfile::Compact,
        },
        McpTool::QueryBatch => ResponseProfileSupport::Selectable {
            wire_field: ResponseProfileField::ResponseProfile,
            supported: ANALYTICAL_RESPONSE_PROFILES,
            default: ResponseProfile::Compact,
        },
        McpTool::ContextPack => ResponseProfileSupport::Selectable {
            wire_field: ResponseProfileField::ResponseProfile,
            supported: ANALYTICAL_RESPONSE_PROFILES,
            default: ResponseProfile::Compact,
        },
        McpTool::HistoryCompare => ResponseProfileSupport::Selectable {
            wire_field: ResponseProfileField::Profile,
            supported: ANALYTICAL_RESPONSE_PROFILES,
            default: ResponseProfile::Compact,
        },
        McpTool::ChangeImpact | McpTool::TestsSelect | McpTool::PlanChange => {
            ResponseProfileSupport::Selectable {
                wire_field: ResponseProfileField::Profile,
                supported: ANALYTICAL_RESPONSE_PROFILES,
                default: ResponseProfile::Compact,
            }
        }
        McpTool::CodeLocate
        | McpTool::SymbolExplain
        | McpTool::SymbolRelationships
        | McpTool::FlowTrace
        | McpTool::ArchitectureOverview
        | McpTool::ArchitectureCycles
        | McpTool::CodeDead => ResponseProfileSupport::Selectable {
            wire_field: ResponseProfileField::ResponseProfile,
            supported: ANALYTICAL_RESPONSE_PROFILES,
            default: ResponseProfile::Compact,
        },
    }
}

const fn tool_rules(tool: McpTool) -> &'static [CapabilityRule] {
    match tool {
        McpTool::RepoIndex => REPO_INDEX_RULES,
        McpTool::RepoStatus => REPO_STATUS_RULES,
        McpTool::RepoList => REPO_LIST_RULES,
        McpTool::OperationStatus => OPERATION_STATUS_RULES,
        McpTool::CodeLocate => CODE_LOCATE_RULES,
        McpTool::SymbolExplain => SYMBOL_EXPLAIN_RULES,
        McpTool::SymbolRelationships => SYMBOL_RELATIONSHIPS_RULES,
        McpTool::FlowTrace => FLOW_TRACE_RULES,
        McpTool::ChangeImpact => CHANGE_IMPACT_RULES,
        McpTool::TestsSelect => TESTS_SELECT_RULES,
        McpTool::ArchitectureOverview => ARCHITECTURE_OVERVIEW_RULES,
        McpTool::ArchitectureCycles => ARCHITECTURE_CYCLES_RULES,
        McpTool::CodeDead => CODE_DEAD_RULES,
        McpTool::HistoryCompare => HISTORY_COMPARE_RULES,
        McpTool::PlanChange => PLAN_CHANGE_RULES,
        McpTool::ContextPack => CONTEXT_PACK_RULES,
        McpTool::SourceRead => SOURCE_READ_RULES,
        McpTool::QueryAdvanced => QUERY_ADVANCED_RULES,
        McpTool::QueryBatch => QUERY_BATCH_RULES,
        McpTool::SourceFind => SOURCE_FIND_RULES,
        McpTool::CodeOccurrences => CODE_OCCURRENCES_RULES,
        McpTool::SourceEditorConfig => SOURCE_EDITORCONFIG_RULES,
    }
}

const fn pagination_semantics(tool: McpTool) -> PaginationSemantics {
    match tool {
        McpTool::RepoIndex => PaginationSemantics::NotApplicable,
        McpTool::RepoList
        | McpTool::CodeLocate
        | McpTool::SymbolRelationships
        | McpTool::ContextPack
        | McpTool::QueryAdvanced
        | McpTool::SourceFind => PaginationSemantics::AuthenticatedCursor,
        McpTool::RepoStatus
        | McpTool::OperationStatus
        | McpTool::CodeOccurrences
        | McpTool::SourceEditorConfig => PaginationSemantics::BoundedComplete,
        McpTool::SymbolExplain => PaginationSemantics::ExplicitTruncation,
        McpTool::QueryBatch => PaginationSemantics::ChildContinuations,
        McpTool::FlowTrace
        | McpTool::ChangeImpact
        | McpTool::TestsSelect
        | McpTool::ArchitectureOverview
        | McpTool::ArchitectureCycles
        | McpTool::CodeDead
        | McpTool::HistoryCompare
        | McpTool::PlanChange
        | McpTool::SourceRead => PaginationSemantics::ExplicitTruncation,
    }
}

const fn generation_semantics(tool: McpTool) -> GenerationSemantics {
    match tool {
        McpTool::RepoIndex => GenerationSemantics::CreatesGeneration,
        McpTool::RepoStatus => GenerationSemantics::SelectsGeneration,
        McpTool::RepoList | McpTool::OperationStatus => GenerationSemantics::None,
        McpTool::HistoryCompare => GenerationSemantics::ComparesGenerations,
        McpTool::QueryBatch => GenerationSemantics::BatchInherited,
        _ => GenerationSemantics::SelectsGeneration,
    }
}

const fn budget_semantics(tool: McpTool) -> BudgetSemantics {
    match tool {
        McpTool::CodeLocate
        | McpTool::SymbolExplain
        | McpTool::SymbolRelationships
        | McpTool::FlowTrace
        | McpTool::ChangeImpact
        | McpTool::TestsSelect
        | McpTool::ArchitectureOverview
        | McpTool::ArchitectureCycles
        | McpTool::CodeDead
        | McpTool::HistoryCompare
        | McpTool::PlanChange
        | McpTool::SourceRead
        | McpTool::QueryAdvanced
        | McpTool::SourceFind
        | McpTool::CodeOccurrences
        | McpTool::SourceEditorConfig => BudgetSemantics::PerRequest,
        McpTool::ContextPack => BudgetSemantics::TokenBudget,
        McpTool::RepoStatus => BudgetSemantics::Unsupported,
        McpTool::QueryBatch => BudgetSemantics::PerRequest,
        McpTool::RepoIndex | McpTool::RepoList | McpTool::OperationStatus => BudgetSemantics::None,
    }
}

const fn input_shape_hash(tool: McpTool) -> &'static str {
    match tool {
        McpTool::SourceEditorConfig => {
            "7719f90e036d6bc0971da406839d608d7d336f9d53192dd29095d9090ae9fba0"
        }
        McpTool::RepoIndex => "c3b8f09d698f9bc2cea10fb2bc0d6d680e97a975f174eb62f6f581d7d11e288e",
        McpTool::RepoStatus => "209bc1a141e386684f402cf339130536f63e16ecbc960d92f720529ff522d9bb",
        McpTool::RepoList => "5f2a9e3fe96343fa1e75e8c4151d07cbc38ca6b1935ee7a8fadfd9defa9759b7",
        McpTool::OperationStatus => {
            "9703820cfd7dba86a224059c47287e73e06876df4d3245375fef88489f2554f3"
        }
        McpTool::CodeLocate => "90a65c1183885a3b32e80bd953039c0aacd28f59e86d8d85d9d852d36d7f64a3",
        McpTool::SymbolExplain => {
            "94f736e1ad7a5cc7a6aa51f5a9ce52d23c2e912065e6403d2a194ae942d13cab"
        }
        McpTool::SymbolRelationships => {
            "069fcd4baaab602bd4857fe3f8181c4f512c2567622fcb0c0b013ba689c7bdd4"
        }
        McpTool::FlowTrace => "8650a95d727af584f8e11256c853bd9f83f8367a02673f1623e5324d742d1555",
        McpTool::ChangeImpact => "6661f5c1ce1434a50f72b7bd9b9f0fbeb473f3d9b8862b31ac57b7fad89d7c6a",
        McpTool::TestsSelect => "c809badeeeaf4211023a6e79c6528e1107f22f1b0d5c1fabc000da9286b9715e",
        McpTool::ArchitectureOverview => {
            "88a025148025aba3a15c75079c84fae1cc6279bd02fc4321c92f762cdb632676"
        }
        McpTool::ArchitectureCycles => {
            "c0735c083bc4237f2bdf348c9dc49eb86dd150757175b30829409069ee279adb"
        }
        McpTool::CodeDead => "27795802c702c0cd175cec9f563dfdcc92a9265255deaf7864c35d3ba59735ed",
        McpTool::HistoryCompare => {
            "af9136aed73a5347ffd2911202ad79690df87465468ba5e5379537d23097e099"
        }
        McpTool::PlanChange => "e5f71b656fee51909c5e890683ec943cd445ba1261e4c76ba827ae51a3ae35e7",
        McpTool::ContextPack => "b83aa16bc6f116cc4354fb3058f61d637090562f70f7966a9220b63db3e564fc",
        McpTool::SourceRead => "fab66fd3a4d3acd752d1f04ffa889a4b2bb6eb465a0abc6fa358b809f911840a",
        McpTool::QueryAdvanced => {
            "195c080e355b7922adcb1741a36a934f4e31900d26020d56cfbd345990be63f0"
        }
        McpTool::QueryBatch => "18861b971b68ea45b8f742ef3e266d84d3af981db3f067854265053d87974b56",
        McpTool::SourceFind => "d94bf0662cf851700d18b91e356ee5c9ff0dd38c7b55c7fdfb9290f9d78d596d",
        McpTool::CodeOccurrences => {
            "d086d873ac42d4676975bbf82e73fdf9954c5f012f54948d19393730d03d2a71"
        }
    }
}

const fn tool_fallback_summary(tool: McpTool) -> &'static str {
    match tool {
        McpTool::RepoIndex => "bounded attached durable generation creation",
        McpTool::RepoStatus => {
            "bounded durable active or exact-generation status with coverage, operations, and freshness conditions"
        }
        McpTool::RepoList => {
            "immutable catalog snapshot with bounded display-name or alias and lifecycle-state filters"
        }
        McpTool::OperationStatus => "bounded operation read and cancel",
        McpTool::CodeLocate => {
            "bounded exact-identifier or indexed lexical-text matching with source-bound conditional membership"
        }
        McpTool::SymbolExplain => {
            "bounded sectioned explanations with typed evidence, source preview, and provenance"
        }
        McpTool::SymbolRelationships => {
            "bounded static call, caller, reference, type, implementation, import, test, and handler-to-route relationships"
        }
        McpTool::FlowTrace => {
            "bounded paths over static call, reference, type, implementation, import, test, and handler-to-route edges"
        }
        McpTool::ChangeImpact => {
            "bounded explicit or Git-derived change mapping with scoped conservative coverage"
        }
        McpTool::TestsSelect => {
            "bounded cost-aware test ranking from symbol, path, change, and build-target seeds"
        }
        McpTool::ArchitectureOverview => {
            "bounded scoped multi-view architecture map with optional connections and evidence"
        }
        McpTool::ArchitectureCycles => {
            "bounded scoped ranked cycles over declared normalized relation projections and aggregation levels"
        }
        McpTool::CodeDead => {
            "bounded static reachability observations with explicit entry policies, suppressions, and coverage caveats"
        }
        McpTool::HistoryCompare => {
            "bounded scoped semantic comparison across retained or current Git-resolved states"
        }
        McpTool::PlanChange => {
            "bounded evidence-backed change planning with typed targets constraints and change context"
        }
        McpTool::ContextPack => {
            "bounded profiled multi-seed evidence assembly with authenticated continuation under a token budget"
        }
        McpTool::SourceRead => {
            "bounded source ranges from pinned references as untrusted lossless text with original-byte identity and physical encoding"
        }
        McpTool::QueryAdvanced => {
            "bounded safe-ast query with typed value parameters, authenticated continuation, and enforced cost, row, and depth limits"
        }
        McpTool::QueryBatch => {
            "bounded active-generation batch dispatch for up to sixteen eligible reads with shared child accounting"
        }
        McpTool::SourceFind => {
            "exact case-sensitive unicode literals in one known generation-pinned source file"
        }
        McpTool::SourceEditorConfig => {
            "effective whole-file editorconfig settings with authenticated evidence or typed uncertainty"
        }
        McpTool::CodeOccurrences => {
            "complete retained exact-field occurrence evidence in canonical oracle generations; other layouts require a compatible reader"
        }
    }
}

/// Const-compatible discriminant comparison for field-less tools.
const fn tool_as_u8(tool: McpTool) -> u8 {
    tool as u8
}

#[cfg(test)]
mod tests {
    use super::{
        ANALYTICAL_RESPONSE_PROFILES, BATCH_ELIGIBLE, CAPABILITIES, COMPACT_RESPONSE_PROFILES,
        CapabilityStatus, GenerationSemantics, McpTool, PaginationSemantics,
        ResponseProfileSupport, capability_for, discovery_metadata, is_batch_eligible,
    };
    use crate::{ErrorCode, vertical::ResponseProfile};

    #[test]
    fn source_find_advertises_only_known_file_literal_scan_capabilities() {
        let entry = capability_for(McpTool::SourceFind);
        assert_eq!(McpTool::SourceFind as usize, 19);
        assert_eq!(McpTool::QueryBatch as usize, 18);
        assert_eq!(entry.contract_version, "1.1");
        assert_eq!(entry.status, CapabilityStatus::FallbackLimited);
        assert_eq!(entry.pagination, PaginationSemantics::AuthenticatedCursor);
        assert_eq!(entry.generation, GenerationSemantics::SelectsGeneration);
        assert!(!entry.explain_supported);
        assert!(!entry.batch_eligible);
        for path in [
            "repository.repository_id",
            "generation",
            "file_id",
            "literal",
            "maximum_scan_bytes",
            "maximum_matches",
            "cursor",
            "budget.max_results",
            "budget.max_tokens",
            "budget.timeout_ms",
            "response_profile",
        ] {
            assert_eq!(
                entry.disposition(path, None).status,
                CapabilityStatus::FallbackLimited
            );
        }
        for path in ["path", "regex", "case_sensitive", "explain", "semantic"] {
            assert_eq!(
                entry.disposition(path, None).status,
                CapabilityStatus::Blocked
            );
        }
    }

    #[test]
    fn source_occurrences_advertise_only_complete_exact_field_reads() {
        let entry = capability_for(McpTool::CodeOccurrences);
        assert_eq!(McpTool::CodeOccurrences as usize, 20);
        assert_eq!(entry.contract_version, "1.0");
        assert_eq!(entry.status, CapabilityStatus::FallbackLimited);
        assert_eq!(entry.pagination, PaginationSemantics::BoundedComplete);
        assert_eq!(entry.generation, GenerationSemantics::SelectsGeneration);
        assert_eq!(
            entry.response_profiles,
            ResponseProfileSupport::Fixed {
                representation: ResponseProfile::Compact,
            }
        );
        assert!(!entry.explain_supported);
        assert!(!entry.batch_eligible);
        assert!(!entry.batch_shared_budget);
        assert_eq!(
            entry.handler_path,
            Some("rootlight-mcp::executor::execute_code_occurrences")
        );
        for path in [
            "source",
            "source.repository",
            "source.generation",
            "source.content_hash",
            "source.span.file",
            "source.span.start_byte",
            "source.span.end_byte",
            "source.line_hint.start_line",
            "roles",
            "roles[]",
            "budget.max_results",
            "budget.max_tokens",
            "budget.max_source_bytes",
            "budget.max_traversal_facts",
            "budget.max_depth",
            "budget.max_paths",
            "budget.timeout_ms",
        ] {
            assert_eq!(
                entry.disposition(path, None).status,
                CapabilityStatus::Implemented,
                "{path} must have an explicit exact-source disposition"
            );
        }
        for role in ["definition", "reference", "import_use"] {
            assert_eq!(
                entry.disposition("roles[]", Some(role)).status,
                CapabilityStatus::Implemented
            );
        }
        for path in [
            "repository",
            "generation",
            "file_id",
            "path",
            "query",
            "offset",
            "cursor",
            "response_profile",
            "explain",
        ] {
            assert_eq!(
                entry.disposition(path, None).status,
                CapabilityStatus::Blocked,
                "{path} must not provide a broader selection or projection"
            );
        }
        let evidence = entry.disposition("budget.evidence_level", None);
        assert_eq!(evidence.status, CapabilityStatus::UnsupportedStableError);
        assert_eq!(evidence.error_code, Some(ErrorCode::UnsupportedCapability));
    }

    #[test]
    fn registry_covers_exactly_the_catalog_in_order() {
        assert_eq!(CAPABILITIES.len(), McpTool::ALL.len());
        for (entry, tool) in CAPABILITIES.iter().zip(McpTool::ALL) {
            assert_eq!(entry.tool, tool, "registry order must match the catalog");
            assert_eq!(entry.contract_version, tool.contract_version());
            assert_ne!(entry.input_shape_hash, "");
        }
        assert_eq!(
            super::capability_for(McpTool::RepoList).contract_version,
            crate::REPO_LIST_SCHEMA_VERSION
        );
        assert!(
            CAPABILITIES
                .iter()
                .filter(|entry| {
                    !matches!(
                        entry.tool,
                        McpTool::RepoList
                            | McpTool::RepoIndex
                            | McpTool::RepoStatus
                            | McpTool::OperationStatus
                            | McpTool::SymbolExplain
                            | McpTool::SymbolRelationships
                            | McpTool::ChangeImpact
                            | McpTool::TestsSelect
                            | McpTool::ArchitectureOverview
                            | McpTool::ArchitectureCycles
                            | McpTool::CodeDead
                            | McpTool::HistoryCompare
                            | McpTool::PlanChange
                            | McpTool::ContextPack
                            | McpTool::CodeLocate
                            | McpTool::SourceRead
                            | McpTool::SourceFind
                            | McpTool::CodeOccurrences
                            | McpTool::SourceEditorConfig
                            | McpTool::QueryAdvanced
                    )
                })
                .all(|entry| entry.contract_version == crate::MCP_SCHEMA_VERSION)
        );
    }

    #[test]
    fn response_profile_registry_covers_the_exact_public_matrix() {
        use super::ResponseProfileField::{
            Profile, ResponseProfile as CanonicalResponseProfileField,
        };
        use ResponseProfile::{Compact, Evidence, Standard};
        use ResponseProfileSupport::{Fixed, Selectable};

        let expected = [
            (
                McpTool::RepoIndex,
                Fixed {
                    representation: Compact,
                },
            ),
            (
                McpTool::RepoStatus,
                Selectable {
                    wire_field: CanonicalResponseProfileField,
                    supported: COMPACT_RESPONSE_PROFILES,
                    default: Compact,
                },
            ),
            (
                McpTool::RepoList,
                Selectable {
                    wire_field: CanonicalResponseProfileField,
                    supported: COMPACT_RESPONSE_PROFILES,
                    default: Compact,
                },
            ),
            (
                McpTool::OperationStatus,
                Fixed {
                    representation: Compact,
                },
            ),
            (
                McpTool::CodeLocate,
                Selectable {
                    wire_field: CanonicalResponseProfileField,
                    supported: ANALYTICAL_RESPONSE_PROFILES,
                    default: Compact,
                },
            ),
            (
                McpTool::SymbolExplain,
                Selectable {
                    wire_field: CanonicalResponseProfileField,
                    supported: ANALYTICAL_RESPONSE_PROFILES,
                    default: Compact,
                },
            ),
            (
                McpTool::SymbolRelationships,
                Selectable {
                    wire_field: CanonicalResponseProfileField,
                    supported: ANALYTICAL_RESPONSE_PROFILES,
                    default: Compact,
                },
            ),
            (
                McpTool::FlowTrace,
                Selectable {
                    wire_field: CanonicalResponseProfileField,
                    supported: ANALYTICAL_RESPONSE_PROFILES,
                    default: Compact,
                },
            ),
            (
                McpTool::ChangeImpact,
                Selectable {
                    wire_field: Profile,
                    supported: ANALYTICAL_RESPONSE_PROFILES,
                    default: Compact,
                },
            ),
            (
                McpTool::TestsSelect,
                Selectable {
                    wire_field: Profile,
                    supported: ANALYTICAL_RESPONSE_PROFILES,
                    default: Compact,
                },
            ),
            (
                McpTool::ArchitectureOverview,
                Selectable {
                    wire_field: CanonicalResponseProfileField,
                    supported: ANALYTICAL_RESPONSE_PROFILES,
                    default: Compact,
                },
            ),
            (
                McpTool::ArchitectureCycles,
                Selectable {
                    wire_field: CanonicalResponseProfileField,
                    supported: ANALYTICAL_RESPONSE_PROFILES,
                    default: Compact,
                },
            ),
            (
                McpTool::CodeDead,
                Selectable {
                    wire_field: CanonicalResponseProfileField,
                    supported: ANALYTICAL_RESPONSE_PROFILES,
                    default: Compact,
                },
            ),
            (
                McpTool::HistoryCompare,
                Selectable {
                    wire_field: Profile,
                    supported: ANALYTICAL_RESPONSE_PROFILES,
                    default: Compact,
                },
            ),
            (
                McpTool::PlanChange,
                Selectable {
                    wire_field: Profile,
                    supported: ANALYTICAL_RESPONSE_PROFILES,
                    default: Compact,
                },
            ),
            (
                McpTool::ContextPack,
                Selectable {
                    wire_field: CanonicalResponseProfileField,
                    supported: ANALYTICAL_RESPONSE_PROFILES,
                    default: Compact,
                },
            ),
            (
                McpTool::SourceRead,
                Selectable {
                    wire_field: CanonicalResponseProfileField,
                    supported: ANALYTICAL_RESPONSE_PROFILES,
                    default: Compact,
                },
            ),
            (
                McpTool::QueryAdvanced,
                Fixed {
                    representation: Compact,
                },
            ),
            (
                McpTool::QueryBatch,
                Selectable {
                    wire_field: CanonicalResponseProfileField,
                    supported: ANALYTICAL_RESPONSE_PROFILES,
                    default: Compact,
                },
            ),
            (
                McpTool::SourceFind,
                Selectable {
                    wire_field: CanonicalResponseProfileField,
                    supported: COMPACT_RESPONSE_PROFILES,
                    default: Compact,
                },
            ),
            (
                McpTool::CodeOccurrences,
                Fixed {
                    representation: Compact,
                },
            ),
            (
                McpTool::SourceEditorConfig,
                Fixed {
                    representation: Compact,
                },
            ),
        ];

        assert_eq!(expected.len(), McpTool::ALL.len());
        for ((tool, expected_support), entry) in expected.into_iter().zip(&CAPABILITIES) {
            assert_eq!(entry.tool, tool);
            assert_eq!(
                entry.response_profiles,
                expected_support,
                "{} response-profile descriptor drifted",
                tool.name()
            );

            match entry.response_profiles {
                Fixed { .. } => {
                    assert!(
                        entry.rules.iter().all(|rule| {
                            rule.path != CanonicalResponseProfileField.name()
                                && rule.path != Profile.name()
                        }),
                        "{} is fixed but declares a profile selector",
                        tool.name()
                    );
                }
                Selectable {
                    wire_field,
                    supported,
                    default,
                } => {
                    assert!(!supported.is_empty());
                    assert!(supported.contains(&default));
                    for profile in [Compact, Standard, Evidence] {
                        let value = match profile {
                            Compact => "compact",
                            Standard => "standard",
                            Evidence => "evidence",
                        };
                        let disposition = entry.disposition(wire_field.name(), Some(value));
                        if supported.contains(&profile) {
                            assert!(
                                matches!(
                                    disposition.status,
                                    CapabilityStatus::Implemented
                                        | CapabilityStatus::FallbackLimited
                                ),
                                "{} advertises unsupported profile {value}",
                                tool.name()
                            );
                        } else {
                            assert_eq!(
                                disposition.status,
                                CapabilityStatus::UnsupportedStableError,
                                "{} must reject unadvertised profile {value}",
                                tool.name()
                            );
                            assert_eq!(
                                disposition.error_code,
                                Some(if tool == McpTool::SourceFind {
                                    ErrorCode::InvalidArgument
                                } else {
                                    ErrorCode::UnsupportedCapability
                                })
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn discovery_distinguishes_exposure_and_response_profiles() {
        let fixed = serde_json::to_value(super::discovery_metadata(McpTool::RepoIndex))
            .expect("fixed capability metadata serializes");
        assert_eq!(fixed["profiles"], serde_json::json!(["developer"]));
        assert_eq!(
            fixed["responseProfiles"],
            serde_json::json!({
                "mode": "fixed",
                "representation": "compact"
            })
        );

        let selectable = serde_json::to_value(super::discovery_metadata(McpTool::ChangeImpact))
            .expect("selectable capability metadata serializes");
        assert_eq!(
            selectable["responseProfiles"],
            serde_json::json!({
                "mode": "selectable",
                "wireField": "profile",
                "supported": ["compact", "standard", "evidence"],
                "default": "compact"
            })
        );

        let batch = serde_json::to_value(super::discovery_metadata(McpTool::QueryBatch))
            .expect("batch capability metadata serializes");
        assert_eq!(
            batch["responseProfiles"],
            serde_json::json!({
                "mode": "selectable",
                "wireField": "response_profile",
                "supported": ["compact", "standard", "evidence"],
                "default": "compact"
            })
        );
    }

    #[test]
    fn unreviewed_fields_fail_closed_for_every_tool() {
        for entry in &CAPABILITIES {
            assert_eq!(
                entry.default_field_status,
                CapabilityStatus::Blocked,
                "{} must reject fields without an explicit rule",
                entry.tool.name()
            );
        }
    }

    #[test]
    fn batch_metadata_matches_the_canonical_allowlist_and_shared_budget() {
        for entry in &CAPABILITIES {
            assert_eq!(
                entry.batch_eligible,
                is_batch_eligible(entry.tool),
                "{} batch flag drifted from the allowlist",
                entry.tool.name()
            );
            assert_eq!(
                entry.batch_shared_budget,
                entry.tool == McpTool::QueryBatch,
                "{} shared child-budget flag drifted",
                entry.tool.name()
            );
        }
        assert_eq!(BATCH_ELIGIBLE.len(), 12);
        assert!(is_batch_eligible(McpTool::PlanChange));
        assert!(!is_batch_eligible(McpTool::QueryBatch));
    }

    #[test]
    fn explain_and_generation_metadata_match_the_public_surface() {
        for entry in &CAPABILITIES {
            assert_eq!(
                entry.explain_supported,
                !matches!(
                    entry.tool,
                    McpTool::RepoIndex
                        | McpTool::OperationStatus
                        | McpTool::SourceFind
                        | McpTool::CodeOccurrences
                        | McpTool::SourceEditorConfig
                )
            );
        }
        let status = CAPABILITIES[McpTool::RepoStatus as usize];
        assert_eq!(status.generation, GenerationSemantics::SelectsGeneration);
    }

    #[test]
    fn known_silent_fields_have_explicit_dispositions() {
        let repo_index = CAPABILITIES[McpTool::RepoIndex as usize];
        let scoped_index = repo_index.disposition("scope.repository", None);
        assert_eq!(scoped_index.status, CapabilityStatus::Blocked);
        assert_eq!(scoped_index.error_code, None);
        let detached_index = repo_index.disposition("detached", Some("true"));
        assert_eq!(detached_index.status, CapabilityStatus::Implemented);
        assert_eq!(detached_index.error_code, None);
        assert_eq!(
            repo_index.disposition("detached", Some("false")).status,
            CapabilityStatus::Implemented
        );
        for mode in ["auto", "structural", "deep", "rebuild"] {
            assert_eq!(
                repo_index.disposition("mode", Some(mode)).status,
                CapabilityStatus::Implemented
            );
        }

        let repo_status = CAPABILITIES[McpTool::RepoStatus as usize];
        let explicit_generation =
            repo_status.disposition("generation", Some("gen1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        assert_eq!(explicit_generation.status, CapabilityStatus::Implemented);
        assert_eq!(explicit_generation.error_code, None);
        assert_eq!(
            repo_status.disposition("generation", Some("active")).status,
            CapabilityStatus::Implemented
        );

        let repo_list = CAPABILITIES[McpTool::RepoList as usize];
        assert_eq!(
            repo_list.disposition("query", None).status,
            CapabilityStatus::Implemented
        );
        assert_eq!(
            repo_list.disposition("states", None).status,
            CapabilityStatus::Implemented
        );
        assert_eq!(
            repo_list.pagination,
            PaginationSemantics::AuthenticatedCursor
        );
        let batch = CAPABILITIES[McpTool::QueryBatch as usize];
        assert_eq!(
            batch
                .disposition("operations[].local_budget.max_tokens", None)
                .status,
            CapabilityStatus::Implemented
        );
        assert_eq!(
            batch
                .disposition("operations[].local_budget.timeout_ms", None)
                .status,
            CapabilityStatus::Implemented
        );
        assert_eq!(
            batch.disposition("budget.max_source_bytes", None).status,
            CapabilityStatus::Implemented
        );
        assert_eq!(
            batch
                .disposition("operations[].local_budget.evidence_level", None)
                .status,
            CapabilityStatus::UnsupportedStableError
        );
        assert_eq!(
            batch.disposition("generation", None).status,
            CapabilityStatus::FallbackLimited
        );
        assert_eq!(
            batch.disposition("generation", Some("active")).status,
            CapabilityStatus::Implemented
        );
        assert_eq!(
            batch
                .disposition("operations[].tool", Some("plan.change"))
                .status,
            CapabilityStatus::FallbackLimited
        );

        let cycles = CAPABILITIES[McpTool::ArchitectureCycles as usize];
        assert_eq!(
            cycles
                .disposition("projection.level", Some("symbol"))
                .status,
            CapabilityStatus::Implemented
        );
        let module_level = cycles.disposition("projection.level", Some("module"));
        assert_eq!(module_level.status, CapabilityStatus::Implemented);
        assert_eq!(module_level.error_code, None);

        let source_read = CAPABILITIES[McpTool::SourceRead as usize];
        assert_eq!(
            source_read
                .disposition("references[].symbol_id", None)
                .status,
            CapabilityStatus::Implemented
        );
        for path in ["context_lines_before", "context_lines_after"] {
            assert_eq!(
                source_read.disposition(path, None).status,
                CapabilityStatus::Implemented
            );
        }
    }

    #[test]
    fn completed_analysis_workflows_advertise_no_fallback_limitations() {
        for tool in [
            McpTool::SymbolExplain,
            McpTool::ChangeImpact,
            McpTool::TestsSelect,
            McpTool::ArchitectureOverview,
            McpTool::ArchitectureCycles,
            McpTool::CodeDead,
        ] {
            let capability = capability_for(tool);
            assert_eq!(capability.status, CapabilityStatus::Implemented);
            assert!(
                capability
                    .rules
                    .iter()
                    .all(|rule| rule.status == CapabilityStatus::Implemented),
                "{} retains a non-implemented field disposition",
                tool.name()
            );
            let discovery = discovery_metadata(tool);
            assert_eq!(discovery.status, "implemented");
            assert!(
                discovery.limitations.is_empty(),
                "{} retains public fallback limitations",
                tool.name()
            );
        }
    }

    #[test]
    fn relationship_tools_advertise_reviewed_test_and_route_directions() {
        for tool in [McpTool::SymbolRelationships, McpTool::FlowTrace] {
            let capability = capability_for(tool);
            for relation in ["tests", "calls_route"] {
                assert_eq!(
                    capability.disposition("relations[]", Some(relation)).status,
                    CapabilityStatus::Implemented,
                    "{} must advertise {relation}",
                    tool.name()
                );
            }
        }
    }

    #[test]
    fn discovery_metadata_is_source_free_and_matches_the_registry() {
        use super::discovery_metadata;

        for entry in &CAPABILITIES {
            let metadata = discovery_metadata(entry.tool);
            assert_eq!(metadata.contract_version, entry.contract_version);
            assert_eq!(metadata.input_shape_hash, entry.input_shape_hash);
            assert_eq!(
                metadata.profiles,
                entry
                    .profiles
                    .iter()
                    .map(|profile| profile.name())
                    .collect::<Vec<_>>()
            );
            assert_eq!(metadata.response_profiles, entry.response_profiles);
            assert_eq!(metadata.batch_eligible, entry.batch_eligible);
            assert_eq!(metadata.explain_supported, entry.explain_supported);
            assert_eq!(metadata.batch_shared_budget, entry.batch_shared_budget);
            assert_eq!(
                metadata.limitations.len(),
                entry
                    .rules
                    .iter()
                    .filter(|rule| rule.is_public_limitation())
                    .count()
            );
            let encoded = serde_json::to_string(&metadata).expect("capability metadata serializes");
            assert!(!encoded.contains('\\'));
            assert!(!encoded.contains("rootlight-mcp::"));
            for private_label in [["TASK", "-"].concat(), ["GATE", "-"].concat()] {
                assert!(!encoded.contains(&private_label));
            }
        }

        let operation_status = discovery_metadata(McpTool::OperationStatus);
        assert_eq!(operation_status.status, "implemented");
        assert!(operation_status.limitations.is_empty());

        let repo_index = discovery_metadata(McpTool::RepoIndex);
        let lifecycle = repo_index
            .lifecycle
            .as_ref()
            .expect("repo.index exposes its versioned lifecycle profile");
        assert_eq!(lifecycle.version, "1.0");
        assert!(!lifecycle.update_by_repository_id);
        assert_eq!(lifecycle.accepted_modes, ["auto", "structural", "deep"]);
        assert_eq!(lifecycle.scope, "whole_repository");
        assert!(lifecycle.synchronous_terminal);
        assert_eq!(lifecycle.max_wait_ms, 30_000);
        assert!(lifecycle.detached);
        assert_eq!(lifecycle.public_idempotency, "none");
        assert!(lifecycle.internal_operation_retry);
        assert_eq!(lifecycle.state_persistence, "durable");
        assert_eq!(
            lifecycle.restart_behavior,
            "status_and_generation_recovered"
        );
        assert_eq!(lifecycle.publication, "durable_atomic_on_terminal_success");
        assert!(
            repo_index
                .limitations
                .iter()
                .all(|limitation| limitation.field != "root"),
            "accepted allowlist ancestors are not public limitations"
        );
        assert!(
            repo_index
                .limitations
                .iter()
                .all(|limitation| limitation.field != "detached")
        );
        for tool in McpTool::ALL {
            if tool != McpTool::RepoIndex {
                assert!(discovery_metadata(tool).lifecycle.is_none());
            }
        }

        let batch = discovery_metadata(McpTool::QueryBatch);
        assert_eq!(batch.generation, "batch_inherited");
        let generation = batch
            .limitations
            .iter()
            .find(|limitation| limitation.field == "generation")
            .expect("query.batch discovery exposes its generation limitation");
        assert_eq!(generation.status, "fallback_limited");
        assert!(
            generation
                .summary
                .contains("non-active explicit generations")
        );
        assert_eq!(generation.error_code, None);
    }

    #[test]
    fn every_tool_has_an_explicit_pagination_classification() {
        let expected = [
            (McpTool::RepoIndex, PaginationSemantics::NotApplicable),
            (
                McpTool::OperationStatus,
                PaginationSemantics::BoundedComplete,
            ),
            (McpTool::RepoList, PaginationSemantics::AuthenticatedCursor),
            (McpTool::RepoStatus, PaginationSemantics::BoundedComplete),
            (
                McpTool::CodeLocate,
                PaginationSemantics::AuthenticatedCursor,
            ),
            (
                McpTool::SymbolExplain,
                PaginationSemantics::ExplicitTruncation,
            ),
            (
                McpTool::SymbolRelationships,
                PaginationSemantics::AuthenticatedCursor,
            ),
            (McpTool::FlowTrace, PaginationSemantics::ExplicitTruncation),
            (
                McpTool::ChangeImpact,
                PaginationSemantics::ExplicitTruncation,
            ),
            (
                McpTool::TestsSelect,
                PaginationSemantics::ExplicitTruncation,
            ),
            (
                McpTool::ArchitectureOverview,
                PaginationSemantics::ExplicitTruncation,
            ),
            (
                McpTool::ArchitectureCycles,
                PaginationSemantics::ExplicitTruncation,
            ),
            (McpTool::CodeDead, PaginationSemantics::ExplicitTruncation),
            (
                McpTool::ContextPack,
                PaginationSemantics::AuthenticatedCursor,
            ),
            (
                McpTool::QueryAdvanced,
                PaginationSemantics::AuthenticatedCursor,
            ),
            (McpTool::QueryBatch, PaginationSemantics::ChildContinuations),
            (
                McpTool::HistoryCompare,
                PaginationSemantics::ExplicitTruncation,
            ),
            (McpTool::PlanChange, PaginationSemantics::ExplicitTruncation),
            (McpTool::SourceRead, PaginationSemantics::ExplicitTruncation),
            (
                McpTool::SourceFind,
                PaginationSemantics::AuthenticatedCursor,
            ),
            (
                McpTool::CodeOccurrences,
                PaginationSemantics::BoundedComplete,
            ),
            (
                McpTool::SourceEditorConfig,
                PaginationSemantics::BoundedComplete,
            ),
        ];

        assert_eq!(expected.len(), McpTool::ALL.len());
        for (tool, semantics) in expected {
            assert_eq!(
                CAPABILITIES[tool as usize].pagination,
                semantics,
                "{} has the wrong public pagination classification",
                tool.name()
            );
        }
    }

    #[test]
    fn fallback_descriptions_are_bounded_by_the_registry_summary() {
        for entry in &CAPABILITIES {
            if entry.status == CapabilityStatus::Implemented {
                continue;
            }
            let description = entry.tool.description().to_ascii_lowercase();
            assert!(
                description.contains(entry.fallback_summary),
                "{} description is broader than its capability summary: {}",
                entry.tool.name(),
                entry.tool.description()
            );
        }
    }

    #[test]
    fn unsupported_values_carry_stable_error_metadata() {
        for entry in &CAPABILITIES {
            for rule in entry.rules {
                assert!(!rule.path.is_empty());
                assert!(!rule.summary.is_empty());
                if rule.status == CapabilityStatus::UnsupportedStableError {
                    assert!(
                        rule.error_code.is_some(),
                        "{} {} must declare its stable pre-execution error",
                        entry.tool.name(),
                        rule.path
                    );
                } else {
                    assert_eq!(rule.error_code, None);
                }
            }
        }
    }
}
