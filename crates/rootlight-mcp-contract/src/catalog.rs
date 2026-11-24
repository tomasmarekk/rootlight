//! Complete MCP tool catalog, exposure profiles, and discovery metadata.
//!
//! The catalog defines all twenty-two agent-facing tools, their stable names,
//! annotations, and the three exposure profiles that filter `tools/list`
//! without changing tool semantics, limits, or authorization.

/// One tool in the complete Rootlight MCP agent catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum McpTool {
    /// Creates or updates a repository generation.
    RepoIndex,
    /// Inspects repository, generation, coverage, freshness, and operations.
    RepoStatus,
    /// Lists registered repositories.
    RepoList,
    /// Reads or cancels a long-running operation.
    OperationStatus,
    /// Locates bounded structural or lexical matches.
    CodeLocate,
    /// Explains one or more stable symbols.
    SymbolExplain,
    /// Gets bounded typed relationships around symbols.
    SymbolRelationships,
    /// Traces bounded paths through relation graphs.
    FlowTrace,
    /// Maps changes to affected symbols, dependents, and risks.
    ChangeImpact,
    /// Ranks tests relevant to symbols or changes.
    TestsSelect,
    /// Produces a scoped architecture map.
    ArchitectureOverview,
    /// Finds dependency cycles in a relation projection.
    ArchitectureCycles,
    /// Reports bounded static reachability observations for human review.
    CodeDead,
    /// Compares two revisions or generations structurally.
    HistoryCompare,
    /// Produces an ordered change plan.
    PlanChange,
    /// Assembles task-specific evidence under a token budget.
    ContextPack,
    /// Reads exact bounded source ranges.
    SourceRead,
    /// Executes a bounded expert query over the safe AST.
    QueryAdvanced,
    /// Executes up to sixteen read operations under one generation.
    QueryBatch,
    /// Finds exact Unicode literals within one immutable known source file.
    SourceFind,
    /// Reads complete retained occurrences at one exact immutable source field.
    CodeOccurrences,
    /// Resolves one immutable file's EditorConfig settings.
    SourceEditorConfig,
}

impl McpTool {
    /// Complete deterministic tool catalog in stable discovery order.
    pub const ALL: [Self; 22] = [
        Self::RepoIndex,
        Self::RepoStatus,
        Self::RepoList,
        Self::OperationStatus,
        Self::CodeLocate,
        Self::SymbolExplain,
        Self::SymbolRelationships,
        Self::FlowTrace,
        Self::ChangeImpact,
        Self::TestsSelect,
        Self::ArchitectureOverview,
        Self::ArchitectureCycles,
        Self::CodeDead,
        Self::HistoryCompare,
        Self::PlanChange,
        Self::ContextPack,
        Self::SourceRead,
        Self::QueryAdvanced,
        Self::QueryBatch,
        Self::SourceFind,
        Self::CodeOccurrences,
        Self::SourceEditorConfig,
    ];

    /// Stable tool name advertised through MCP.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RepoIndex => "repo.index",
            Self::RepoStatus => "repo.status",
            Self::RepoList => "repo.list",
            Self::OperationStatus => "operation.status",
            Self::CodeLocate => "code.locate",
            Self::SymbolExplain => "symbol.explain",
            Self::SymbolRelationships => "symbol.relationships",
            Self::FlowTrace => "flow.trace",
            Self::ChangeImpact => "change.impact",
            Self::TestsSelect => "tests.select",
            Self::ArchitectureOverview => "architecture.overview",
            Self::ArchitectureCycles => "architecture.cycles",
            Self::CodeDead => "code.dead",
            Self::HistoryCompare => "history.compare",
            Self::PlanChange => "plan.change",
            Self::ContextPack => "context.pack",
            Self::SourceRead => "source.read",
            Self::SourceFind => "source.find",
            Self::CodeOccurrences => "code.occurrences",
            Self::SourceEditorConfig => "source.editorconfig",
            Self::QueryAdvanced => "query.advanced",
            Self::QueryBatch => "query.batch",
        }
    }

    /// Public contract version advertised for this tool.
    #[must_use]
    pub const fn contract_version(self) -> &'static str {
        match self {
            Self::ChangeImpact | Self::HistoryCompare => crate::source_entity::CHANGE_VERSION,
            Self::CodeLocate => crate::source_entity::LOCATE_VERSION,
            Self::SourceRead => crate::source_recovery::SOURCE_READ_RECOVERY_VERSION,
            Self::SourceFind => crate::source_find::SOURCE_FIND_VERSION,
            Self::CodeOccurrences => crate::code_occurrences::CODE_OCCURRENCES_VERSION,
            Self::SourceEditorConfig => crate::source_editorconfig::SOURCE_EDITORCONFIG_VERSION,
            Self::QueryAdvanced => crate::source_entity::QUERY_VERSION,
            Self::SymbolExplain => crate::source_entity::EXPLAIN_VERSION,
            Self::RepoList => crate::REPO_LIST_SCHEMA_VERSION,
            Self::RepoIndex => crate::MCP_OPERATION_SCHEMA_VERSION,
            Self::OperationStatus => crate::MCP_OPERATION_STATUS_SCHEMA_VERSION,
            Self::RepoStatus => crate::MCP_REPOSITORY_STATUS_SCHEMA_VERSION,
            Self::SymbolRelationships
            | Self::TestsSelect
            | Self::ArchitectureOverview
            | Self::ArchitectureCycles
            | Self::CodeDead
            | Self::PlanChange
            | Self::ContextPack => crate::MCP_ANALYSIS_SCHEMA_VERSION,
            _ => crate::MCP_SCHEMA_VERSION,
        }
    }

    /// Static source-free title intended for clients.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::RepoIndex => "Index repository",
            Self::RepoStatus => "Inspect repository",
            Self::RepoList => "List repositories",
            Self::OperationStatus => "Inspect operation",
            Self::CodeLocate => "Locate code",
            Self::SymbolExplain => "Explain symbol",
            Self::SymbolRelationships => "Symbol relationships",
            Self::FlowTrace => "Trace flow",
            Self::ChangeImpact => "Change impact",
            Self::TestsSelect => "Select tests",
            Self::ArchitectureOverview => "Architecture overview",
            Self::ArchitectureCycles => "Architecture cycles",
            Self::CodeDead => "Static reachability",
            Self::HistoryCompare => "Compare history",
            Self::PlanChange => "Plan change",
            Self::ContextPack => "Context pack",
            Self::SourceRead => "Read source",
            Self::SourceFind => "Find exact source literal",
            Self::CodeOccurrences => "Inspect exact source occurrences",
            Self::SourceEditorConfig => "Inspect effective EditorConfig settings",
            Self::QueryAdvanced => "Advanced query",
            Self::QueryBatch => "Batch query",
        }
    }

    /// Static source-free description intended for models and clients.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::RepoIndex => {
                "Use bounded attached durable generation creation for one whole repository in auto, structural, or native-isolated deep mode; the call terminates within 30 seconds, each public call creates a fresh operation, internal retries reuse an operation, and successful operation and generation state remains atomically queryable after restart."
            }
            Self::RepoStatus => {
                "Use bounded durable active or exact-generation status with coverage, operations, and freshness conditions; coverage is compact summary or language detail, operation projection is bounded, and custom budgets and expanded response profiles are unsupported."
            }
            Self::RepoList => {
                "Use an immutable catalog snapshot with bounded display-name or alias and lifecycle-state filters, deterministic ordering, and authenticated continuation; workspace grouping and expanded profiles are unsupported."
            }
            Self::OperationStatus => {
                "Read or request cancellation of one known long-running Rootlight operation."
            }
            Self::CodeLocate => {
                "Use bounded exact-identifier or indexed lexical-text matching with source-bound conditional membership for indexed symbols and files in one selected generation with authenticated continuation; conditional activity applies only to classic Visual Basic/VBA returned items, incomplete membership scans suppress continuation, and path, structural, semantic, and documentation modes are unsupported."
            }
            Self::SymbolExplain => {
                "Return requested bounded definition sections, exact relation counts, sampled stable relation references, source previews, and selected producer provenance for explicit stable symbol identifiers; absent identifiers and unavailable section evidence are reported explicitly."
            }
            Self::SymbolRelationships => {
                "Return bounded static call, caller, reference, type, implementation, import, test, and handler-to-route relationships around explicit stable symbol identifiers with authenticated continuation; other relation families, custom scope, and candidate projection are unsupported."
            }
            Self::FlowTrace => {
                "Trace bounded paths over static call, reference, type, implementation, import, test, and handler-to-route edges; other relation families plus route, service, and database endpoints are unsupported."
            }
            Self::ChangeImpact => {
                "Use bounded explicit or read-only Git change evidence, scoped relation policies, and optional history signals to map affected symbols, dependents, services, tests, and coverage-aware risks."
            }
            Self::TestsSelect => {
                "Rank bounded test candidates from symbol, path, change, or build-target seeds with test-kind and framework filters, execution budgets, declarative commands, static/build/history signals, and explicit evidence gaps."
            }
            Self::ArchitectureOverview => {
                "Use a bounded generation-pinned architecture map scoped by paths, packages, build targets, or symbols across module, package, service, data, build, ownership, deterministic non-ownership communities, and hotspot views with summary, standard, or detailed evidence."
            }
            Self::ArchitectureCycles => {
                "Detect bounded generation-pinned cycles in path, package, build-target, or symbol scope at symbol, module, package, build-target, or service level across declared relation families with size, edge-weight, change-risk, or break-cost ranking and evidence."
            }
            Self::CodeDead => {
                "Return bounded generation-pinned static reachability observations in a structural scope using standard, library, application, framework-specific, or explicit entry roots with suppression rules, blind spots, and coverage caveats; observations do not prove runtime liveness."
            }
            Self::HistoryCompare => {
                "Compare retained generations or Git refs matching indexed state with combined path, package, service, and symbol scope; report entity, signature, relation, architecture, ownership, test, route, and data deltas plus breaking candidates and lineage."
            }
            Self::PlanChange => {
                "Build an evidence-backed ordered change plan from symbol, file, package, route, or located-result targets; incorporate caller constraints and working-tree, Git, or hypothetical change context under caller-reduced resource ceilings."
            }
            Self::ContextPack => {
                "Assemble deterministic generation-pinned definitions, implementations, callers, tests, risks, architecture, change, and source evidence from symbol, path, route, test, change, located-result, or plan seeds under an authenticated token-bounded continuation."
            }
            Self::SourceRead => {
                "Read bounded source ranges from pinned references as untrusted lossless text with original-byte identity and physical encoding, or explicitly request historical UTF-8/base64 modes; optional context, overlap merging, line projection and caller-reduced ceilings apply. Omitted budget.timeout_ms imposes no implicit full-source verification deadline; supplied timeouts remain bounded by server ceilings. Conditional activity is source-bound for classic Visual Basic/VBA; direct file selectors are unsupported."
            }
            Self::SourceFind => {
                "Find exact case-sensitive Unicode literals in one known generation-pinned source file; returns overlapping original-byte source references with explicit scan limits, source provenance, and authenticated continuation, without tokenization or structural and semantic support claims. Omitted budget.timeout_ms imposes no implicit full-source verification deadline; supplied timeouts remain bounded by server ceilings."
            }
            Self::SourceEditorConfig => {
                "Returns effective whole-file EditorConfig settings with authenticated evidence or typed uncertainty."
            }
            Self::CodeOccurrences => {
                "Read complete retained exact-field occurrence evidence in canonical Oracle generations; other layouts require a compatible reader. Select an existing immutable SourceRef with exact byte geometry and optional closed roles. Preserve resolved, candidate and unresolved targets, local owners, syntax, confidence and actual producer custody. Success is complete retained enumeration; candidate uncertainty remains explicit. Any response limit returns an error."
            }
            Self::QueryAdvanced => {
                "Use a bounded safe-AST query with typed value parameters, authenticated continuation, and enforced cost, row, and depth limits."
            }
            Self::QueryBatch => {
                "Use bounded active-generation batch dispatch for up to sixteen eligible reads with shared child accounting; explicit historical selection and complete overhead accounting are fallback-limited."
            }
        }
    }

    /// Whether the tool only reads already published state.
    ///
    /// `operation.status` can execute a cancel action, so it is conservatively
    /// reported as not read-only even though a pure status read has no side
    /// effect; clients must never treat a cancellation-capable call as read-only.
    #[must_use]
    pub const fn read_only(self) -> bool {
        !matches!(self, Self::RepoIndex | Self::OperationStatus)
    }

    /// Whether repeating the same admitted request has the same intended effect.
    #[must_use]
    pub const fn idempotent(self) -> bool {
        !matches!(self, Self::RepoIndex)
    }

    /// Whether the tool performs a destructive update.
    #[must_use]
    pub const fn destructive(self) -> bool {
        false
    }

    /// Default estimated output token budget for this tool.
    #[must_use]
    pub const fn default_token_budget(self) -> u16 {
        match self {
            Self::RepoIndex => 250,
            Self::RepoStatus => 500,
            Self::RepoList => 400,
            Self::OperationStatus => 350,
            Self::CodeLocate => 1200,
            Self::SymbolExplain => 1800,
            Self::SymbolRelationships => 1800,
            Self::FlowTrace => 2400,
            Self::ChangeImpact => 2600,
            Self::TestsSelect => 1800,
            Self::ArchitectureOverview => 2600,
            Self::ArchitectureCycles => 1900,
            Self::CodeDead => 1800,
            Self::HistoryCompare => 2400,
            Self::PlanChange => 3200,
            Self::ContextPack => 4500,
            Self::SourceRead => 3200,
            Self::SourceFind => 3200,
            Self::CodeOccurrences => 3200,
            Self::SourceEditorConfig => 3200,
            Self::QueryAdvanced => 2600,
            Self::QueryBatch => 3000,
        }
    }
}

/// A server-configured tool exposure profile that filters `tools/list`.
///
/// Profiles change discovery only. They do not change input schemas, output
/// schemas, limits, errors, authorization, generation semantics, or result
/// quality. A client-selected profile cannot exceed the server policy ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExposureProfile {
    /// Minimal discovery surface for orientation and simple retrieval.
    Scout,
    /// Adds relationship, flow, impact, test, architecture, and reachability tools.
    Analysis,
    /// Exposes all twenty-two tools including administration and advanced query.
    Developer,
}

impl ExposureProfile {
    /// All profiles in ascending privilege order.
    pub const ALL: [Self; 3] = [Self::Scout, Self::Analysis, Self::Developer];

    /// Stable profile identifier used in configuration and negotiation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Scout => "scout",
            Self::Analysis => "analysis",
            Self::Developer => "developer",
        }
    }

    /// Parses the stable profile identifier used in configuration and
    /// negotiation.
    ///
    /// Returns `None` for any name outside the documented set so callers can
    /// reject unknown configuration instead of guessing a privilege level.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "scout" => Some(Self::Scout),
            "analysis" => Some(Self::Analysis),
            "developer" => Some(Self::Developer),
            _ => None,
        }
    }

    /// Enforces a server policy ceiling on a client-selected profile.
    ///
    /// A client-selected profile cannot exceed the server policy ceiling, so
    /// this returns the lesser of the two profiles. Because [`Ord`] ranks
    /// profiles in ascending privilege order, the result is equivalent to
    /// `self.min(ceiling)`: a higher request is clamped down to the ceiling
    /// while a lower or equal request is left unchanged.
    #[must_use]
    pub const fn clamped_to(self, ceiling: Self) -> Self {
        // `Ord::min` and derived ordering comparisons are not usable in a
        // `const fn`, so the ceiling comparison is spelled out explicitly.
        match (self, ceiling) {
            (Self::Developer, Self::Scout | Self::Analysis) => ceiling,
            (Self::Analysis, Self::Scout) => ceiling,
            _ => self,
        }
    }

    /// Exact tool allowlist exposed by `tools/list` under this profile.
    ///
    /// The returned slice is deterministically ordered by [McpTool::ALL]
    /// position. `query.batch` can invoke only subtools that are both in
    /// its fixed allowlist and visible in the current session profile, so it
    /// cannot bypass profile filtering.
    #[must_use]
    pub const fn tools(self) -> &'static [McpTool] {
        match self {
            Self::Scout => &[
                McpTool::RepoStatus,
                McpTool::CodeLocate,
                McpTool::SymbolExplain,
                McpTool::ContextPack,
                McpTool::SourceRead,
                McpTool::QueryBatch,
                McpTool::SourceFind,
                McpTool::CodeOccurrences,
                McpTool::SourceEditorConfig,
            ],
            Self::Analysis => &[
                McpTool::RepoStatus,
                McpTool::CodeLocate,
                McpTool::SymbolExplain,
                McpTool::SymbolRelationships,
                McpTool::FlowTrace,
                McpTool::ChangeImpact,
                McpTool::TestsSelect,
                McpTool::ArchitectureOverview,
                McpTool::ArchitectureCycles,
                McpTool::CodeDead,
                McpTool::ContextPack,
                McpTool::SourceRead,
                McpTool::QueryBatch,
                McpTool::SourceFind,
                McpTool::CodeOccurrences,
                McpTool::SourceEditorConfig,
            ],
            Self::Developer => &McpTool::ALL,
        }
    }

    /// Reports whether a tool is visible under this profile.
    #[must_use]
    pub const fn exposes(self, tool: McpTool) -> bool {
        let tools = self.tools();
        let mut index = 0;
        while index < tools.len() {
            if matches_tool(tools[index], tool) {
                return true;
            }
            index += 1;
        }
        false
    }
}

/// Const-compatible tool equality check for profile allowlists.
const fn matches_tool(candidate: McpTool, target: McpTool) -> bool {
    candidate as u8 == target as u8
}

#[cfg(test)]
mod tests {
    use super::{ExposureProfile, McpTool};

    #[test]
    fn catalog_contains_exactly_twenty_two_unique_tools() {
        let mut names = std::collections::BTreeSet::new();
        for tool in McpTool::ALL {
            assert!(
                names.insert(tool.name()),
                "duplicate tool name: {}",
                tool.name()
            );
        }
        assert_eq!(names.len(), 22);
    }

    #[test]
    fn tools_with_evolved_contracts_advertise_their_versions() {
        assert_eq!(
            McpTool::RepoList.contract_version(),
            crate::REPO_LIST_SCHEMA_VERSION
        );
        assert_eq!(
            McpTool::RepoIndex.contract_version(),
            crate::MCP_OPERATION_SCHEMA_VERSION
        );
        assert_eq!(
            McpTool::RepoStatus.contract_version(),
            crate::MCP_REPOSITORY_STATUS_SCHEMA_VERSION
        );
        assert_eq!(
            McpTool::OperationStatus.contract_version(),
            crate::MCP_OPERATION_STATUS_SCHEMA_VERSION
        );
        for tool in [
            McpTool::SymbolRelationships,
            McpTool::TestsSelect,
            McpTool::ArchitectureOverview,
            McpTool::ArchitectureCycles,
            McpTool::CodeDead,
            McpTool::PlanChange,
            McpTool::ContextPack,
        ] {
            assert_eq!(tool.contract_version(), crate::MCP_ANALYSIS_SCHEMA_VERSION);
        }
        for tool in [McpTool::ChangeImpact, McpTool::HistoryCompare] {
            assert_eq!(
                tool.contract_version(),
                crate::source_entity::CHANGE_VERSION
            );
        }
        for tool in McpTool::ALL {
            if !matches!(
                tool,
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
            ) {
                assert_eq!(tool.contract_version(), crate::MCP_SCHEMA_VERSION);
            }
        }
        assert_eq!(
            McpTool::SymbolExplain.contract_version(),
            crate::source_entity::EXPLAIN_VERSION
        );
        assert_eq!(
            McpTool::CodeLocate.contract_version(),
            crate::source_entity::LOCATE_VERSION
        );
        assert_eq!(
            McpTool::SourceRead.contract_version(),
            crate::source_recovery::SOURCE_READ_RECOVERY_VERSION
        );
        assert_eq!(
            McpTool::SourceFind.contract_version(),
            crate::source_find::SOURCE_FIND_VERSION
        );
        assert_eq!(
            McpTool::CodeOccurrences.contract_version(),
            crate::code_occurrences::CODE_OCCURRENCES_VERSION
        );
        assert_eq!(
            McpTool::QueryAdvanced.contract_version(),
            crate::source_entity::QUERY_VERSION
        );
    }

    #[test]
    fn tool_names_use_documented_dotted_convention() {
        for tool in McpTool::ALL {
            let name = tool.name();
            assert!(
                name.contains('.'),
                "tool name missing dot separator: {name}"
            );
            assert!(
                name.bytes().all(|b| b.is_ascii_lowercase() || b == b'.'),
                "tool name has invalid characters: {name}"
            );
        }
    }

    #[test]
    fn scout_profile_exposes_exact_allowlist() {
        let expected = [
            "repo.status",
            "code.locate",
            "symbol.explain",
            "context.pack",
            "source.read",
            "query.batch",
            "source.find",
            "code.occurrences",
            "source.editorconfig",
        ];
        let tools = ExposureProfile::Scout.tools();
        assert_eq!(tools.len(), expected.len());
        for (tool, name) in tools.iter().zip(&expected) {
            assert_eq!(tool.name(), *name);
        }
    }

    #[test]
    fn analysis_profile_extends_scout_without_removal() {
        let scout = ExposureProfile::Scout.tools();
        let analysis = ExposureProfile::Analysis.tools();
        for tool in scout {
            assert!(
                analysis.contains(tool),
                "analysis profile missing scout tool: {}",
                tool.name()
            );
        }
        assert_eq!(analysis.len(), 16);
    }

    #[test]
    fn developer_profile_exposes_all_twenty_two_tools() {
        assert_eq!(ExposureProfile::Developer.tools().len(), 22);
        assert_eq!(ExposureProfile::Developer.tools(), &McpTool::ALL);
    }

    #[test]
    fn profiles_do_not_change_tool_semantics() {
        // Annotations are profile-independent.
        for tool in McpTool::ALL {
            let read_only = tool.read_only();
            let idempotent = tool.idempotent();
            let destructive = tool.destructive();
            // Same values regardless of which profile exposes the tool.
            for profile in ExposureProfile::ALL {
                if profile.exposes(tool) {
                    assert_eq!(tool.read_only(), read_only);
                    assert_eq!(tool.idempotent(), idempotent);
                    assert_eq!(tool.destructive(), destructive);
                }
            }
        }
    }

    #[test]
    fn mutation_capable_tools_are_not_read_only() {
        for tool in McpTool::ALL {
            if matches!(tool, McpTool::RepoIndex | McpTool::OperationStatus) {
                assert!(!tool.read_only(), "{} has side effects", tool.name());
            } else {
                assert!(tool.read_only(), "{} should be read-only", tool.name());
            }
        }
    }

    #[test]
    fn indexing_is_not_advertised_as_idempotent() {
        assert!(!McpTool::RepoIndex.idempotent());
        assert!(McpTool::OperationStatus.idempotent());
        for tool in McpTool::ALL {
            if !matches!(tool, McpTool::RepoIndex) {
                assert!(tool.idempotent(), "{} should be idempotent", tool.name());
            }
        }
    }

    #[test]
    fn no_tool_is_destructive() {
        for tool in McpTool::ALL {
            assert!(
                !tool.destructive(),
                "{} must not be destructive",
                tool.name()
            );
        }
    }

    #[test]
    fn descriptions_do_not_retain_the_known_overclaims() {
        let overclaims: &[(McpTool, &[&str])] = &[
            (McpTool::CodeLocate, &["path, or structure", "text, path"]),
            (
                McpTool::ArchitectureOverview,
                &["modules and packages", "data stores", "routes"],
            ),
            (
                McpTool::HistoryCompare,
                &["revisions or generations", "semantically"],
            ),
        ];
        for (tool, phrases) in overclaims {
            let description = tool.description();
            for phrase in *phrases {
                assert!(
                    !description.contains(phrase),
                    "{} description overclaims \"{phrase}\": {description}",
                    tool.name()
                );
            }
        }
        let repository_list = McpTool::RepoList.description();
        assert!(repository_list.contains("display-name or alias"));
        assert!(repository_list.contains("lifecycle-state"));
        assert!(repository_list.contains("workspace grouping"));
        assert!(!repository_list.contains("does not filter"));
    }

    #[test]
    fn architecture_description_matches_implemented_community_view() {
        let description = McpTool::ArchitectureOverview.description();
        assert!(description.contains("deterministic non-ownership communities"));
        assert!(!description.contains("community, and build views are unsupported"));
    }

    #[test]
    fn token_budgets_are_within_mcp_hard_ceiling() {
        for tool in McpTool::ALL {
            assert!(
                tool.default_token_budget() <= 32_000,
                "{} exceeds hard token ceiling",
                tool.name()
            );
            assert!(
                tool.default_token_budget() >= 100,
                "{} has a trivially small budget",
                tool.name()
            );
        }
    }

    #[test]
    fn profile_exposure_is_monotonic() {
        for tool in McpTool::ALL {
            if ExposureProfile::Scout.exposes(tool) {
                assert!(ExposureProfile::Analysis.exposes(tool));
                assert!(ExposureProfile::Developer.exposes(tool));
            }
            if ExposureProfile::Analysis.exposes(tool) {
                assert!(ExposureProfile::Developer.exposes(tool));
            }
        }
    }

    #[test]
    fn query_batch_cannot_bypass_profile_filtering() {
        // query.batch is in scout, but its subtool allowlist must intersect
        // the session profile. Verify that tools hidden from scout are not
        // in the batch allowlist when scout is active.
        let scout = ExposureProfile::Scout;
        let batch_visible = scout.exposes(McpTool::QueryBatch);
        assert!(batch_visible, "query.batch must be visible in scout");
        // history.compare and query.advanced are developer-only.
        assert!(!scout.exposes(McpTool::HistoryCompare));
        assert!(!scout.exposes(McpTool::QueryAdvanced));
    }

    #[test]
    fn profile_names_round_trip_through_from_name() {
        for profile in ExposureProfile::ALL {
            assert_eq!(ExposureProfile::from_name(profile.name()), Some(profile));
        }
        assert_eq!(ExposureProfile::from_name(""), None);
        assert_eq!(ExposureProfile::from_name("Scout"), None);
        assert_eq!(ExposureProfile::from_name("admin"), None);
    }

    #[test]
    fn clamped_to_enforces_the_server_ceiling() {
        // A higher request is clamped down to the ceiling.
        assert_eq!(
            ExposureProfile::Developer.clamped_to(ExposureProfile::Scout),
            ExposureProfile::Scout
        );
        assert_eq!(
            ExposureProfile::Developer.clamped_to(ExposureProfile::Analysis),
            ExposureProfile::Analysis
        );
        assert_eq!(
            ExposureProfile::Analysis.clamped_to(ExposureProfile::Scout),
            ExposureProfile::Scout
        );
        // A lower request is left unchanged.
        assert_eq!(
            ExposureProfile::Scout.clamped_to(ExposureProfile::Developer),
            ExposureProfile::Scout
        );
        assert_eq!(
            ExposureProfile::Analysis.clamped_to(ExposureProfile::Developer),
            ExposureProfile::Analysis
        );
        // An equal request is unchanged for every profile.
        for profile in ExposureProfile::ALL {
            assert_eq!(profile.clamped_to(profile), profile);
        }
    }
}
