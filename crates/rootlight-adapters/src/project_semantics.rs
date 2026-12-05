//! Whole-project structural semantics over parser-independent syntax facts.
//!
//! The adapter consumes audited `ParseProvider` output, resolves names only
//! within the immutable request, and never executes repository-owned code.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap},
    sync::Arc,
};

mod budget;
mod dart;
mod ecmascript;
mod go;
mod module_resolution;
mod php;
mod python_dispatch;
mod rust_inherent_owners;
mod rust_modules;
mod rust_source;

pub use module_resolution::ModuleResolution as ProjectModuleResolution;
use module_resolution::ModuleResolution;

use rootlight_adapter_sdk::{
    AdapterDiagnostic, AdapterError, CoverageReport, DiagnosticCode, DomainCoverage, IrBatch,
    IrBatchSink, IrRecord, LanguageId, MemoryAdmissionPolicy, MemoryEnforcement, ParseProvider,
    ParseRequest, ProducerDescriptor, ProjectAnalysisReport, ProjectAnalysisRequest,
    ProjectLanguageAnalyzer, ProjectSourceInput, RemainingBudget, ResourceKind, ResourceUsage,
    RustBindingLookup, RustBindings, SinkError, StreamEnd, StreamUsage, SyntaxFact, SyntaxFactKind,
    SyntaxKindLabel, WorkReport, canonical_ecmascript_identifier,
    derive_structural_occurrence_identity, execute_parse, is_python_anonymous_scope,
    python_expression_scopes_with_calls, structural_entity_kind,
    structural_entity_kind_from_source, structural_preprocessor_context_gaps,
    structural_signature_is_preprocessor_context, structural_syntax_fact_order,
    structural_type_member_kind,
};
use rootlight_cancel::Cancellation;
use rootlight_ids::{ContentHash, FactId, FileId, SymbolId, content_hash};
use rootlight_ir::{
    AnalysisTier, BuildContextIdentity, Confidence, ContainerRef, CoverageRecord, CoverageScope,
    CoverageStatus, DiagnosticRecord, DiagnosticSeverity, EntityFlag, EntityKind, EntityRecord,
    EntityVisibility, EvidenceKind, FactDomain, FactEvidence, FactRef, FileIdentityClaim,
    FileRecord, LexicalEvidenceFormat, LexicalEvidenceKind, LexicalEvidenceV1, OccurrenceRecord,
    OccurrenceRole, OccurrenceTarget, ProducerIdentity, ProducerKind, ProvenanceRecord,
    RelationEndpoint, RelationPredicate, RelationRecord, RustDirectCall, SkippedRegion,
    SkippedRegionReason, SourceMappingKind, SourceMappingRecord, SourceRef, SourceSpan,
    SymbolIdentityClaim, canonical_rust_impl_scope, canonical_symbol_signature,
    derive_coverage_record_id, derive_diagnostic_record_id, derive_occurrence_record_id,
    derive_provenance_record_id, derive_relation_record_id, derive_rust_impl_scope_identity,
    derive_skipped_region_id, derive_source_mapping_record_id, new_file_identity_claim_envelope,
    new_lexical_evidence_envelope, new_rust_direct_call_envelope,
    new_symbol_identity_claim_envelope,
};

const STRUCTURAL_TIER: AnalysisTier = AnalysisTier::TierB;
const FRONTEND_VERSION: &str = "rootlight-project-structural-v1";
const CANCELLATION_CHECK_INTERVAL: usize = 64;
const EXACT_CONFIDENCE: u16 = 1_000;
const IMPORT_CONFIDENCE: u16 = 950;
const STATIC_CALL_CONFIDENCE: u16 = 850;
const TYPESCRIPT_CALL_CONFIDENCE: u16 = 800;
const DYNAMIC_CALL_CONFIDENCE: u16 = 650;
const FALLBACK_REFERENCE_CONFIDENCE: u16 = 550;
const MIN_OPTIONAL_PYTHON_LOCAL_CALL_FACTS_PER_INPUT: usize = 8;
/// Diagnostic emitted when project analysis had to discard syntax facts.
pub const PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC: &str = "project-syntax-fact-limit";
/// Versioned suffix for source-bound ECMAScript module-resolution metadata.
pub const PROJECT_MODULE_RESOLUTION_MARKER: &[u8] =
    rootlight_resolve::PROJECT_MODULE_RESOLUTION_MARKER;
const PROJECT_DIAGNOSTICS_TRUNCATED_CODE: &str = "project-parser-diagnostics-truncated";
const PROJECT_DIAGNOSTICS_TRUNCATED_MESSAGE: &str =
    "additional parser diagnostics were omitted by the project diagnostic limit";
const GO_GIN_ROUTE_INCOMPLETE_CODE: &str = "go-gin-route-incomplete";
const GO_GIN_ROUTE_INCOMPLETE_MESSAGE: &str =
    "Gin route syntax was retained without an exact literal route binding";

const ALL_DOMAINS: [FactDomain; 8] = [
    FactDomain::Files,
    FactDomain::Entities,
    FactDomain::Occurrences,
    FactDomain::Relations,
    FactDomain::Provenance,
    FactDomain::SourceMappings,
    FactDomain::Diagnostics,
    FactDomain::Extensions,
];

/// Closed set of languages with reviewed whole-project structural semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum SemanticProjectLanguage {
    /// Rust modules, `use` imports, declarations, traits, and calls.
    Rust,
    /// TypeScript modules, declarations, inheritance, and calls.
    TypeScript,
    /// JavaScript modules, declarations, inheritance, and calls.
    JavaScript,
    /// Python modules, imports, declarations, inheritance, and calls.
    Python,
    /// Go packages, imports, declarations, embedding, and calls.
    Go,
    /// Java packages, declarations, annotations, inheritance, and calls.
    Java,
    /// C++ namespaces, declarations, templates, linkage, and calls.
    Cpp,
    /// C# namespaces, declarations, inheritance, and calls.
    CSharp,
    /// PHP namespaces, declarations, imports, and calls.
    Php,
    /// C translation units, declarations, linkage, and calls.
    C,
    /// Dart declarations and direct library imports with scoped name filters.
    Dart,
}

impl SemanticProjectLanguage {
    /// Returns the canonical SDK language identity.
    ///
    /// # Errors
    ///
    /// Returns a provider failure only if a built-in language label no longer
    /// satisfies the SDK label grammar.
    pub fn language_id(self) -> Result<LanguageId, AdapterError> {
        LanguageId::new(self.as_str()).map_err(|_| provider_failure("built-in-language"))
    }

    /// Returns the canonical language label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript => "typescript",
            Self::JavaScript => "javascript",
            Self::Python => "python",
            Self::Go => "go",
            Self::Java => "java",
            Self::Cpp => "cpp",
            Self::CSharp => "csharp",
            Self::Php => "php",
            Self::C => "c",
            Self::Dart => "dart",
        }
    }

    const fn inferred_call_confidence(self) -> u16 {
        match self {
            Self::Rust | Self::Go | Self::Java | Self::Cpp | Self::CSharp | Self::Php | Self::C => {
                STATIC_CALL_CONFIDENCE
            }
            Self::TypeScript | Self::Dart => TYPESCRIPT_CALL_CONFIDENCE,
            Self::JavaScript | Self::Python => DYNAMIC_CALL_CONFIDENCE,
        }
    }
}

/// Production whole-project analyzer over one audited parser capability.
///
/// One instance is permanently bound to a language and build-context identity.
/// The parser supplies resilient syntax facts; this layer supplies deterministic
/// lexical scopes, signatures, imports, project-local resolution candidates,
/// explicit inheritance or embedding relations, and calibrated call confidence.
#[derive(Clone)]
pub struct SemanticProjectAnalyzer {
    language: SemanticProjectLanguage,
    parser: Arc<dyn ParseProvider>,
    descriptor: ProducerDescriptor,
    binary_digest: ContentHash,
    build_context: BuildContextIdentity,
}

impl std::fmt::Debug for SemanticProjectAnalyzer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SemanticProjectAnalyzer")
            .field("language", &self.language)
            .field("descriptor", &self.descriptor)
            .field("binary_digest", &self.binary_digest)
            .field("build_context", &self.build_context)
            .finish_non_exhaustive()
    }
}

impl SemanticProjectAnalyzer {
    /// Creates a Tier B analyzer from an audited parser and immutable identity.
    ///
    /// The parser must advertise the exact language, UTF-8, error recovery, and
    /// cooperative cancellation checkpoints. The analyzer never invokes build
    /// tools, generators, language servers, or repository-owned executables.
    ///
    /// # Errors
    ///
    /// Returns [`SemanticProjectAnalyzerConfigError`] when the parser cannot
    /// uphold the structural or malformed-source contracts.
    pub fn new(
        language: SemanticProjectLanguage,
        parser: Arc<dyn ParseProvider>,
        producer: ProducerIdentity,
        binary_digest: ContentHash,
        build_context: BuildContextIdentity,
    ) -> Result<Self, SemanticProjectAnalyzerConfigError> {
        let language_id = LanguageId::new(language.as_str())
            .map_err(|_| SemanticProjectAnalyzerConfigError::InvalidLanguage)?;
        let capabilities = parser.capabilities();
        if !capabilities.languages().contains(&language_id) {
            return Err(SemanticProjectAnalyzerConfigError::UnsupportedLanguage);
        }
        if !capabilities
            .encodings()
            .iter()
            .any(|encoding| encoding.as_str() == "utf-8")
        {
            return Err(SemanticProjectAnalyzerConfigError::Utf8Required);
        }
        if !capabilities.supports_error_recovery() {
            return Err(SemanticProjectAnalyzerConfigError::ErrorRecoveryRequired);
        }
        if !capabilities.has_cancellation_checkpoints() {
            return Err(SemanticProjectAnalyzerConfigError::CancellationRequired);
        }
        let descriptor = ProducerDescriptor::new(
            producer,
            ProducerKind::Derivation,
            language_id,
            STRUCTURAL_TIER,
            MemoryEnforcement::Unavailable,
            true,
        );
        Ok(Self {
            language,
            parser,
            descriptor,
            binary_digest,
            build_context,
        })
    }

    /// Returns the exact language capability selected for this instance.
    #[must_use]
    pub const fn language(&self) -> SemanticProjectLanguage {
        self.language
    }

    /// Returns the immutable build-context identity accepted by this instance.
    #[must_use]
    pub const fn build_context(&self) -> BuildContextIdentity {
        self.build_context
    }

    fn analyze(
        &self,
        request: &ProjectAnalysisRequest<'_>,
        cancellation: &Cancellation,
    ) -> Result<ProjectFacts, AdapterError> {
        if request.build_context() != self.build_context {
            return Err(provider_failure("project-build-context"));
        }
        let mut parsed = Vec::new();
        let mut parsed_admission = budget::ParsedAdmission::default();
        for (index, input) in request.inputs().iter().enumerate() {
            check_periodically(index, cancellation)?;
            if input.language().as_str() != self.language.as_str()
                || !(input.encoding().as_str() == "utf-8"
                    || self.language == SemanticProjectLanguage::Rust
                        && matches!(input.encoding().as_str(), "utf-16le" | "utf-16be"))
            {
                return Err(provider_failure("project-language-input"));
            }
            if input.encoding().as_str() == "utf-8"
                && std::str::from_utf8(input.source().bytes()).is_err()
            {
                // Encoding fixtures are legitimate repository inputs. Retain
                // their identity at Tier B while declaring their facts bounded.
                parsed.push(ParsedInput {
                    input,
                    facts: Vec::new(),
                    native_imports: BTreeMap::new(),
                    diagnostics: vec![AdapterDiagnostic::new(
                        DiagnosticCode::new("invalid-utf8")
                            .map_err(|_| provider_failure("project-diagnostic-code"))?,
                        DiagnosticSeverity::Warning,
                        Some(input.source().source_ref().clone()),
                        CoverageStatus::Bounded,
                    )],
                    parse_status: CoverageStatus::Bounded,
                    syntax_nodes: 0,
                    max_syntax_depth: 0,
                });
                continue;
            }
            let parse_request = ParseRequest::new(
                input.source().clone(),
                input.language().clone(),
                input.encoding().clone(),
                Vec::new(),
                request.limits(),
            )?;
            let output = execute_parse(
                self.parser.as_ref(),
                &parse_request,
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                cancellation,
            )?;
            parsed_admission.admit(output.report().resources(), request.limits(), cancellation)?;
            parsed
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            parsed.push(ParsedInput {
                input,
                native_imports: ecmascript::collect_imports(
                    output.facts(),
                    input.source().bytes(),
                    request.limits().ir().max_string_bytes,
                    cancellation,
                )?,
                facts: output.facts().to_vec(),
                diagnostics: output.diagnostics().to_vec(),
                parse_status: output.report().coverage().status(),
                syntax_nodes: output.report().resources().syntax_nodes(),
                max_syntax_depth: output.report().resources().max_syntax_depth(),
            });
        }
        bound_project_syntax_facts(
            self.language,
            &mut parsed,
            request.limits().ir().max_string_bytes,
            request.limits().ir().max_total_nested_items,
            cancellation,
        )?;
        ProjectFactsBuilder::new(self, request, parsed, cancellation).build()
    }
}

fn bound_project_syntax_facts(
    language: SemanticProjectLanguage,
    parsed: &mut [ParsedInput<'_, '_>],
    maximum_name_bytes: usize,
    maximum_optional_facts: usize,
    cancellation: &Cancellation,
) -> Result<(), AdapterError> {
    let total_optional_facts = parsed.iter().try_fold(0_usize, |total, input| {
        let mandatory = mandatory_project_syntax_fact_ids(&input.facts).len();
        let optional = input
            .facts
            .len()
            .checked_sub(mandatory)
            .ok_or_else(|| provider_failure("project-fact-accounting"))?;
        total
            .checked_add(optional)
            .ok_or_else(|| provider_failure("project-fact-accounting"))
    })?;
    if total_optional_facts <= maximum_optional_facts {
        return Ok(());
    }

    let scheduling_names = parsed
        .iter()
        .map(|input| {
            if matches!(
                language,
                SemanticProjectLanguage::JavaScript | SemanticProjectLanguage::TypeScript
            ) {
                ecmascript::scheduling::SchedulingNames::new(
                    &input.facts,
                    input.input.source().bytes(),
                    maximum_name_bytes,
                    cancellation,
                )
                .map(Some)
            } else {
                Ok(None)
            }
        })
        .collect::<Result<Vec<_>, AdapterError>>()?;

    let code = DiagnosticCode::new(PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC)
        .map_err(|_| provider_failure("project-diagnostic-code"))?;
    let mut remaining_optional_facts = maximum_optional_facts;
    let mut remaining_inputs = parsed.len();
    // Allocate negotiated work to positive test evidence first, then to
    // explicit import bindings and repeated local relationships, independent
    // of repository path order.
    let priorities = parsed
        .iter()
        .zip(&scheduling_names)
        .map(|(input, names)| {
            project_input_relationship_priority(
                language,
                &input.facts,
                input.input.source().bytes(),
                &input.native_imports,
                names.as_ref(),
            )
        })
        .collect::<Vec<_>>();
    let mut selection_order = (0..parsed.len()).collect::<Vec<_>>();
    selection_order.sort_unstable_by(|left, right| {
        priorities[*right]
            .domain_demand
            .cmp(&priorities[*left].domain_demand)
            .then_with(|| {
                priorities[*right]
                    .local
                    .is_test
                    .cmp(&priorities[*left].local.is_test)
            })
            .then_with(|| {
                priorities[*right]
                    .imported_demand
                    .cmp(&priorities[*left].imported_demand)
            })
            .then_with(|| {
                priorities[*right]
                    .local
                    .demand
                    .cmp(&priorities[*left].local.demand)
            })
            .then_with(|| {
                parsed[*left]
                    .input
                    .source()
                    .path()
                    .as_str()
                    .cmp(parsed[*right].input.source().path().as_str())
            })
    });
    let local_fact_reservation = priorities.iter().try_fold(0_usize, |total, priority| {
        total
            .checked_add(priority.local.required_facts)
            .ok_or_else(|| provider_failure("project-fact-accounting"))
    })?;
    let reserve_every_local_group = local_fact_reservation <= maximum_optional_facts;
    let mut remaining_local_fact_reservation = local_fact_reservation;
    for input_index in selection_order {
        let input = &mut parsed[input_index];
        let local_required_facts = priorities[input_index].local.required_facts;
        remaining_local_fact_reservation = remaining_local_fact_reservation
            .checked_sub(local_required_facts)
            .ok_or_else(|| provider_failure("project-fact-accounting"))?;
        let fair_allowance = remaining_optional_facts
            .checked_add(remaining_inputs.saturating_sub(1))
            .and_then(|value| value.checked_div(remaining_inputs))
            .ok_or_else(|| provider_failure("project-fact-accounting"))?;
        // A relationship needs its complete syntax unit. Borrow enough to
        // retain one local edge and representative callable-owner edges for
        // imported bindings, so repeated sites cannot hide distinct callers.
        let preferred_allowance = preferred_relationship_allowance(
            language,
            &input.facts,
            input.input.source().bytes(),
            &input.native_imports,
            scheduling_names[input_index].as_ref(),
            remaining_optional_facts,
        );
        // Preserve enough Python syntax ancestry for one priority call and one
        // distinct nested local relationship in every later bounded input.
        let reserved_for_remaining = if language == SemanticProjectLanguage::Python {
            remaining_inputs
                .saturating_sub(1)
                .saturating_mul(MIN_OPTIONAL_PYTHON_LOCAL_CALL_FACTS_PER_INPUT)
        } else {
            0
        };
        let allowance = if reserve_every_local_group {
            // One representative edge for every repeated local call group is
            // stronger than spending the same cap on extra early-file sites.
            let reserved_for_remaining = reserved_for_remaining
                .max(remaining_local_fact_reservation)
                .min(remaining_optional_facts);
            let available = remaining_optional_facts.saturating_sub(reserved_for_remaining);
            fair_allowance
                .min(available)
                .max(preferred_allowance.min(available))
                .max(local_required_facts.min(available))
        } else {
            let preferred_ceiling = remaining_optional_facts
                .saturating_sub(reserved_for_remaining)
                .max(fair_allowance);
            fair_allowance
                .max(preferred_allowance.min(preferred_ceiling))
                .min(remaining_optional_facts)
        };
        let mandatory = mandatory_project_syntax_fact_ids(&input.facts).len();
        let original_len = input.facts.len();
        retain_project_syntax_facts(
            language,
            &mut input.facts,
            input.input.source().bytes(),
            allowance,
            &input.native_imports,
            scheduling_names[input_index].as_ref(),
        );
        if input.facts.len() < original_len {
            input.diagnostics.push(AdapterDiagnostic::new(
                code.clone(),
                DiagnosticSeverity::Warning,
                Some(input.input.source().source_ref().clone()),
                CoverageStatus::Bounded,
            ));
        }
        let retained_optional = input
            .facts
            .len()
            .checked_sub(mandatory)
            .ok_or_else(|| provider_failure("project-fact-accounting"))?;
        remaining_optional_facts = remaining_optional_facts
            .checked_sub(retained_optional)
            .ok_or_else(|| provider_failure("project-fact-accounting"))?;
        remaining_inputs = remaining_inputs
            .checked_sub(1)
            .ok_or_else(|| provider_failure("project-fact-accounting"))?;
    }
    Ok(())
}

fn retain_project_syntax_facts(
    language: SemanticProjectLanguage,
    facts: &mut Vec<SyntaxFact>,
    source: &[u8],
    allowance: usize,
    native_imports: &BTreeMap<u64, ecmascript::ParsedImport>,
    names: Option<&ecmascript::scheduling::SchedulingNames<'_>>,
) {
    let facts_by_id = facts
        .iter()
        .map(|fact| (fact.local_id(), fact))
        .collect::<BTreeMap<_, _>>();
    // Identity closures are a required linear minimum; only syntax that can
    // expand optional relationship evidence uses the negotiated work allowance.
    let mut selected = mandatory_project_syntax_fact_ids(facts);
    let mut remaining = allowance;

    let call_names = terminal_call_names(facts);
    let declared_calls = declared_call_ids(facts, source, &facts_by_id, &call_names, names);
    for group in
        preferred_domain_syntax_fact_groups(language, facts, source, &facts_by_id, &call_names)
    {
        if remaining == 0 {
            break;
        }
        select_syntax_fact_ids(group, &mut selected, &mut remaining);
    }
    if let Some(call) = preferred_local_call_syntax_fact_group(
        language,
        facts,
        source,
        &facts_by_id,
        &call_names,
        &declared_calls,
        names,
    )
    .and_then(|group| facts_by_id.get(&group.call_id).copied())
    {
        select_call_syntax_fact_group(
            call,
            &call_names,
            &facts_by_id,
            &mut selected,
            &mut remaining,
            names,
        );
    }
    let imported_call_groups = imported_call_syntax_fact_groups(
        language,
        source,
        &facts_by_id,
        &call_names,
        &declared_calls,
        native_imports,
        names,
    );
    for group in imported_call_groups {
        if remaining == 0 {
            break;
        }
        let required =
            imported_call_syntax_fact_group_ids(&group, &facts_by_id, &call_names, names);
        select_syntax_fact_ids(required, &mut selected, &mut remaining);
    }
    // Spend remaining syntax on distinct callable-owner/callee shapes before
    // extra repeated sites. This schedules evidence, not semantic resolution.
    for call in distinct_call_syntax_representatives(
        facts,
        source,
        &facts_by_id,
        &call_names,
        &selected,
        names,
    ) {
        if remaining == 0 {
            break;
        }
        select_call_syntax_fact_group(
            call,
            &call_names,
            &facts_by_id,
            &mut selected,
            &mut remaining,
            names,
        );
    }
    for call in facts
        .iter()
        .filter(|fact| is_call_fact(fact))
        .filter(|fact| declared_calls.contains(&fact.local_id()))
    {
        if remaining == 0 {
            break;
        }
        select_call_syntax_fact_group(
            call,
            &call_names,
            &facts_by_id,
            &mut selected,
            &mut remaining,
            names,
        );
    }
    for fact in facts
        .iter()
        .filter(|fact| fact.kind() == SyntaxFactKind::Import)
    {
        if remaining == 0 {
            break;
        }
        select_syntax_fact_group([fact], &facts_by_id, &mut selected, &mut remaining);
    }
    for call in facts
        .iter()
        .filter(|fact| is_call_fact(fact))
        .filter(|fact| !declared_calls.contains(&fact.local_id()))
    {
        if remaining == 0 {
            break;
        }
        select_call_syntax_fact_group(
            call,
            &call_names,
            &facts_by_id,
            &mut selected,
            &mut remaining,
            names,
        );
    }
    for kind in [
        SyntaxFactKind::Occurrence,
        SyntaxFactKind::Scope,
        SyntaxFactKind::Root,
        SyntaxFactKind::Module,
        SyntaxFactKind::Signature,
        SyntaxFactKind::ErrorRecovery,
        SyntaxFactKind::EmbeddedRegion,
        SyntaxFactKind::Comment,
        SyntaxFactKind::StringLiteral,
    ] {
        for fact in facts
            .iter()
            .filter(|fact| fact.kind() == kind && !is_call_fact(fact) && !is_call_name_fact(fact))
        {
            if remaining == 0 {
                break;
            }
            select_syntax_fact_group([fact], &facts_by_id, &mut selected, &mut remaining);
        }
    }
    facts.retain(|fact| selected.contains(&fact.local_id()));
}

fn preferred_relationship_allowance(
    language: SemanticProjectLanguage,
    facts: &[SyntaxFact],
    source: &[u8],
    native_imports: &BTreeMap<u64, ecmascript::ParsedImport>,
    names: Option<&ecmascript::scheduling::SchedulingNames<'_>>,
    allowance: usize,
) -> usize {
    let facts_by_id = facts
        .iter()
        .map(|fact| (fact.local_id(), fact))
        .collect::<BTreeMap<_, _>>();
    let mandatory = mandatory_project_syntax_fact_ids(facts);
    let call_names = terminal_call_names(facts);
    let declared_calls = declared_call_ids(facts, source, &facts_by_id, &call_names, names);
    let mut preferred = mandatory.clone();
    let mut remaining = allowance;
    for group in
        preferred_domain_syntax_fact_groups(language, facts, source, &facts_by_id, &call_names)
    {
        select_syntax_fact_ids(group, &mut preferred, &mut remaining);
    }
    if let Some(call) = preferred_local_call_syntax_fact_group(
        language,
        facts,
        source,
        &facts_by_id,
        &call_names,
        &declared_calls,
        names,
    )
    .and_then(|group| facts_by_id.get(&group.call_id).copied())
    {
        let group = call_syntax_fact_group_ids(call, &call_names, &facts_by_id, names);
        select_syntax_fact_ids(group, &mut preferred, &mut remaining);
    }
    let groups = imported_call_syntax_fact_groups(
        language,
        source,
        &facts_by_id,
        &call_names,
        &declared_calls,
        native_imports,
        names,
    );
    for group in groups {
        let required =
            imported_call_syntax_fact_group_ids(&group, &facts_by_id, &call_names, names);
        select_syntax_fact_ids(required, &mut preferred, &mut remaining);
    }
    preferred
        .iter()
        .filter(|local_id| !mandatory.contains(local_id))
        .count()
}

fn preferred_domain_syntax_fact_groups(
    language: SemanticProjectLanguage,
    facts: &[SyntaxFact],
    source: &[u8],
    facts_by_id: &BTreeMap<u64, &SyntaxFact>,
    call_names: &BTreeMap<u64, u64>,
) -> Vec<BTreeSet<u64>> {
    if language != SemanticProjectLanguage::Go {
        return Vec::new();
    }

    let gin_imports = facts
        .iter()
        .filter(|fact| fact.kind() == SyntaxFactKind::Import)
        .filter_map(|fact| {
            let imports = parse_import(language, source_text(source, fact.span())?);
            imports
                .iter()
                .any(|(module, _)| module == "github.com/gin-gonic/gin")
                .then_some(fact)
        })
        .collect::<Vec<_>>();
    if gin_imports.is_empty() {
        return Vec::new();
    }
    let gin_aliases = gin_imports
        .iter()
        .filter_map(|fact| source_text(source, fact.span()))
        .flat_map(|text| parse_import(language, text))
        .filter(|(module, _)| module == "github.com/gin-gonic/gin")
        .flat_map(|(_, bindings)| bindings)
        .filter_map(|binding| match binding {
            ImportBinding::Namespace { local } => Some(local),
            ImportBinding::Named { .. }
            | ImportBinding::Wildcard
            | ImportBinding::SideEffect
            | ImportBinding::Dart(_) => None,
        })
        .collect::<BTreeSet<_>>();
    if gin_aliases.is_empty() {
        return Vec::new();
    }

    let initializers = facts
        .iter()
        .filter(|fact| is_call_fact(fact))
        .filter(|call| {
            let Some(name) = retained_call_name(source, call, call_names, facts_by_id) else {
                return false;
            };
            matches!(name, "Default" | "New")
                && source_text(source, call.span())
                    .and_then(|text| call_receiver(text, name))
                    .is_some_and(|receiver| gin_aliases.contains(receiver))
        })
        .collect::<Vec<_>>();
    if initializers.is_empty() {
        return Vec::new();
    }

    let prelude = gin_imports
        .iter()
        .copied()
        .chain(initializers.iter().copied())
        .flat_map(|fact| {
            let terminal = is_call_fact(fact)
                .then(|| call_names.get(&fact.local_id()))
                .flatten()
                .and_then(|name| facts_by_id.get(name))
                .copied();
            std::iter::once(fact).chain(terminal)
        });
    let mut groups = vec![syntax_fact_group_ids(prelude, facts_by_id)];
    groups.extend(
        facts
            .iter()
            .filter(|fact| is_call_fact(fact))
            .filter_map(|call| {
                let name = retained_call_name(source, call, call_names, facts_by_id)?;
                gin_http_verb(name)?;
                let text = source_text(source, call.span())?;
                call_arguments(text)?
                    .first()
                    .and_then(|argument| literal_route_path(argument))?;
                let terminal = call_names
                    .get(&call.local_id())
                    .and_then(|name| facts_by_id.get(name))
                    .copied();
                Some(syntax_fact_group_ids(
                    std::iter::once(call).chain(terminal),
                    facts_by_id,
                ))
            }),
    );
    groups
}

#[derive(Debug, Clone, Copy, Default)]
struct PreferredLocalCallGroup {
    call_id: u64,
    is_test: bool,
    demand: usize,
    required_facts: usize,
}

#[derive(Debug, Clone, Copy, Default)]
struct ProjectInputRelationshipPriority {
    local: PreferredLocalCallGroup,
    domain_demand: usize,
    imported_demand: usize,
}

fn project_input_relationship_priority(
    language: SemanticProjectLanguage,
    facts: &[SyntaxFact],
    source: &[u8],
    native_imports: &BTreeMap<u64, ecmascript::ParsedImport>,
    names: Option<&ecmascript::scheduling::SchedulingNames<'_>>,
) -> ProjectInputRelationshipPriority {
    let facts_by_id = facts
        .iter()
        .map(|fact| (fact.local_id(), fact))
        .collect::<BTreeMap<_, _>>();
    let call_names = terminal_call_names(facts);
    let declared_calls = declared_call_ids(facts, source, &facts_by_id, &call_names, names);
    let domain_demand =
        preferred_domain_syntax_fact_groups(language, facts, source, &facts_by_id, &call_names)
            .len();
    let mut local = preferred_local_call_syntax_fact_group(
        language,
        facts,
        source,
        &facts_by_id,
        &call_names,
        &declared_calls,
        names,
    )
    .unwrap_or_default();
    if local.demand > 1
        && let Some(call) = facts_by_id.get(&local.call_id).copied()
    {
        let mandatory = mandatory_project_syntax_fact_ids(facts);
        local.required_facts = call_syntax_fact_group_ids(call, &call_names, &facts_by_id, names)
            .iter()
            .filter(|local_id| !mandatory.contains(local_id))
            .count();
    }
    let imported_demand = imported_call_syntax_fact_groups(
        language,
        source,
        &facts_by_id,
        &call_names,
        &declared_calls,
        native_imports,
        names,
    )
    .into_iter()
    .map(|group| group.demand)
    .max()
    .unwrap_or_default();
    ProjectInputRelationshipPriority {
        local,
        domain_demand,
        imported_demand,
    }
}

fn preferred_local_call_syntax_fact_group(
    language: SemanticProjectLanguage,
    facts: &[SyntaxFact],
    source: &[u8],
    facts_by_id: &BTreeMap<u64, &SyntaxFact>,
    call_names: &BTreeMap<u64, u64>,
    declared_calls: &BTreeSet<u64>,
    names: Option<&ecmascript::scheduling::SchedulingNames<'_>>,
) -> Option<PreferredLocalCallGroup> {
    let test_declarations = positive_test_declarations(language, facts);
    let mut groups = BTreeMap::<(bool, String), Vec<&SyntaxFact>>::new();
    for call in facts.iter().filter(|fact| is_call_fact(fact)) {
        let is_test = fact_is_enclosed_by(call, facts_by_id, &test_declarations);
        if !is_test && !declared_calls.contains(&call.local_id()) {
            continue;
        }
        let Some(name) = scheduled_call_name(source, call, call_names, facts_by_id, names) else {
            continue;
        };
        groups
            .entry((is_test, name.to_owned()))
            .or_default()
            .push(call);
    }
    if language == SemanticProjectLanguage::Python {
        return groups
            .into_iter()
            .filter_map(|((is_test, _), calls)| {
                let demand = calls.len();
                let call = calls
                    .into_iter()
                    .min_by(|left, right| structural_syntax_fact_order(left, right))?;
                Some((is_test, demand, call))
            })
            .min_by(|(left_test, _, left_call), (right_test, _, right_call)| {
                right_test
                    .cmp(left_test)
                    .then_with(|| structural_syntax_fact_order(left_call, right_call))
            })
            .map(|(is_test, demand, call)| PreferredLocalCallGroup {
                call_id: call.local_id(),
                is_test,
                demand,
                required_facts: 0,
            });
    }
    let call_nesting = call_span_nesting(facts);
    let ((is_test, selected_name), calls) = groups.into_iter().max_by(
        |((left_test, left_name), left_calls), ((right_test, right_name), right_calls)| {
            let left_call_nesting = left_calls
                .iter()
                .filter_map(|call| call_nesting.get(&call.local_id()))
                .max()
                .copied()
                .unwrap_or_default();
            let right_call_nesting = right_calls
                .iter()
                .filter_map(|call| call_nesting.get(&call.local_id()))
                .max()
                .copied()
                .unwrap_or_default();
            let left_depth = left_calls
                .iter()
                .map(|call| call.depth())
                .max()
                .unwrap_or_default();
            let right_depth = right_calls
                .iter()
                .map(|call| call.depth())
                .max()
                .unwrap_or_default();
            left_test
                .cmp(right_test)
                .then_with(|| left_calls.len().cmp(&right_calls.len()))
                .then_with(|| left_call_nesting.cmp(&right_call_nesting))
                .then_with(|| left_depth.cmp(&right_depth))
                .then_with(|| right_name.cmp(left_name))
        },
    )?;
    let demand = calls.len();
    let declaration_kinds = facts
        .iter()
        .filter_map(|fact| structural_entity_kind(fact).map(|kind| (fact.local_id(), kind)))
        .collect::<BTreeMap<_, _>>();
    let callable_names = facts
        .iter()
        .filter(|fact| is_definition_fact(fact))
        .filter_map(|definition| {
            let (owner, kind) = definition_owner(definition, facts_by_id)?;
            is_callable_entity_kind(kind)
                .then(|| {
                    scheduled_definition_name(source, definition, names).map(|name| (owner, name))
                })
                .flatten()
        })
        .collect::<BTreeMap<_, _>>();
    let call = calls.into_iter().min_by(|left, right| {
        let recursive = |call: &SyntaxFact| {
            enclosing_callable_declaration(call, facts_by_id, &declaration_kinds)
                .and_then(|declaration| callable_names.get(&declaration))
                .is_some_and(|caller| *caller == selected_name)
        };
        recursive(left)
            .cmp(&recursive(right))
            .then_with(|| structural_syntax_fact_order(left, right))
    })?;
    Some(PreferredLocalCallGroup {
        call_id: call.local_id(),
        is_test,
        demand,
        required_facts: 0,
    })
}

fn call_span_nesting(facts: &[SyntaxFact]) -> BTreeMap<u64, usize> {
    let mut calls = facts
        .iter()
        .filter(|fact| is_call_fact(fact))
        .collect::<Vec<_>>();
    calls.sort_unstable_by_key(|fact| {
        (
            fact.span().file(),
            fact.span().start_byte(),
            std::cmp::Reverse(fact.span().end_byte()),
            fact.local_id(),
        )
    });
    let mut active = Vec::<SourceSpan>::new();
    let mut nesting = BTreeMap::new();
    for call in calls {
        while active
            .last()
            .is_some_and(|container| !contains_span(*container, call.span()))
        {
            active.pop();
        }
        nesting.insert(call.local_id(), active.len());
        if active.last().is_none_or(|span| *span != call.span()) {
            active.push(call.span());
        }
    }
    nesting
}

fn fact_is_enclosed_by(
    fact: &SyntaxFact,
    facts_by_id: &BTreeMap<u64, &SyntaxFact>,
    declarations: &BTreeSet<u64>,
) -> bool {
    let mut parent = fact.parent();
    let mut remaining = facts_by_id.len();
    while let Some(parent_id) = parent {
        if declarations.contains(&parent_id) {
            return true;
        }
        if remaining == 0 {
            return false;
        }
        remaining -= 1;
        parent = facts_by_id
            .get(&parent_id)
            .and_then(|candidate| candidate.parent());
    }
    false
}

fn declared_call_ids(
    facts: &[SyntaxFact],
    source: &[u8],
    facts_by_id: &BTreeMap<u64, &SyntaxFact>,
    call_names: &BTreeMap<u64, u64>,
    names: Option<&ecmascript::scheduling::SchedulingNames<'_>>,
) -> BTreeSet<u64> {
    let declared_names = facts
        .iter()
        .filter(|fact| is_definition_fact(fact))
        .filter(|fact| {
            definition_owner(fact, facts_by_id).is_none_or(|(_, kind)| kind != EntityKind::Import)
        })
        .filter_map(|fact| scheduled_definition_name(source, fact, names))
        .collect::<BTreeSet<_>>();
    facts
        .iter()
        .filter(|fact| is_call_fact(fact))
        .filter(|call| {
            names.is_none_or(|names| {
                names
                    .calls
                    .get(&call.local_id())
                    .is_some_and(|call| call.receiver.is_none())
            })
        })
        .filter_map(|call| {
            scheduled_call_name(source, call, call_names, facts_by_id, names)
                .filter(|name| declared_names.contains(name))
                .map(|_| call.local_id())
        })
        .collect()
}

fn definition_owner(
    definition: &SyntaxFact,
    facts_by_id: &BTreeMap<u64, &SyntaxFact>,
) -> Option<(u64, EntityKind)> {
    let mut parent = definition.parent();
    for _ in 0..facts_by_id.len() {
        let owner = facts_by_id.get(&parent?).copied()?;
        if let Some(kind) = structural_entity_kind(owner) {
            return Some((owner.local_id(), kind));
        }
        if owner.kind() == SyntaxFactKind::Declaration
            && owner.syntax_kind().as_str().starts_with("php.ordinary_")
        {
            return None;
        }
        parent = owner.parent();
    }
    None
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct CallSyntaxShape<'source> {
    owner: Option<u64>,
    name: &'source str,
    receiver: Option<&'source str>,
    arity: Option<usize>,
}

fn distinct_call_syntax_representatives<'fact>(
    facts: &'fact [SyntaxFact],
    source: &[u8],
    facts_by_id: &BTreeMap<u64, &SyntaxFact>,
    call_names: &BTreeMap<u64, u64>,
    selected: &BTreeSet<u64>,
    names: Option<&ecmascript::scheduling::SchedulingNames<'_>>,
) -> Vec<&'fact SyntaxFact> {
    let declaration_kinds = facts
        .iter()
        .filter_map(|fact| structural_entity_kind(fact).map(|kind| (fact.local_id(), kind)))
        .collect::<BTreeMap<_, _>>();
    let mut groups = BTreeMap::<CallSyntaxShape<'_>, (&SyntaxFact, bool)>::new();
    for call in facts.iter().filter(|fact| is_call_fact(fact)) {
        let Some(name) = scheduled_call_name(source, call, call_names, facts_by_id, names) else {
            continue;
        };
        let Some(text) = source_text(source, call.span()) else {
            continue;
        };
        let shape = CallSyntaxShape {
            owner: enclosing_callable_declaration(call, facts_by_id, &declaration_kinds),
            name,
            receiver: names.map_or_else(
                || call_receiver(text, name),
                |names| {
                    names
                        .calls
                        .get(&call.local_id())
                        .and_then(|call| call.receiver.as_deref())
                },
            ),
            arity: call_arity(text),
        };
        let represented = selected.contains(&call.local_id());
        groups
            .entry(shape)
            .and_modify(|(representative, already_selected)| {
                *already_selected |= represented;
                if structural_syntax_fact_order(call, representative).is_lt() {
                    *representative = call;
                }
            })
            .or_insert((call, represented));
    }
    let mut representatives = groups
        .into_values()
        .filter_map(|(call, represented)| (!represented).then_some(call))
        .collect::<Vec<_>>();
    representatives.sort_unstable_by(|left, right| structural_syntax_fact_order(left, right));
    representatives
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ImportedCallBinding {
    Named(String),
    Namespace { local: String, member: String },
    Wildcard(String),
}

#[derive(Debug)]
struct ImportedCallSyntaxFactGroup {
    import_id: u64,
    binding: ImportedCallBinding,
    call_ids: Vec<u64>,
    demand: usize,
}

fn imported_call_syntax_fact_groups(
    language: SemanticProjectLanguage,
    source: &[u8],
    facts_by_id: &BTreeMap<u64, &SyntaxFact>,
    call_names: &BTreeMap<u64, u64>,
    declared_calls: &BTreeSet<u64>,
    native_imports: &BTreeMap<u64, ecmascript::ParsedImport>,
    names: Option<&ecmascript::scheduling::SchedulingNames<'_>>,
) -> Vec<ImportedCallSyntaxFactGroup> {
    let calls = facts_by_id
        .values()
        .copied()
        .filter(|fact| is_call_fact(fact))
        .filter(|fact| !declared_calls.contains(&fact.local_id()))
        .filter_map(|call| {
            let name = scheduled_call_name(source, call, call_names, facts_by_id, names)?;
            let (name, receiver) = if language == SemanticProjectLanguage::Dart {
                dart::call_name(name)?
            } else {
                (
                    name,
                    names.map_or_else(
                        || {
                            source_text(source, call.span())
                                .and_then(|text| call_receiver(text, name))
                        },
                        |names| {
                            names
                                .calls
                                .get(&call.local_id())
                                .and_then(|call| call.receiver.as_deref())
                        },
                    ),
                )
            };
            Some((
                call.local_id(),
                name.to_owned(),
                receiver.map(str::to_owned),
            ))
        })
        .collect::<Vec<_>>();
    let declaration_kinds = facts_by_id
        .values()
        .copied()
        .filter_map(|fact| structural_entity_kind(fact).map(|kind| (fact.local_id(), kind)))
        .collect::<BTreeMap<_, _>>();
    let mut grouped_calls = BTreeMap::<(u64, ImportedCallBinding, Option<u64>), Vec<u64>>::new();
    for import in facts_by_id
        .values()
        .copied()
        .filter(|fact| fact.kind() == SyntaxFactKind::Import)
    {
        // Scheduling and resolution must share native binding evidence. A
        // missing native result is not permission to retry textual guessing.
        let legacy = if ecmascript::is_native_import(import) {
            Vec::new()
        } else {
            source_text(source, import.span())
                .map(|text| parse_import(language, text))
                .unwrap_or_default()
        };
        let bindings = native_imports
            .get(&import.local_id())
            .into_iter()
            .flat_map(ecmascript::ParsedImport::runtime_bindings)
            .chain(legacy.iter().flat_map(|(_, bindings)| bindings));
        for binding in bindings {
            for (call_id, call_name, receiver) in &calls {
                let binding = match binding {
                    ImportBinding::Named { local, .. }
                        if call_name == local && receiver.is_none() =>
                    {
                        ImportedCallBinding::Named(local.clone())
                    }
                    ImportBinding::Namespace { local }
                        if receiver.as_deref().is_some_and(|receiver| {
                            receiver == local
                                || (names.is_some()
                                    && receiver.split('.').next() == Some(local.as_str()))
                        }) =>
                    {
                        ImportedCallBinding::Namespace {
                            local: local.clone(),
                            member: match receiver
                                .as_deref()
                                .and_then(|receiver| receiver.strip_prefix(local))
                                .and_then(|tail| tail.strip_prefix('.'))
                            {
                                Some(tail) => format!("{tail}.{call_name}"),
                                None => call_name.clone(),
                            },
                        }
                    }
                    ImportBinding::Wildcard if receiver.is_none() => {
                        ImportedCallBinding::Wildcard(call_name.clone())
                    }
                    ImportBinding::Dart(namespace)
                        if namespace.admits(receiver.as_deref(), call_name) =>
                    {
                        ImportedCallBinding::Wildcard(call_name.clone())
                    }
                    ImportBinding::Named { .. }
                    | ImportBinding::Namespace { .. }
                    | ImportBinding::Wildcard
                    | ImportBinding::SideEffect
                    | ImportBinding::Dart(_) => continue,
                };
                let owner = facts_by_id.get(call_id).and_then(|call| {
                    enclosing_callable_declaration(call, facts_by_id, &declaration_kinds)
                });
                grouped_calls
                    .entry((import.local_id(), binding, owner))
                    .or_default()
                    .push(*call_id);
            }
        }
    }
    let mut groups_by_import = BTreeMap::<u64, Vec<ImportedCallSyntaxFactGroup>>::new();
    for ((import_id, binding, _), call_ids) in grouped_calls {
        let demand = call_ids.len();
        // Repeated sites in one callable produce the same semantic call edge.
        // Keep one deterministic site so the fixed project budget represents
        // more distinct caller-to-imported-callee relationships.
        let Some(call_id) = call_ids.into_iter().min_by(|left, right| {
            let left = facts_by_id
                .get(left)
                .expect("grouped imported call references a parsed fact");
            let right = facts_by_id
                .get(right)
                .expect("grouped imported call references a parsed fact");
            structural_syntax_fact_order(left, right)
        }) else {
            continue;
        };
        groups_by_import
            .entry(import_id)
            .or_default()
            .push(ImportedCallSyntaxFactGroup {
                import_id,
                binding,
                call_ids: vec![call_id],
                demand,
            });
    }
    let mut groups = groups_by_import
        .into_values()
        .map(|mut groups| {
            groups.sort_unstable_by(|left, right| {
                right
                    .demand
                    .cmp(&left.demand)
                    .then_with(|| left.binding.cmp(&right.binding))
                    .then_with(|| left.call_ids.cmp(&right.call_ids))
            });
            groups.into_iter()
        })
        .collect::<Vec<_>>();
    let mut interleaved = Vec::new();
    loop {
        let mut retained = false;
        for groups in &mut groups {
            if let Some(group) = groups.next() {
                interleaved.push(group);
                retained = true;
            }
        }
        if !retained {
            break;
        }
    }
    interleaved
}

fn imported_call_syntax_fact_group_ids(
    group: &ImportedCallSyntaxFactGroup,
    facts_by_id: &BTreeMap<u64, &SyntaxFact>,
    call_names: &BTreeMap<u64, u64>,
    names: Option<&ecmascript::scheduling::SchedulingNames<'_>>,
) -> BTreeSet<u64> {
    let facts = std::iter::once(group.import_id)
        .chain(group.call_ids.iter().copied())
        .filter_map(|local_id| facts_by_id.get(&local_id).copied())
        .flat_map(|fact| {
            let terminal = is_call_fact(fact)
                .then(|| call_names.get(&fact.local_id()))
                .flatten()
                .and_then(|name| facts_by_id.get(name))
                .copied();
            let path = names
                .and_then(|names| names.calls.get(&fact.local_id()))
                .and_then(|call| call.path_fact)
                .and_then(|id| facts_by_id.get(&id))
                .copied();
            std::iter::once(fact).chain(terminal).chain(path)
        });
    syntax_fact_group_ids(facts, facts_by_id)
}

fn select_call_syntax_fact_group(
    call: &SyntaxFact,
    call_names: &BTreeMap<u64, u64>,
    facts_by_id: &BTreeMap<u64, &SyntaxFact>,
    selected: &mut BTreeSet<u64>,
    remaining: &mut usize,
    names: Option<&ecmascript::scheduling::SchedulingNames<'_>>,
) {
    let group = call_syntax_fact_group_ids(call, call_names, facts_by_id, names);
    select_syntax_fact_ids(group, selected, remaining);
}

fn call_syntax_fact_group_ids(
    call: &SyntaxFact,
    call_names: &BTreeMap<u64, u64>,
    facts_by_id: &BTreeMap<u64, &SyntaxFact>,
    names: Option<&ecmascript::scheduling::SchedulingNames<'_>>,
) -> BTreeSet<u64> {
    // Member-path evidence belongs to the call's atomic syntax unit. Retaining
    // a terminal without its receiver loses the exact imported relationship.
    let terminal = call_names
        .get(&call.local_id())
        .and_then(|name| facts_by_id.get(name))
        .copied();
    let path = names
        .and_then(|names| names.calls.get(&call.local_id()))
        .and_then(|call| call.path_fact)
        .and_then(|id| facts_by_id.get(&id))
        .copied();
    syntax_fact_group_ids(
        std::iter::once(call).chain(terminal).chain(path),
        facts_by_id,
    )
}

fn scheduled_definition_name<'a>(
    source: &'a [u8],
    fact: &SyntaxFact,
    names: Option<&'a ecmascript::scheduling::SchedulingNames<'_>>,
) -> Option<&'a str> {
    names.map_or_else(
        || source_text(source, fact.span()),
        |names| {
            names
                .definitions
                .get(&fact.local_id())
                .map(|name| name.as_ref())
        },
    )
}

fn scheduled_call_name<'a>(
    source: &'a [u8],
    call: &SyntaxFact,
    call_names: &BTreeMap<u64, u64>,
    facts_by_id: &BTreeMap<u64, &SyntaxFact>,
    names: Option<&'a ecmascript::scheduling::SchedulingNames<'_>>,
) -> Option<&'a str> {
    names.map_or_else(
        || retained_call_name(source, call, call_names, facts_by_id),
        |names| {
            names
                .calls
                .get(&call.local_id())
                .map(|call| call.name.as_ref())
        },
    )
}

fn retained_call_name<'a>(
    source: &'a [u8],
    call: &SyntaxFact,
    terminal_call_names: &BTreeMap<u64, u64>,
    facts_by_id: &BTreeMap<u64, &SyntaxFact>,
) -> Option<&'a str> {
    terminal_call_names
        .get(&call.local_id())
        .and_then(|terminal| facts_by_id.get(terminal))
        .and_then(|terminal| source_text(source, terminal.span()))
        .or_else(|| {
            source_text(source, call.span())
                .and_then(|text| occurrence_name(text, true))
                .map(|parsed| parsed.name)
        })
}

fn mandatory_project_syntax_fact_ids(facts: &[SyntaxFact]) -> BTreeSet<u64> {
    let facts_by_id = facts
        .iter()
        .map(|fact| (fact.local_id(), fact))
        .collect::<BTreeMap<_, _>>();
    let has_doctest_scope = facts.iter().any(|fact| {
        fact.kind() == SyntaxFactKind::Declaration
            && fact.syntax_kind().as_str() == "python.doctest_namespace.declaration"
    });
    let has_class_base = facts.iter().any(is_python_class_base);
    let mut selected = BTreeSet::new();
    for fact in facts.iter().filter(|fact| {
        structural_entity_kind(fact).is_some()
            || is_definition_fact(fact)
            || is_symbol_signature_fact(fact)
            || is_ecmascript_callable_metadata(fact)
            || (has_doctest_scope
                && fact.kind() == SyntaxFactKind::Signature
                && matches!(
                    fact.syntax_kind().as_str(),
                    "python.doctest_body.scope_type"
                        | "python.function_body.scope_type"
                        | "python.class_body.scope_type"
                ))
            || (has_class_base
                && fact.kind() == SyntaxFactKind::Signature
                && fact.syntax_kind().as_str() == "python.class_body.scope_type")
            || TypeScriptHeritageBase::from_fact(fact).is_some()
            || is_python_class_base(fact)
            || is_python_class_base_import(fact)
            || is_python_plain_class(fact)
            || rootlight_adapter_sdk::is_typescript_signature_parameter_metadata(fact)
            || is_typescript_parameter_field_owner_metadata(fact)
            || ecmascript::source_shapes::is_metadata(fact)
            || ecmascript::computed_keys::is_reference(fact.syntax_kind().as_str())
            || formal_binding_context_metadata(fact).is_some()
            || is_ocaml_written_binding_metadata(fact)
            || go::mandatory(fact)
            || php::mandatory(fact)
            || matches!(
                fact.syntax_kind().as_str(),
                "python.local_read.reference" | "python.local_value_read.reference"
            )
            || (fact.kind() == SyntaxFactKind::Signature
                && matches!(
                    fact.syntax_kind().as_str(),
                    "glsl.formal_target.signature"
                        | "glsl.call_target.signature"
                        | "scss.mixin_target.signature"
                        | "scss.parameter_list_unavailable.signature"
                        | "prolog.goal_context.signature"
                        | "prolog.goal_target.signature"
                ))
            || structural_signature_is_preprocessor_context(fact)
            || ecmascript::is_export_metadata(fact)
            || ecmascript::lexical::is_binding_metadata(fact)
            || rust_binding_metadata_fact(fact)
            || fact.syntax_kind().as_str() == "rust.pattern_binding_unavailable.reference"
            || is_identity_capture_fact(fact)
    }) {
        select_mandatory_syntax_fact_group([fact], &facts_by_id, &mut selected);
    }
    selected
}

fn is_identity_capture_fact(fact: &SyntaxFact) -> bool {
    matches!(
        fact.syntax_kind().as_str(),
        "rust.impl_trait.scope_trait"
            | "rust.impl_type.scope_type"
            | "rust.test_attribute.test_attribute"
            | "java.test_attribute.test_attribute"
            | "cpp.test_attribute.test_attribute"
            | "typescript.computed_method_body.signature"
            | "typescript.computed_method_evaluation.signature"
            | PARAMETER_PROPERTY_SIGNATURE
            | STATIC_CLASS_FIELD_SIGNATURE
            | PYTHON_FORMAL_WRITE
            | "python.class_method_target.signature"
            | "python.from_import_target.signature"
            | "python.module_member_import_target.signature"
            | "python.written_module_export.signature"
    ) || rootlight_adapter_sdk::is_python_scope_target_marker(fact)
        || rootlight_adapter_sdk::python_scope_binding_role(fact.syntax_kind().as_str()).is_some()
}

fn rust_binding_name_fact(fact: &SyntaxFact) -> bool {
    matches!(
        fact.syntax_kind().as_str(),
        "rust.local_variable.declaration"
            | "rust.local_variable.definition"
            | "rust.parameter.declaration"
            | "rust.parameter.definition"
            | "rust.pattern_binding_unavailable.reference"
            | "rust.identifier.definition"
            | "rust.direct_call.call"
    )
}

fn rust_binding_metadata_fact(fact: &SyntaxFact) -> bool {
    matches!(
        fact.syntax_kind().as_str(),
        "rust.let.signature"
            | "rust.body.signature"
            | "rust.unavailable_pattern_environment.signature"
            | "rust.macro_bindings_unavailable.signature"
            | "rust.pattern_macro_bindings_unavailable.signature"
            | "rust.pattern_bindings_unavailable.signature"
            | "rust.proof_context.signature"
            | "rust.attribute.signature"
            | "rust.namespace_barrier.signature"
    )
}

fn rust_binding_gaps(fact: &SyntaxFact) -> &'static [(FactDomain, &'static str)] {
    match fact.syntax_kind().as_str() {
        "rust.macro_bindings_unavailable.signature"
        | "rust.pattern_macro_bindings_unavailable.signature" => &[(
            FactDomain::Entities,
            "rust-macro-expansion-bindings-unavailable",
        )],
        "rust.pattern_bindings_unavailable.signature"
        | "rust.unavailable_pattern_environment.signature" => &[
            (
                FactDomain::Entities,
                "rust-pattern-binding-namespace-unavailable",
            ),
            (
                FactDomain::Relations,
                "rust-pattern-binding-namespace-unavailable",
            ),
        ],
        "rust.pattern_binding_unavailable.reference" => &[(
            FactDomain::Relations,
            "rust-pattern-binding-namespace-unavailable",
        )],
        _ => &[],
    }
}

fn select_mandatory_syntax_fact_group<'fact>(
    facts: impl IntoIterator<Item = &'fact SyntaxFact>,
    facts_by_id: &BTreeMap<u64, &'fact SyntaxFact>,
    selected: &mut BTreeSet<u64>,
) {
    for fact in facts {
        let mut current = Some(fact);
        let mut traversed = 0_usize;
        while let Some(candidate) = current {
            if traversed >= facts_by_id.len() || !selected.insert(candidate.local_id()) {
                break;
            }
            traversed += 1;
            current = candidate
                .parent()
                .and_then(|parent| facts_by_id.get(&parent).copied());
        }
    }
}

fn select_syntax_fact_group<'fact>(
    facts: impl IntoIterator<Item = &'fact SyntaxFact>,
    facts_by_id: &BTreeMap<u64, &'fact SyntaxFact>,
    selected: &mut BTreeSet<u64>,
    remaining: &mut usize,
) {
    let required = syntax_fact_group_ids(facts, facts_by_id);
    select_syntax_fact_ids(required, selected, remaining);
}

fn select_syntax_fact_ids(
    required: BTreeSet<u64>,
    selected: &mut BTreeSet<u64>,
    remaining: &mut usize,
) {
    let additional = required
        .iter()
        .filter(|local_id| !selected.contains(local_id))
        .count();
    if additional > *remaining {
        return;
    }
    selected.extend(required);
    *remaining -= additional;
}

fn syntax_fact_group_ids<'fact>(
    facts: impl IntoIterator<Item = &'fact SyntaxFact>,
    facts_by_id: &BTreeMap<u64, &'fact SyntaxFact>,
) -> BTreeSet<u64> {
    let mut required = BTreeSet::new();
    for fact in facts {
        let mut current = Some(fact);
        let mut traversed = 0_usize;
        while let Some(candidate) = current {
            if traversed >= facts_by_id.len() || !required.insert(candidate.local_id()) {
                break;
            }
            traversed += 1;
            current = candidate
                .parent()
                .and_then(|parent| facts_by_id.get(&parent).copied());
        }
    }
    required
}

impl ProjectLanguageAnalyzer for SemanticProjectAnalyzer {
    fn descriptor(&self) -> &ProducerDescriptor {
        &self.descriptor
    }

    fn analyze_project(
        &self,
        request: &ProjectAnalysisRequest<'_>,
        sink: &mut dyn IrBatchSink,
        cancellation: &Cancellation,
    ) -> Result<ProjectAnalysisReport, AdapterError> {
        cancellation.check()?;
        let facts = self.analyze(request, cancellation)?;
        emit_records(facts.records, request.limits().ir(), sink, cancellation)?;
        cancellation.check()?;
        let usage = sink.staged_usage();
        let coverage = CoverageReport::new(
            STRUCTURAL_TIER,
            facts.status,
            request.total_source_bytes(),
            facts.covered_source_bytes,
            facts.skipped_regions,
            facts.domain_coverage,
        )?;
        let work = WorkReport::new(
            coverage,
            ResourceUsage::new(
                request.total_source_bytes(),
                usage.records(),
                facts.syntax_nodes,
                facts.max_syntax_depth,
                None,
                usage,
            ),
            StreamEnd::new(sink.next_sequence(), usage),
        )?;
        Ok(ProjectAnalysisReport::new(
            work,
            request.analysis_unit().clone(),
            request.build_target().clone(),
            request.build_context(),
            request.requested_tier(),
        ))
    }
}

/// Invalid immutable configuration for [`SemanticProjectAnalyzer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SemanticProjectAnalyzerConfigError {
    /// A built-in language identity violated the SDK label contract.
    #[error("semantic project language identity is invalid")]
    InvalidLanguage,
    /// The parser does not advertise the selected language.
    #[error("parser does not support the selected semantic project language")]
    UnsupportedLanguage,
    /// Whole-project structural analysis requires UTF-8 parser input.
    #[error("parser must support UTF-8 project input")]
    Utf8Required,
    /// Partial malformed-file output requires parser recovery support.
    #[error("parser must support malformed-source recovery")]
    ErrorRecoveryRequired,
    /// Bounded project analysis requires cooperative parser checkpoints.
    #[error("parser must support cancellation checkpoints")]
    CancellationRequired,
}

struct ParsedInput<'request, 'source> {
    input: &'request ProjectSourceInput<'source>,
    facts: Vec<SyntaxFact>,
    native_imports: BTreeMap<u64, ecmascript::ParsedImport>,
    diagnostics: Vec<AdapterDiagnostic>,
    parse_status: CoverageStatus,
    syntax_nodes: usize,
    max_syntax_depth: usize,
}

#[derive(Debug, Clone)]
struct SemanticEntity {
    symbol: SymbolId,
    name: String,
    kind: EntityKind,
    visibility: EntityVisibility,
    declaring_type: Option<String>,
    arity: Option<usize>,
    is_test: bool,
    file: FileId,
    span: SourceSpan,
    source: SourceRef,
}

type ProjectDefinitionIndex = BTreeMap<String, Vec<SemanticEntity>>;
type ProjectImportTargetIndex = BTreeMap<(FileId, String), Vec<FileId>>;

// Written declaration identity is separate from callable Signature evidence.
enum TypeScriptDeclarationIdentity {
    Legacy,
    Written(Vec<u8>),
    Unavailable,
}

struct TypeScriptIdentityFacts<'a> {
    declaration: &'a SyntaxFact,
    definition: Option<&'a SyntaxFact>,
    formals: Option<&'a SyntaxFact>,
    class: Option<&'a SyntaxFact>,
    full_source: SourceSpan,
}

fn typescript_signature_owner_matches(
    language: SemanticProjectLanguage,
    signature: &SyntaxFact,
    facts: &BTreeMap<u64, &SyntaxFact>,
) -> bool {
    if language != SemanticProjectLanguage::TypeScript
        || signature.kind() != SyntaxFactKind::Signature
        || signature.syntax_kind().as_str() != "typescript.parameters.signature"
    {
        return true;
    }
    signature
        .parent()
        .and_then(|parent| facts.get(&parent))
        .is_some_and(|owner| {
            !(owner.kind() == SyntaxFactKind::Scope
                && owner.syntax_kind().as_str() == "typescript.lambda.scope")
        })
}

fn typescript_identity_formals<'a>(
    owner: u64,
    captures: &[&'a SyntaxFact],
    cancellation: &Cancellation,
) -> Result<Option<&'a SyntaxFact>, AdapterError> {
    let mut selected: Option<&SyntaxFact> = None;
    for (index, formal) in captures.iter().enumerate() {
        check_periodically(index, cancellation)?;
        if formal.kind() != SyntaxFactKind::Signature
            || formal.syntax_kind().as_str() != "typescript.parameters.signature"
            || formal.parent() != Some(owner)
        {
            continue;
        }
        if selected.is_some_and(|previous| previous.local_id() != formal.local_id()) {
            return Ok(None);
        }
        selected = Some(formal);
    }
    Ok(selected)
}

fn typescript_declaration_identity<'facts, 'source>(
    facts: TypeScriptIdentityFacts<'facts>,
    lookup: impl Fn(u64) -> Option<&'facts SyntaxFact>,
    text_for: impl Fn(SourceSpan) -> Option<&'source str>,
    canonical_formals: &str,
    maximum_bytes: usize,
    cancellation: &Cancellation,
) -> Result<TypeScriptDeclarationIdentity, AdapterError> {
    let declaration = facts.declaration;
    let overload =
        declaration.syntax_kind().as_str() == "typescript.function_signature.declaration";
    let class_method = declaration.syntax_kind().as_str() == "typescript.method.declaration"
        && facts.class.is_some();
    if !overload && !class_method {
        return Ok(TypeScriptDeclarationIdentity::Legacy);
    }
    cancellation.check()?;
    if class_method {
        let Some(definition) = facts.definition else {
            return Ok(TypeScriptDeclarationIdentity::Legacy);
        };
        // Instance roles retain their legacy identity even when optional owner
        // evidence is malformed; only an authored static prefix enters this path.
        if definition.span().start_byte() == declaration.span().start_byte() {
            return Ok(TypeScriptDeclarationIdentity::Legacy);
        }
        let Some(text) = text_for(declaration.span()) else {
            return Ok(TypeScriptDeclarationIdentity::Unavailable);
        };
        let Some(tail) = text.strip_prefix("static") else {
            return Ok(TypeScriptDeclarationIdentity::Legacy);
        };
        if !tail.starts_with(char::is_whitespace)
            && !tail.starts_with('\u{feff}')
            && !tail.starts_with("/*")
            && !tail.starts_with("//")
        {
            return Ok(TypeScriptDeclarationIdentity::Legacy);
        }
    }
    let (Some(definition), Some(formals)) = (facts.definition, facts.formals) else {
        return Ok(TypeScriptDeclarationIdentity::Unavailable);
    };
    let valid_name = if overload {
        definition.syntax_kind().as_str() == "typescript.identifier.definition"
    } else {
        matches!(
            definition.syntax_kind().as_str(),
            "typescript.property_identifier.definition" | "typescript.identifier.definition"
        )
    };
    if declaration.kind() != SyntaxFactKind::Declaration
        || definition.kind() != SyntaxFactKind::Occurrence
        || !valid_name
        || definition.parent() != Some(declaration.local_id())
        || formals.kind() != SyntaxFactKind::Signature
        || formals.syntax_kind().as_str() != "typescript.parameters.signature"
        || formals.parent() != Some(declaration.local_id())
        || !contains_span(facts.full_source, declaration.span())
        || !contains_span(declaration.span(), definition.span())
        || !contains_span(declaration.span(), formals.span())
        || definition.span().start_byte() >= definition.span().end_byte()
        || definition.span().end_byte() > formals.span().start_byte()
        || formals.span().start_byte() >= formals.span().end_byte()
    {
        return Ok(TypeScriptDeclarationIdentity::Unavailable);
    }
    let prefix_span = SourceSpan::new(
        declaration.span().file(),
        declaration.span().start_byte(),
        definition.span().start_byte(),
    )
    .map_err(|_| provider_failure("typescript-declaration-identity-span"))?;
    let Some(prefix) = text_for(prefix_span) else {
        return Ok(TypeScriptDeclarationIdentity::Unavailable);
    };
    if overload
        && rootlight_adapter_sdk::typescript_function_signature_prefix(
            prefix,
            maximum_bytes,
            cancellation,
        )? != Some(true)
    {
        return Ok(TypeScriptDeclarationIdentity::Unavailable);
    }
    if class_method {
        match rootlight_adapter_sdk::typescript_static_method_prefix(
            prefix,
            maximum_bytes,
            cancellation,
        )? {
            Some(false) => return Ok(TypeScriptDeclarationIdentity::Legacy),
            None => return Ok(TypeScriptDeclarationIdentity::Unavailable),
            Some(true) => {}
        }
    }
    let Some(scope) = declaration.parent().and_then(&lookup) else {
        return Ok(TypeScriptDeclarationIdentity::Unavailable);
    };
    if scope.kind() != SyntaxFactKind::Scope
        || scope.span() != declaration.span()
        || scope.depth() >= declaration.depth()
        || scope.syntax_kind().as_str()
            != if overload {
                "typescript.function_signature.scope"
            } else {
                "typescript.method.scope"
            }
    {
        return Ok(TypeScriptDeclarationIdentity::Unavailable);
    }
    let mut child = declaration;
    let mut ancestor = scope;
    let mut class_seen = !class_method;
    let mut rooted = false;
    for _ in 0..=declaration.depth() {
        cancellation.check()?;
        if ancestor.depth() >= child.depth()
            || !contains_span(facts.full_source, ancestor.span())
            || !contains_span(ancestor.span(), child.span())
        {
            break;
        }
        if ancestor.kind() == SyntaxFactKind::Module {
            rooted = ancestor.span() == facts.full_source
                && ancestor.parent().and_then(&lookup).is_some_and(|root| {
                    root.kind() == SyntaxFactKind::Root
                        && root.span() == facts.full_source
                        && root.depth() < ancestor.depth()
                        && root.parent().is_none()
                });
            break;
        }
        if !class_seen && ancestor.local_id() != scope.local_id() {
            let class = facts.class;
            if class.is_some_and(|class| class.local_id() == ancestor.local_id()) {
                class_seen = ancestor.kind() == SyntaxFactKind::Declaration
                    && matches!(
                        ancestor.syntax_kind().as_str(),
                        "typescript.class.declaration" | "typescript.class_expression.declaration"
                    );
                if !class_seen {
                    break;
                }
            } else if !class.is_some_and(|class| {
                ancestor.kind() == SyntaxFactKind::Scope
                    && ancestor.span() == class.span()
                    && matches!(
                        ancestor.syntax_kind().as_str(),
                        "typescript.class.scope" | "typescript.class_expression.scope"
                    )
            }) {
                break;
            }
        }
        if !matches!(
            ancestor.kind(),
            SyntaxFactKind::Scope | SyntaxFactKind::Declaration
        ) {
            break;
        }
        let Some(parent) = ancestor.parent().and_then(&lookup) else {
            break;
        };
        child = ancestor;
        ancestor = parent;
    }
    if !rooted || !class_seen {
        return Ok(TypeScriptDeclarationIdentity::Unavailable);
    }
    let bytes = if overload {
        let generic_span = SourceSpan::new(
            declaration.span().file(),
            definition.span().end_byte(),
            formals.span().start_byte(),
        )
        .map_err(|_| provider_failure("typescript-declaration-identity-span"))?;
        let return_span = SourceSpan::new(
            declaration.span().file(),
            formals.span().end_byte(),
            declaration.span().end_byte(),
        )
        .map_err(|_| provider_failure("typescript-declaration-identity-span"))?;
        let (Some(generics), Some(parameters), Some(returns)) = (
            text_for(generic_span),
            text_for(formals.span()),
            text_for(return_span),
        ) else {
            return Ok(TypeScriptDeclarationIdentity::Unavailable);
        };
        rootlight_adapter_sdk::typescript_overload_discriminator(
            generics,
            parameters,
            returns,
            maximum_bytes,
            cancellation,
        )?
    } else {
        rootlight_adapter_sdk::typescript_static_method_discriminator(
            prefix,
            canonical_formals,
            maximum_bytes,
            cancellation,
        )?
    };
    Ok(bytes.map_or(
        TypeScriptDeclarationIdentity::Unavailable,
        TypeScriptDeclarationIdentity::Written,
    ))
}

#[derive(Debug, Clone)]
struct DeclarationDraft {
    local_id: u64,
    file: FileId,
    span: SourceSpan,
    name: String,
    header: String,
    typescript_bases: Vec<TypeScriptHeritageBase>,
    python_bases: Vec<SourceSpan>,
    python_plain_class: bool,
    signature: String,
    identity_discriminator: Option<Vec<u8>>,
    kind: EntityKind,
    visibility: EntityVisibility,
    parent_declaration: Option<u64>,
    formal_owner: Option<(SymbolId, String)>,
    scope_identity: Option<[u8; 32]>,
    jsx_written_site: bool,
    declaring_type: Option<String>,
    arity: Option<usize>,
    is_test: bool,
    synthetic: bool,
    computed_method: Option<ComputedMethodDraft>,
    quoted_interface_name: Option<SourceSpan>,
    rust_local: bool,
    python_local: bool,
    typescript_class_member: bool,
    named_type_method_definition: Option<SourceSpan>,
    typescript_ambient_function: bool,
    typescript_type_alias_field: bool,
    typescript_function_type_return_field: bool,
    typescript_interface_field: bool,
    typescript_class_field: bool,
    typescript_alias_field: bool,
    typescript_variable_field: bool,
    typescript_function_return_field: bool,
    typescript_parameter_field: bool,
    typescript_lexical_type_alias: bool,
    typescript_class_expression: bool,
    source: SourceRef,
}

#[derive(Debug, Clone, Copy)]
struct TypeScriptHeritageBase {
    predicate: RelationPredicate,
    role: OccurrenceRole,
    span: SourceSpan,
}

fn is_python_class_base(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && fact.syntax_kind().as_str() == "python.class_base.signature"
}

fn is_python_class_base_import(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && fact.syntax_kind().as_str() == "python.class_base_import_target.signature"
}

fn python_import_anchor<'src>(
    site: SourceSpan,
    marker: Option<SourceSpan>,
    text: &impl Fn(SourceSpan) -> Option<&'src str>,
) -> Option<SourceSpan> {
    let marker = marker?;
    let start = marker.start_byte();
    let end = start.checked_add(site.end_byte().checked_sub(site.start_byte())?)?;
    let binder = SourceSpan::new(site.file(), start, end).ok()?;
    (marker.file() == site.file() && end <= site.start_byte() && text(binder)? == text(site)?)
        .then_some(binder)
}

fn is_python_plain_class(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && fact.syntax_kind().as_str() == "python.plain_class.signature"
}

impl TypeScriptHeritageBase {
    fn from_fact(fact: &SyntaxFact) -> Option<Self> {
        if fact.kind() != SyntaxFactKind::Signature {
            return None;
        }
        let (predicate, role) = match fact.syntax_kind().as_str() {
            "typescript.heritage_value_base.signature" => {
                (RelationPredicate::Extends, OccurrenceRole::Reference)
            }
            "typescript.heritage_type_base.signature" => {
                (RelationPredicate::Extends, OccurrenceRole::TypeUse)
            }
            "typescript.heritage_implemented_type.signature" => {
                (RelationPredicate::Implements, OccurrenceRole::TypeUse)
            }
            _ => return None,
        };
        Some(Self {
            predicate,
            role,
            span: fact.span(),
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct ComputedMethodDraft {
    name: SourceSpan,
    parameters: SourceSpan,
}

struct QuotedInterfaceDefinition {
    local_id: u64,
    owner: u64,
    name: String,
    declaration: SourceRef,
}

const COMPUTED_METHOD_DECLARATION: &str = "typescript.computed_source_method.declaration";
const COMPUTED_METHOD_DEFINITION: &str = "typescript.computed_source_method.definition";
const QUOTED_INTERFACE_DEFINITION: &str = "typescript.interface_property.string.definition";
const PYTHON_FORMAL_REFERENCE: &str = "python.parameter_body.reference";
const PYTHON_FORMAL_WRITE: &str = "python.parameter_assignment_write.reference";
const PYTHON_WRITTEN_NAME_LOAD: &str = "python.written_name_load.reference";
const PYTHON_AUGMENTED_TARGET_LOAD: &str = "python.augmented_target_load.reference";
/// A grammar-selected Python import binding or written alias.
pub const PYTHON_IMPORT_BINDING: &str = "python.import_binding.reference";
/// A Python directive retained at the exact span parsed by the project producer.
pub const PYTHON_IMPORT_STATEMENT: &str = "python.project_import_statement.import";
const PARAMETER_PROPERTY_SIGNATURE: &str = "typescript.parameter_property_field.signature";
const PARAMETER_PROPERTY_DECLARATION: &str = "typescript.parameter_property_field.declaration";
const PARAMETER_PROPERTY_DEFINITION: &str = "typescript.parameter_property_field.definition";
const STATIC_CLASS_FIELD_SIGNATURE: &str = "typescript.static_class_field.signature";

#[derive(Default)]
struct RustImplCaptures<'fact> {
    self_type: Option<&'fact SyntaxFact>,
    trait_type: Option<&'fact SyntaxFact>,
    invalid: bool,
}

impl<'fact> RustImplCaptures<'fact> {
    fn insert_self_type(&mut self, fact: &'fact SyntaxFact) {
        self.invalid |= self.self_type.replace(fact).is_some();
    }

    fn insert_trait_type(&mut self, fact: &'fact SyntaxFact) {
        self.invalid |= self.trait_type.replace(fact).is_some();
    }
}

#[derive(Debug, Clone)]
struct ImportDraft {
    file: FileId,
    span: SourceSpan,
    source: SourceRef,
    module: String,
    bindings: Vec<ImportBinding>,
    type_only: BTreeSet<String>,
}

struct DynamicImportDraft {
    source: SourceRef,
    module: String,
    spelling_hash: ContentHash,
    syntax_kind: String,
}

impl ImportDraft {
    fn admits(&self, occurrence: &OccurrenceDraft) -> bool {
        if ecmascript::references::is_member_name(&occurrence.syntax_kind)
            && occurrence.qualifier.is_none()
        {
            return true;
        }
        !self
            .type_only
            .contains(occurrence.qualifier.as_deref().unwrap_or(&occurrence.name))
            || matches!(
                occurrence.role,
                OccurrenceRole::TypeUse | OccurrenceRole::ImportUse | OccurrenceRole::Definition
            )
            || matches!(
                occurrence.syntax_kind.as_str(),
                "typescript.type_query_value.reference" | "typescript.export_local.reference"
            )
            || ecmascript::references::is_type_position(occurrence)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ImportBinding {
    Named { local: String, imported: String },
    Namespace { local: String },
    Wildcard,
    SideEffect,
    Dart(dart::ImportNamespace),
}

#[derive(Debug, Clone)]
struct OccurrenceDraft {
    file: FileId,
    name: String,
    spelling_hash: ContentHash,
    qualifier: Option<String>,
    call_text: Option<String>,
    arity: Option<usize>,
    syntax_kind: String,
    role: OccurrenceRole,
    enclosing_declaration: Option<u64>,
    enclosing: Option<SymbolId>,
    source: SourceRef,
}

#[derive(Debug, Clone)]
struct PythonLocalTarget {
    declaration: u64,
    source: SourceRef,
    owner: SourceRef,
    repeated_assignment: bool,
}

type PythonScopedTargets = BTreeMap<(FileId, u64), BTreeMap<String, Option<PythonLocalTarget>>>;

impl PythonLocalTarget {
    fn admits(&self, occurrence: &OccurrenceDraft) -> bool {
        let current = &occurrence.source;
        let same_frame = |source: &SourceRef| {
            source.repository() == current.repository()
                && source.generation() == current.generation()
                && source.content_hash() == current.content_hash()
                && source.span().file() == current.span().file()
        };
        (occurrence.role == OccurrenceRole::Reference
            || (occurrence.role == OccurrenceRole::Read
                && occurrence.syntax_kind == "python.local_value_read.reference")
            || (occurrence.role == OccurrenceRole::Write
                && occurrence.syntax_kind == PYTHON_FORMAL_WRITE))
            && occurrence.qualifier.is_none()
            && occurrence.spelling_hash == content_hash(occurrence.name.as_bytes())
            && same_frame(&self.source)
            && same_frame(&self.owner)
            && self.owner.span().start_byte() <= self.source.span().start_byte()
            && self.source.span().end_byte() <= self.owner.span().end_byte()
            && self.owner.span().start_byte() <= current.span().start_byte()
            && current.span().end_byte() <= self.owner.span().end_byte()
            && (self.repeated_assignment
                || self.source.span().end_byte() <= current.span().start_byte())
    }
}

#[derive(Debug, Clone, Copy)]
struct RustDirectCallDraft {
    declaration: u64,
    definition: SourceSpan,
    canonical_name: ContentHash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolutionKind {
    Binding,
    DynamicDispatch,
}

#[derive(Debug, Clone)]
struct ResolutionCandidates {
    symbols: Vec<SymbolId>,
    kind: ResolutionKind,
}

fn dynamic_dispatch_candidates(
    occurrence: &OccurrenceDraft,
    definitions: &BTreeMap<String, Vec<SemanticEntity>>,
) -> ResolutionCandidates {
    let symbols = definitions
        .get(&occurrence.name)
        .into_iter()
        .flatten()
        .filter(|entity| entity.kind == EntityKind::Method)
        .map(|entity| entity.symbol)
        .collect::<BTreeSet<_>>();
    ResolutionCandidates {
        symbols: symbols.into_iter().collect(),
        kind: ResolutionKind::DynamicDispatch,
    }
}

#[derive(Debug, Clone)]
struct BoundedResolutionCandidates {
    symbols: Vec<SymbolId>,
    total_count: u64,
    completeness: CoverageStatus,
    kind: ResolutionKind,
}

#[derive(Debug, Clone)]
struct FileBuildState {
    file: FileId,
    provenance: FactId,
    path: String,
    status: CoverageStatus,
    skipped_regions: usize,
    skipped_bytes: usize,
    domain_counts: BTreeMap<FactDomain, usize>,
}

impl FileBuildState {
    fn increment(&mut self, domain: FactDomain) -> Result<(), AdapterError> {
        let count = self.domain_counts.entry(domain).or_default();
        *count = count
            .checked_add(1)
            .ok_or_else(|| provider_failure("project-accounting"))?;
        Ok(())
    }
}

struct ProjectFacts {
    records: Vec<IrRecord>,
    status: CoverageStatus,
    covered_source_bytes: usize,
    skipped_regions: usize,
    domain_coverage: Vec<DomainCoverage>,
    syntax_nodes: usize,
    max_syntax_depth: usize,
}

struct ProjectFactsBuilder<'analyzer, 'request, 'source> {
    analyzer: &'analyzer SemanticProjectAnalyzer,
    request: &'request ProjectAnalysisRequest<'source>,
    parsed: Vec<ParsedInput<'request, 'source>>,
    cancellation: &'analyzer Cancellation,
    records: Vec<IrRecord>,
    budget: budget::ProjectBudget,
    states: BTreeMap<FileId, FileBuildState>,
    entities: Vec<SemanticEntity>,
    declarations: Vec<DeclarationDraft>,
    imports: Vec<ImportDraft>,
    dynamic_imports: Vec<DynamicImportDraft>,
    imports_by_file: BTreeMap<FileId, Vec<usize>>,
    import_reference_names: BTreeMap<SourceSpan, (usize, String)>,
    exports: BTreeMap<FileId, BTreeMap<String, Vec<ecmascript::exports::ExportTarget>>>,
    export_reference_names: BTreeMap<SourceSpan, String>,
    namespace_occurrence_targets: BTreeMap<SourceSpan, Vec<ecmascript::exports::ExportTarget>>,
    typescript_enum_member_uses: BTreeSet<SourceSpan>,
    typescript_imported_function_uses: BTreeMap<(SourceSpan, OccurrenceRole), Vec<SymbolId>>,
    ecmascript_receiver_calls: BTreeSet<SourceSpan>,
    typescript_callback_owners: BTreeMap<SourceSpan, SymbolId>,
    ecmascript_bindings: ecmascript::lexical::LocalBindings,
    ecmascript_lexical_effects: BTreeMap<SourceSpan, Vec<(OccurrenceRole, SourceRef)>>,
    typescript_computed_keys: BTreeMap<SourceSpan, Option<SymbolId>>,
    quoted_interface_definitions: BTreeMap<SourceSpan, QuotedInterfaceDefinition>,
    named_method_owners: BTreeMap<(SourceSpan, SymbolId), SymbolId>,
    rust_bindings: BTreeMap<(SourceSpan, OccurrenceRole), Option<u64>>,
    rust_direct_calls: BTreeMap<SourceSpan, RustDirectCallDraft>,
    rust_module_calls: BTreeMap<SourceSpan, rust_modules::CallProof>,
    rust_trait_calls: BTreeMap<SourceSpan, rust_modules::TraitCallProof>,
    rust_definition_owners: BTreeMap<SourceSpan, rust_inherent_owners::DefinitionOwner>,
    go_bindings: BTreeMap<SourceSpan, go::Proof>,
    php_bindings: BTreeMap<SourceSpan, php::Proof>,
    rust_local_symbols: BTreeSet<SymbolId>,
    python_local_symbols: BTreeSet<SymbolId>,
    python_module_callables: BTreeSet<SymbolId>,
    typescript_owner_bound_symbols: BTreeSet<SymbolId>,
    python_local_targets: PythonScopedTargets,
    python_formal_targets: PythonScopedTargets,
    python_scope_targets: BTreeMap<(SourceSpan, OccurrenceRole), u64>,
    python_class_base_imports: BTreeMap<SourceSpan, SourceSpan>,
    python_from_call_imports: BTreeMap<SourceSpan, SourceSpan>,
    python_union_imports: BTreeMap<(FileId, u64), Option<SourceSpan>>,
    python_module_member_imports: BTreeMap<SourceSpan, SourceSpan>,
    python_method_owners: BTreeMap<SymbolId, SymbolId>,
    python_module_export_spans: BTreeSet<SourceSpan>,
    python_plain_classes: BTreeSet<SymbolId>,
    occurrences: Vec<OccurrenceDraft>,
    module_by_file: BTreeMap<FileId, SymbolId>,
    path_by_file: BTreeMap<FileId, String>,
    package_by_file: BTreeMap<FileId, String>,
    symbol_by_declaration: BTreeMap<(FileId, u64), SymbolId>,
    module_resolution: ModuleResolution,
}

impl<'analyzer, 'request, 'source> ProjectFactsBuilder<'analyzer, 'request, 'source> {
    fn push_record(&mut self, record: IrRecord) -> Result<(), AdapterError> {
        let record = self.budget.admit_record(
            record,
            self.request.inputs()[0].source().source_ref(),
            self.request.limits(),
            self.cancellation,
        )?;
        self.records
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        self.records.push(record);
        Ok(())
    }

    fn refresh_record_budget(&mut self) -> Result<(), AdapterError> {
        self.budget
            .expand(self.records.len(), self.request.limits(), self.cancellation)?;
        let mut budget = budget::ProjectBudget::default();
        for record in &self.records {
            budget.admit_record(
                record.clone(),
                self.request.inputs()[0].source().source_ref(),
                self.request.limits(),
                self.cancellation,
            )?;
        }
        self.budget.replace_output_usage(budget);
        Ok(())
    }

    fn push_import(&mut self, import: ImportDraft) -> Result<(), AdapterError> {
        self.budget.expand(
            import
                .bindings
                .len()
                .checked_add(1)
                .ok_or(SinkError::AccountingOverflow)?,
            self.request.limits(),
            self.cancellation,
        )?;
        self.imports_by_file
            .entry(import.file)
            .or_default()
            .push(self.imports.len());
        self.imports.push(import);
        Ok(())
    }

    fn new(
        analyzer: &'analyzer SemanticProjectAnalyzer,
        request: &'request ProjectAnalysisRequest<'source>,
        parsed: Vec<ParsedInput<'request, 'source>>,
        cancellation: &'analyzer Cancellation,
    ) -> Self {
        Self {
            analyzer,
            request,
            parsed,
            cancellation,
            records: Vec::new(),
            budget: budget::ProjectBudget::default(),
            states: BTreeMap::new(),
            entities: Vec::new(),
            declarations: Vec::new(),
            imports: Vec::new(),
            dynamic_imports: Vec::new(),
            imports_by_file: BTreeMap::new(),
            import_reference_names: BTreeMap::new(),
            exports: BTreeMap::new(),
            export_reference_names: BTreeMap::new(),
            namespace_occurrence_targets: BTreeMap::new(),
            typescript_enum_member_uses: BTreeSet::new(),
            typescript_imported_function_uses: BTreeMap::new(),
            ecmascript_receiver_calls: BTreeSet::new(),
            typescript_callback_owners: BTreeMap::new(),
            ecmascript_bindings: ecmascript::lexical::LocalBindings::default(),
            ecmascript_lexical_effects: BTreeMap::new(),
            typescript_computed_keys: BTreeMap::new(),
            quoted_interface_definitions: BTreeMap::new(),
            named_method_owners: BTreeMap::new(),
            rust_bindings: BTreeMap::new(),
            rust_direct_calls: BTreeMap::new(),
            rust_module_calls: BTreeMap::new(),
            rust_trait_calls: BTreeMap::new(),
            rust_definition_owners: BTreeMap::new(),
            go_bindings: BTreeMap::new(),
            php_bindings: BTreeMap::new(),
            rust_local_symbols: BTreeSet::new(),
            python_local_symbols: BTreeSet::new(),
            python_module_callables: BTreeSet::new(),
            typescript_owner_bound_symbols: BTreeSet::new(),
            python_local_targets: BTreeMap::new(),
            python_formal_targets: BTreeMap::new(),
            python_scope_targets: BTreeMap::new(),
            python_class_base_imports: BTreeMap::new(),
            python_from_call_imports: BTreeMap::new(),
            python_union_imports: BTreeMap::new(),
            python_module_member_imports: BTreeMap::new(),
            python_method_owners: BTreeMap::new(),
            python_module_export_spans: BTreeSet::new(),
            python_plain_classes: BTreeSet::new(),
            occurrences: Vec::new(),
            module_by_file: BTreeMap::new(),
            path_by_file: BTreeMap::new(),
            package_by_file: BTreeMap::new(),
            symbol_by_declaration: BTreeMap::new(),
            module_resolution: ModuleResolution::from_manifest(
                request.context_manifest(),
                analyzer.language,
            ),
        }
    }

    fn build(mut self) -> Result<ProjectFacts, AdapterError> {
        self.materialize_files_and_provenance()?;
        self.collect_syntax()?;
        self.materialize_entities()?;
        if self.analyzer.language == SemanticProjectLanguage::TypeScript {
            self.typescript_computed_keys = ecmascript::computed_keys::resolve(&self)?;
        }
        if self.analyzer.language == SemanticProjectLanguage::Rust {
            self.rust_definition_owners = rust_inherent_owners::reconcile(&mut self)?;
            let module_calls = rust_modules::resolve(&self)?;
            self.rust_module_calls = module_calls.proofs;
            self.rust_trait_calls = module_calls.trait_calls;
            rust_modules::materialize_test_imports(&mut self, module_calls.test_imports)?;
            for span in module_calls.generic_gaps {
                let input = self.input_for_file(span.file())?.clone();
                self.push_source_gap(
                    &input,
                    span,
                    FactDomain::Relations,
                    "rust-generic-call-target-unavailable",
                )?;
            }
        }
        if self.analyzer.language == SemanticProjectLanguage::Php {
            self.php_bindings = php::resolve(&self)?;
            for occurrence in &mut self.occurrences {
                self.cancellation.check()?;
                if occurrence.role == OccurrenceRole::Reference
                    && php::site(&occurrence.syntax_kind)
                    && let Some(proof) = self.php_bindings.get(&occurrence.source.span())
                {
                    occurrence.enclosing_declaration = Some(proof.owner_local);
                    occurrence.role = OccurrenceRole::CallSite;
                }
            }
        }
        if self.analyzer.language == SemanticProjectLanguage::Go {
            self.go_bindings = go::resolve(&self)?;
            for occurrence in &mut self.occurrences {
                self.cancellation.check()?;
                if occurrence.role == OccurrenceRole::Reference
                    && go::occurrence(&occurrence.syntax_kind)
                    && let Some(proof) = self.go_bindings.get(&occurrence.source.span())
                {
                    occurrence.enclosing_declaration = Some(proof.owner_local);
                    if proof.call {
                        occurrence.role = OccurrenceRole::CallSite;
                    }
                }
            }
        }
        self.materialize_default_exports()?;
        self.materialize_named_exports()?;
        self.materialize_reexports()?;
        let (definitions, import_targets) = self.materialize_imports_and_occurrences()?;
        self.materialize_inheritance(&definitions, &import_targets)?;
        self.materialize_generated_mappings()?;
        self.materialize_parser_diagnostics()?;
        self.materialize_coverage()
    }

    fn materialize_default_exports(&mut self) -> Result<(), AdapterError> {
        let mut targets = BTreeMap::<FileId, Vec<(SourceSpan, bool, Option<EntityKind>)>>::new();
        for input in &self.parsed {
            for (index, fact) in input.facts.iter().enumerate() {
                check_periodically(index, self.cancellation)?;
                if ecmascript::is_default_export(fact) {
                    targets.entry(fact.span().file()).or_default().push((
                        fact.span(),
                        ecmascript::typescript_default_binding(
                            fact,
                            input.input.source().bytes(),
                            self.request.limits().ir().max_string_bytes,
                        )
                        .is_some(),
                        ecmascript::default_binding_kind(fact),
                    ));
                }
            }
        }
        if targets.is_empty() {
            return Ok(());
        }
        let key = |span: SourceSpan| (span.file(), span.start_byte(), span.end_byte());
        let spans = targets
            .values()
            .flatten()
            .map(|(span, _, _)| *span)
            .map(key)
            .collect::<BTreeSet<_>>();
        self.budget.expand(
            self.entities.len(),
            self.request.limits(),
            self.cancellation,
        )?;
        let mut candidates = BTreeMap::<_, Vec<SemanticEntity>>::new();
        // A callable scope can have the declaration's exact span, but only
        // the authored declaration identity is a valid export target.
        let authored_symbols = self
            .symbol_by_declaration
            .values()
            .copied()
            .collect::<BTreeSet<_>>();
        for (index, entity) in self.entities.iter().enumerate() {
            check_periodically(index, self.cancellation)?;
            if spans.contains(&key(entity.span)) && authored_symbols.contains(&entity.symbol) {
                candidates
                    .entry(key(entity.span))
                    .or_default()
                    .push(entity.clone());
            }
        }
        for (file, spans) in targets {
            if let [(_, true, _)] = spans.as_slice() {
                // Identifier defaults follow the same local and imported bindings as named exports.
                continue;
            }
            if let [(span, false, _)] = spans.as_slice()
                && let Some(entities) = candidates.remove(&key(*span))
                && entities.len() == 1
            {
                self.exports.entry(file).or_default().insert(
                    "default".to_owned(),
                    entities
                        .into_iter()
                        .map(|entity| ecmascript::exports::ExportTarget {
                            entity,
                            type_only: false,
                            module_namespace: false,
                        })
                        .collect(),
                );
                continue;
            }
            if let [(span, false, Some(kind))] = spans.as_slice() {
                let entity = self.materialize_default_binding(*span, *kind)?;
                self.exports.entry(file).or_default().insert(
                    "default".to_owned(),
                    vec![ecmascript::exports::ExportTarget {
                        entity,
                        type_only: false,
                        module_namespace: false,
                    }],
                );
                continue;
            }
            // Expression exports and duplicate defaults need their own binding
            // evidence; neither a nested declaration nor a name match is enough.
            let input = self.input_for_file(file)?;
            for (span, _, _) in spans {
                self.push_relation_gap(
                    input,
                    span,
                    "ecmascript-default-export-target-unavailable",
                )?;
            }
        }
        Ok(())
    }

    fn materialize_default_binding(
        &mut self,
        span: SourceSpan,
        kind: EntityKind,
    ) -> Result<SemanticEntity, AdapterError> {
        let file = span.file();
        let input = self.input_for_file(file)?;
        let full = input.source().source_ref();
        let source = SourceRef::new(
            full.repository(),
            full.generation(),
            span,
            full.content_hash(),
            None,
        );
        let mut flags = generated_flag(input.is_generated());
        flags.push(EntityFlag::Synthetic);
        let provenance = self.provenance_for(input)?;
        let module = self.module_for(input)?;
        let container = ContainerRef::Entity(module);
        let name = "default".to_owned();
        let claim = self.symbol_claim(kind, container, &name, "", None);
        let symbol = claim.symbol;
        let qualified_name = format!("{}::default", input.source().path().as_str());
        self.push_record(IrRecord::Entity(EntityRecord {
            id: symbol,
            repository: source.repository(),
            generation: source.generation(),
            kind,
            language: self.analyzer.language.as_str().to_owned(),
            tier: STRUCTURAL_TIER,
            canonical_name: name.clone(),
            display_name: name.clone(),
            qualified_name,
            container: Some(container),
            visibility: EntityVisibility::Public,
            flags,
            provenance,
            evidence: direct_evidence(source.clone()),
        }))?;
        self.push_record(IrRecord::Extension(
            new_symbol_identity_claim_envelope(
                &claim,
                source.generation(),
                provenance,
                source.clone(),
            )
            .map_err(|_| provider_failure("project-symbol-identity-claim"))?,
        ))?;
        self.state_mut_by_file(file)?
            .increment(FactDomain::Entities)?;
        self.state_mut_by_file(file)?
            .increment(FactDomain::Extensions)?;
        for predicate in [RelationPredicate::Contains, RelationPredicate::Declares] {
            self.push_relation(
                file,
                RelationEndpoint::Entity(module),
                predicate,
                RelationEndpoint::Entity(symbol),
                EXACT_CONFIDENCE,
                EvidenceKind::Syntax,
                source.clone(),
            )?;
        }
        let entity = SemanticEntity {
            symbol,
            name,
            kind,
            visibility: EntityVisibility::Public,
            declaring_type: None,
            arity: None,
            is_test: false,
            file,
            span,
            source,
        };
        self.entities.push(entity.clone());
        Ok(entity)
    }

    fn materialize_files_and_provenance(&mut self) -> Result<(), AdapterError> {
        for index in 0..self.parsed.len() {
            check_periodically(index, self.cancellation)?;
            let input = self.parsed[index].input;
            let source = input.source().source_ref().clone();
            let provenance = self.provenance(&source)?;
            let provenance_id = provenance.id;
            let path = input.source().path().as_str().to_owned();
            let byte_length = u64::try_from(input.source().bytes().len())
                .map_err(|_| provider_failure("project-source-length"))?;
            let file_claim = FileIdentityClaim {
                file: source.span().file(),
                repository: source.repository(),
                path: path.clone(),
                path_identity: input.source().path().identity_bytes().to_vec(),
                content_hash: source.content_hash(),
                byte_length,
            };
            self.push_record(IrRecord::File(FileRecord {
                id: source.span().file(),
                repository: source.repository(),
                generation: source.generation(),
                path: path.clone(),
                path_locator: Some(input.source().path().to_locator()),
                content_hash: source.content_hash(),
                byte_length,
                language: self.analyzer.language.as_str().to_owned(),
                encoding: input.encoding().as_str().to_owned(),
                generated: input.is_generated(),
                provenance: provenance_id,
                evidence: direct_evidence(source.clone()),
            }))?;
            self.push_record(IrRecord::Provenance(provenance))?;
            self.push_record(IrRecord::Extension(
                new_file_identity_claim_envelope(
                    &file_claim,
                    source.generation(),
                    provenance_id,
                    source.clone(),
                )
                .map_err(|_| provider_failure("project-file-identity-claim"))?,
            ))?;

            let module_name = path.clone();
            let module_span = source.span();
            let module_claim = self.symbol_claim(
                EntityKind::Module,
                ContainerRef::File(source.span().file()),
                &module_name,
                "",
                None,
            );
            let module_symbol = module_claim.symbol;
            let mut module_flags = generated_flag(input.is_generated());
            module_flags.push(EntityFlag::Synthetic);
            self.push_record(IrRecord::Entity(EntityRecord {
                id: module_symbol,
                repository: source.repository(),
                generation: source.generation(),
                kind: EntityKind::Module,
                language: self.analyzer.language.as_str().to_owned(),
                tier: STRUCTURAL_TIER,
                canonical_name: module_name.clone(),
                display_name: module_name.clone(),
                qualified_name: path.clone(),
                container: Some(ContainerRef::File(source.span().file())),
                visibility: EntityVisibility::Unknown,
                flags: module_flags,
                provenance: provenance_id,
                evidence: direct_evidence(source.clone()),
            }))?;
            self.push_record(IrRecord::Extension(
                new_symbol_identity_claim_envelope(
                    &module_claim,
                    source.generation(),
                    provenance_id,
                    source.clone(),
                )
                .map_err(|_| provider_failure("project-symbol-identity-claim"))?,
            ))?;
            self.entities.push(SemanticEntity {
                symbol: module_symbol,
                name: module_name,
                kind: EntityKind::Module,
                visibility: EntityVisibility::Unknown,
                declaring_type: None,
                arity: None,
                is_test: false,
                file: source.span().file(),
                span: module_span,
                source: source.clone(),
            });
            self.module_by_file
                .insert(source.span().file(), module_symbol);
            self.path_by_file.insert(source.span().file(), path.clone());
            let mut domain_counts = BTreeMap::new();
            domain_counts.insert(FactDomain::Files, 1);
            domain_counts.insert(FactDomain::Provenance, 1);
            domain_counts.insert(FactDomain::Entities, 1);
            domain_counts.insert(FactDomain::Extensions, 2);
            self.states.insert(
                source.span().file(),
                FileBuildState {
                    file: source.span().file(),
                    provenance: provenance_id,
                    path,
                    status: self.parsed[index].parse_status,
                    skipped_regions: 0,
                    skipped_bytes: 0,
                    domain_counts,
                },
            );
            if self.analyzer.language == SemanticProjectLanguage::Dart {
                self.push_relation_gap(
                    input,
                    source.span(),
                    "dart-project-inheritance-extension-dispatch-unavailable",
                )?;
            }
        }
        Ok(())
    }

    fn collect_syntax(&mut self) -> Result<(), AdapterError> {
        for file_index in 0..self.parsed.len() {
            check_periodically(file_index, self.cancellation)?;
            let mut materialized_import_names = BTreeSet::new();
            let input = self.parsed[file_index].input;
            let declaration_start = self.declarations.len();
            self.budget.expand(
                self.parsed[file_index].facts.len(),
                self.request.limits(),
                self.cancellation,
            )?;
            let mut facts = self.parsed[file_index].facts.clone();
            let bytes = input.source().bytes();
            let parameter_properties = if self.analyzer.language
                == SemanticProjectLanguage::TypeScript
                && facts.iter().any(|fact| {
                    let label = fact.syntax_kind().as_str();
                    is_parameter_property_marker(label) || label == STATIC_CLASS_FIELD_SIGNATURE
                }) {
                self.budget
                    .expand(facts.len(), self.request.limits(), self.cancellation)?;
                project_typescript_parameter_properties(&mut facts, bytes, self.cancellation)?
            } else {
                TypeScriptParameterPropertyProjections::default()
            };
            let rust_source = (self.analyzer.language == SemanticProjectLanguage::Rust)
                .then(|| {
                    rust_source::RustSourceText::new(
                        bytes,
                        input.encoding().as_str(),
                        &facts,
                        self.request.limits(),
                        self.cancellation,
                    )
                })
                .transpose()?;
            let text_for = |span| {
                rust_source
                    .as_ref()
                    .map_or_else(|| source_text(bytes, span), |source| source.text(span))
            };
            if self.analyzer.language == SemanticProjectLanguage::Python
                && facts.iter().any(|fact| {
                    // A comprehension binder witnesses its own write at the definition span.
                    rootlight_adapter_sdk::is_python_scope_target_marker(fact)
                        || fact.syntax_kind().as_str() == "python.from_import_target.signature"
                        || (fact.kind() == SyntaxFactKind::Occurrence
                            && rootlight_adapter_sdk::python_scope_binding_role(
                                fact.syntax_kind().as_str(),
                            ) == Some(OccurrenceRole::Write))
                })
            {
                self.budget
                    .expand(facts.len(), self.request.limits(), self.cancellation)?;
                let targets = rootlight_adapter_sdk::python_scope_binding_targets(
                    &facts,
                    |span| {
                        text_for(span)
                            .ok_or_else(|| provider_failure("project-python-scope-source"))
                    },
                    self.cancellation,
                )?;
                self.python_scope_targets.extend(
                    targets
                        .into_iter()
                        .map(|(span, (declaration, _))| (span, declaration)),
                );
                facts.retain(|fact| !rootlight_adapter_sdk::is_python_scope_target_marker(fact));
            }
            let signature_owners = rootlight_adapter_sdk::TypeScriptSignatureParameterOwners::new(
                &facts,
                |span| {
                    text_for(span).ok_or_else(|| provider_failure("project-type-signature-source"))
                },
                self.cancellation,
            )?;
            let rust_bindings = if self.analyzer.language == SemanticProjectLanguage::Rust {
                let names = facts
                    .iter()
                    .filter(|fact| rust_binding_name_fact(fact))
                    .filter_map(|fact| {
                        text_for(fact.span())
                            .and_then(|name| {
                                rootlight_adapter_sdk::canonical_rust_identifier(
                                    name,
                                    self.request.limits().ir().max_string_bytes,
                                )
                            })
                            .map(|name| (fact.local_id(), name.into_owned()))
                    })
                    .collect();
                Some(RustBindings::new(
                    &facts,
                    &names,
                    self.request.limits().ir().max_string_bytes,
                    self.cancellation,
                )?)
            } else {
                None
            };
            let member_paths = ecmascript::references::member_paths(&facts, self.cancellation)?;
            let infer_bindings =
                rootlight_adapter_sdk::typescript_infer_bindings(&facts, self.cancellation)?;
            let dynamic_with: Vec<_> = facts
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Signature
                        && matches!(
                            fact.syntax_kind().as_str(),
                            "typescript.dynamic_with.signature"
                                | "javascript.dynamic_with.signature"
                        )
                })
                .map(SyntaxFact::span)
                .collect();
            let hoisted_bindings: BTreeMap<_, _> = facts
                .iter()
                .filter(|fact| ecmascript::lexical::is_binding_metadata(fact))
                .map(|fact| (fact.span().start_byte(), fact.span()))
                .collect();
            let facts_by_id = facts
                .iter()
                .map(|fact| (fact.local_id(), fact))
                .collect::<BTreeMap<_, _>>();
            let native_shapes = match self.analyzer.language {
                SemanticProjectLanguage::JavaScript | SemanticProjectLanguage::TypeScript => {
                    let maximum_memory = self.request.limits().max_reported_memory_bytes();
                    let mut exclusions = ecmascript::source_shapes::Exclusions::new(
                        &facts,
                        maximum_memory,
                        self.cancellation,
                    )?;
                    if self.analyzer.language == SemanticProjectLanguage::TypeScript {
                        exclusions.certify_methods(
                            &facts,
                            &facts_by_id,
                            bytes,
                            input.source().source_ref().span(),
                            maximum_memory,
                            self.cancellation,
                        )?;
                    }
                    Some(exclusions)
                }
                _ => None,
            };
            let skip_native_shape = |fact: &SyntaxFact| {
                native_shapes
                    .as_ref()
                    .is_some_and(|shapes| shapes.skips(fact))
            };
            let mut rust_macro_extents = facts
                .iter()
                .filter(|fact| {
                    fact.syntax_kind().as_str() == "rust.macro_bindings_unavailable.signature"
                })
                .map(|fact| (fact.span().start_byte(), fact.span().end_byte()))
                .collect::<Vec<_>>();
            rust_macro_extents.sort_unstable();
            let mut furthest_end = 0;
            for (index, (_, end)) in rust_macro_extents.iter_mut().enumerate() {
                check_periodically(index, self.cancellation)?;
                furthest_end = furthest_end.max(*end);
                *end = furthest_end;
            }
            let mut ordered_facts = facts.iter().collect::<Vec<_>>();
            ordered_facts.sort_by(|left, right| structural_syntax_fact_order(left, right));
            let python_scopes = if self.analyzer.language == SemanticProjectLanguage::Python {
                python_expression_scopes_with_calls(
                    ordered_facts.iter().copied(),
                    self.cancellation,
                )?
            } else {
                Default::default()
            };
            let mut nearest_declaration = BTreeMap::<u64, Option<u64>>::new();
            let mut named_method_kinds = BTreeMap::new();
            let mut definition_captures = BTreeMap::<u64, Vec<&SyntaxFact>>::new();
            let mut signature_captures = BTreeMap::<u64, Vec<&SyntaxFact>>::new();
            let mut typescript_bases = BTreeMap::<u64, Vec<TypeScriptHeritageBase>>::new();
            let mut python_bases = BTreeMap::<u64, Vec<SourceSpan>>::new();
            let mut python_base_owners = BTreeMap::<SourceSpan, u64>::new();
            let mut python_base_import_markers = BTreeMap::<u64, Option<SourceSpan>>::new();
            let mut python_call_import_markers = BTreeMap::<u64, Option<SourceSpan>>::new();
            let mut python_member_import_markers = BTreeMap::<u64, Option<SourceSpan>>::new();
            let mut python_import_statements = BTreeMap::<u64, SourceSpan>::new();
            let mut python_from_calls = Vec::new();
            let mut python_member_calls = Vec::new();
            let python_plain_classes = ordered_facts
                .iter()
                .filter(|fact| is_python_plain_class(fact))
                .map(|fact| fact.span())
                .collect::<BTreeSet<_>>();
            let mut rust_impl_captures = BTreeMap::<u64, RustImplCaptures<'_>>::new();
            for fact in &ordered_facts {
                let parent_declaration = fact
                    .parent()
                    .and_then(|parent| nearest_declaration.get(&parent).copied().flatten());
                if self.analyzer.language == SemanticProjectLanguage::Python
                    && is_python_class_base_import(fact)
                {
                    python_base_import_markers
                        .entry(fact.span().end_byte())
                        .and_modify(|previous| *previous = None)
                        .or_insert(Some(fact.span()));
                }
                if self.analyzer.language == SemanticProjectLanguage::Python {
                    if fact.kind() == SyntaxFactKind::Import
                        && fact.syntax_kind().as_str() == "python.import.import"
                    {
                        python_import_statements.insert(fact.span().start_byte(), fact.span());
                    }
                    if fact.kind() == SyntaxFactKind::Signature
                        && fact.syntax_kind().as_str() == "python.from_import_target.signature"
                    {
                        python_call_import_markers
                            .entry(fact.span().end_byte())
                            .and_modify(|previous| *previous = None)
                            .or_insert(Some(fact.span()));
                    } else if fact.kind() == SyntaxFactKind::Signature
                        && fact.syntax_kind().as_str()
                            == "python.union_annotation_import_target.signature"
                    {
                        self.python_union_imports
                            .entry((fact.span().file(), fact.span().end_byte()))
                            .and_modify(|previous| *previous = None)
                            .or_insert(Some(fact.span()));
                    } else if fact.kind() == SyntaxFactKind::Occurrence
                        && fact.syntax_kind().as_str() == "python.from_import_call.call"
                    {
                        python_from_calls.push(fact.span());
                    } else if fact.kind() == SyntaxFactKind::Signature
                        && fact.syntax_kind().as_str()
                            == "python.module_member_import_target.signature"
                    {
                        python_member_import_markers
                            .entry(fact.span().end_byte())
                            .and_modify(|previous| *previous = None)
                            .or_insert(Some(fact.span()));
                    } else if fact.kind() == SyntaxFactKind::Occurrence
                        && fact.syntax_kind().as_str()
                            == rootlight_adapter_sdk::PYTHON_MODULE_MEMBER_CALL
                    {
                        python_member_calls.push(fact.span());
                    } else if fact.kind() == SyntaxFactKind::Signature
                        && fact.syntax_kind().as_str() == "python.written_module_export.signature"
                    {
                        self.python_module_export_spans.insert(fact.span());
                    }
                }
                if skip_native_shape(fact) {
                    if let Some(kind) = ecmascript::source_shapes::named_method_kind(fact)
                        && let Some(method) = parent_declaration
                        && text_for(fact.span()) == Some("(")
                    {
                        self.budget
                            .expand(1, self.request.limits(), self.cancellation)?;
                        named_method_kinds
                            .entry(method)
                            .and_modify(|kind| *kind = None)
                            .or_insert(Some(kind));
                    }
                    nearest_declaration.insert(fact.local_id(), parent_declaration);
                    continue;
                }
                if structural_entity_kind(fact).is_some() {
                    nearest_declaration.insert(fact.local_id(), Some(fact.local_id()));
                } else if fact.kind() == SyntaxFactKind::Declaration {
                    nearest_declaration.insert(fact.local_id(), None);
                } else {
                    nearest_declaration.insert(fact.local_id(), parent_declaration);
                    if let Some(declaration) = parent_declaration {
                        if self.analyzer.language == SemanticProjectLanguage::TypeScript
                            && let Some(base) = TypeScriptHeritageBase::from_fact(fact)
                        {
                            typescript_bases.entry(declaration).or_default().push(base);
                        } else if self.analyzer.language == SemanticProjectLanguage::Python
                            && is_python_class_base(fact)
                        {
                            python_bases
                                .entry(declaration)
                                .or_default()
                                .push(fact.span());
                            python_base_owners.insert(fact.span(), declaration);
                        } else if is_definition_fact(fact) {
                            definition_captures
                                .entry(declaration)
                                .or_default()
                                .push(fact);
                        } else if is_symbol_signature_fact(fact)
                            && (self.analyzer.language != SemanticProjectLanguage::Python
                                || fact.syntax_kind().as_str() == "python.parameters.signature")
                            && typescript_signature_owner_matches(
                                self.analyzer.language,
                                fact,
                                &facts_by_id,
                            )
                        {
                            signature_captures
                                .entry(declaration)
                                .or_default()
                                .push(fact);
                        }
                    }
                }
                if let Some(parent) = fact.parent() {
                    match fact.syntax_kind().as_str() {
                        "rust.impl_trait.scope_trait" => rust_impl_captures
                            .entry(parent)
                            .or_default()
                            .insert_trait_type(fact),
                        "rust.impl_type.scope_type" => rust_impl_captures
                            .entry(parent)
                            .or_default()
                            .insert_self_type(fact),
                        _ => {}
                    }
                }
            }
            for base in python_base_owners.keys().copied() {
                if let Some(binder) = python_import_anchor(
                    base,
                    python_base_import_markers
                        .get(&base.end_byte())
                        .copied()
                        .flatten(),
                    &text_for,
                ) {
                    self.python_class_base_imports.insert(base, binder);
                }
            }
            for site in python_from_calls {
                if let Some(binder) = python_import_anchor(
                    site,
                    python_call_import_markers
                        .get(&site.end_byte())
                        .copied()
                        .flatten(),
                    &text_for,
                ) {
                    self.python_from_call_imports.insert(site, binder);
                }
            }
            for call in python_member_calls {
                let Some((receiver, member)) = text_for(call).and_then(|text| text.split_once('.'))
                else {
                    continue;
                };
                if member.contains('.') {
                    continue;
                }
                let Ok(width) = u64::try_from(receiver.trim_end().len()) else {
                    continue;
                };
                let Some(end) = call.start_byte().checked_add(width) else {
                    continue;
                };
                let Ok(receiver) = SourceSpan::new(call.file(), call.start_byte(), end) else {
                    continue;
                };
                if let Some(binder) = python_import_anchor(
                    receiver,
                    python_member_import_markers
                        .get(&call.end_byte())
                        .copied()
                        .flatten(),
                    &text_for,
                ) {
                    self.python_module_member_imports.insert(call, binder);
                }
            }
            let positive_test_declarations =
                positive_test_declarations(self.analyzer.language, &facts);
            let terminal_call_names = terminal_call_names(&facts);
            let is_ecmascript = matches!(
                self.analyzer.language,
                SemanticProjectLanguage::JavaScript | SemanticProjectLanguage::TypeScript
            );
            if is_ecmascript {
                let module = self.module_for(input)?;
                self.ecmascript_bindings.register_module(module, &facts);
            }
            let mut scope_facts = facts
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Scope
                        && !(rust_bindings.is_some() && rust_binding_metadata_fact(fact))
                        && !native_shapes
                            .as_ref()
                            .is_some_and(|shapes| shapes.owns_method_span(fact.span()))
                })
                .collect::<Vec<_>>();
            scope_facts.sort_by(|left, right| structural_syntax_fact_order(left, right));
            let mut rust_impl_identities = BTreeMap::new();
            let mut rust_impl_types = BTreeMap::new();
            if self.analyzer.language == SemanticProjectLanguage::Rust {
                for scope in &scope_facts {
                    if scope.syntax_kind().as_str() != "rust.impl.scope" {
                        continue;
                    }
                    let Some(captures) = rust_impl_captures
                        .get(&scope.local_id())
                        .filter(|captures| !captures.invalid)
                    else {
                        continue;
                    };
                    let Some(self_type) = captures.self_type.and_then(|fact| text_for(fact.span()))
                    else {
                        continue;
                    };
                    let trait_type = match captures.trait_type {
                        Some(fact) => {
                            let Some(text) = text_for(fact.span()) else {
                                continue;
                            };
                            Some(text)
                        }
                        None => None,
                    };
                    let Some(header) = canonical_rust_impl_scope(
                        self_type,
                        trait_type,
                        self.request.limits().ir().max_string_bytes,
                    )
                    .map_err(|_| provider_failure("project-rust-impl-identity"))?
                    else {
                        continue;
                    };
                    let parent = enclosing_rust_impl_scope_before_declaration(scope, &facts_by_id)
                        .and_then(|parent| rust_impl_identities.get(&parent.local_id()).copied());
                    let identity = derive_rust_impl_scope_identity(parent, header.header())
                        .map_err(|_| provider_failure("project-rust-impl-identity"))?;
                    rust_impl_identities.insert(scope.local_id(), identity);
                    if let Some(type_name) = rust_impl_self_type_name(self_type) {
                        rust_impl_types.insert(scope.local_id(), type_name.to_owned());
                    }
                }
            }
            let mut scope_symbols = BTreeMap::new();
            let mut callback_captures = BTreeSet::new();
            let mut argument_calls = BTreeSet::new();
            let mut argument_scopes = BTreeMap::new();
            let mut written_callables = BTreeMap::new();
            let mut original_callback_scopes = BTreeSet::new();
            let mut immediate_functions = BTreeSet::new();
            let mut callback_symbols = BTreeMap::new();
            let mut callback_ordinals = BTreeMap::new();
            if matches!(
                self.analyzer.language,
                SemanticProjectLanguage::TypeScript | SemanticProjectLanguage::JavaScript
            ) {
                for (index, fact) in facts.iter().enumerate() {
                    check_periodically(index, self.cancellation)?;
                    match (fact.kind(), fact.syntax_kind().as_str()) {
                        (SyntaxFactKind::Signature, "typescript.runtime_callback.signature") => {
                            callback_captures.insert(fact.span());
                            if let Some(scope) =
                                call_lambda(fact, None, &facts_by_id, self.cancellation)?
                            {
                                original_callback_scopes.insert(scope.span());
                            }
                        }
                        (SyntaxFactKind::Signature, "ecmascript.argument_callback.signature") => {
                            argument_calls.insert(fact.span());
                            if let Some(scope) =
                                call_lambda(fact, None, &facts_by_id, self.cancellation)?
                            {
                                argument_scopes.insert(scope.local_id(), scope.span());
                            }
                        }
                        (
                            SyntaxFactKind::Signature,
                            "typescript.const_callable_owner.signature",
                        ) => {
                            written_callables.insert(fact.span(), "const:");
                        }
                        (
                            SyntaxFactKind::Signature,
                            "typescript.returned_callable_owner.signature",
                        ) => {
                            written_callables.insert(fact.span(), "returned:");
                        }
                        (
                            SyntaxFactKind::Signature,
                            "typescript.assigned_callable_owner.signature",
                        ) => {
                            written_callables.insert(fact.span(), "assigned:");
                        }
                        (
                            SyntaxFactKind::Signature,
                            "typescript.array_callable_owner.signature",
                        ) => {
                            written_callables.insert(fact.span(), "array:");
                        }
                        (
                            SyntaxFactKind::Signature,
                            "typescript.argument_callable_owner.signature",
                        ) => {
                            written_callables.insert(fact.span(), "argument:");
                        }
                        (
                            SyntaxFactKind::Declaration,
                            "ecmascript.immediate_function.declaration",
                        ) => {
                            immediate_functions.insert(fact.span());
                        }
                        _ => {}
                    }
                }
            }

            for (scope_index, scope) in scope_facts.iter().enumerate() {
                check_periodically(scope_index, self.cancellation)?;
                let source = source_for_span(input, scope.span());
                let name = signature_owners.scope_name(scope.local_id()).map_or_else(
                    || {
                        format!(
                            "scope@{}:{}",
                            scope.span().start_byte(),
                            scope.span().end_byte()
                        )
                    },
                    str::to_owned,
                );
                let module = self.module_for(input)?;
                let claim = self.symbol_claim(
                    EntityKind::Namespace,
                    ContainerRef::Entity(module),
                    &name,
                    &name,
                    None,
                );
                let symbol = claim.symbol;
                let provenance = self.provenance_for(input)?;
                scope_symbols.insert(scope.local_id(), symbol);
                if is_ecmascript {
                    self.ecmascript_bindings.register_scope(
                        scope,
                        symbol,
                        &facts_by_id,
                        self.cancellation,
                    )?;
                }
                self.push_record(IrRecord::Entity(EntityRecord {
                    id: symbol,
                    repository: source.repository(),
                    generation: source.generation(),
                    kind: EntityKind::Namespace,
                    language: self.analyzer.language.as_str().to_owned(),
                    tier: STRUCTURAL_TIER,
                    canonical_name: name.clone(),
                    display_name: "<lexical scope>".to_owned(),
                    qualified_name: format!("{}::{name}", input.source().path().as_str()),
                    container: Some(ContainerRef::Entity(module)),
                    visibility: EntityVisibility::Private,
                    flags: vec![EntityFlag::Synthetic],
                    provenance,
                    evidence: direct_evidence(source.clone()),
                }))?;
                self.push_record(IrRecord::Extension(
                    new_symbol_identity_claim_envelope(
                        &claim,
                        source.generation(),
                        provenance,
                        source.clone(),
                    )
                    .map_err(|_| provider_failure("project-symbol-identity-claim"))?,
                ))?;
                self.entities.push(SemanticEntity {
                    symbol,
                    name,
                    kind: EntityKind::Namespace,
                    visibility: EntityVisibility::Private,
                    declaring_type: None,
                    arity: None,
                    is_test: false,
                    file: source.span().file(),
                    span: source.span(),
                    source,
                });
                self.state_mut(input)?.increment(FactDomain::Entities)?;
                self.state_mut(input)?.increment(FactDomain::Extensions)?;
            }

            let mut selected_definition_spans = BTreeSet::new();
            let mut declaration_kinds = BTreeMap::<u64, EntityKind>::new();
            let mut declaration_names = BTreeMap::<u64, String>::new();
            let javascript_constructor_scopes: BTreeSet<_> = facts
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Declaration
                        && fact.syntax_kind().as_str()
                            == "javascript.bound_constructor_function.declaration"
                })
                .filter_map(|constructor| {
                    let parent = constructor.parent().and_then(|id| facts_by_id.get(&id))?;
                    (parent.kind() == SyntaxFactKind::Scope
                        && parent.syntax_kind().as_str() == "javascript.lambda.scope"
                        && parent.span() == constructor.span())
                    .then_some(parent.local_id())
                })
                .collect();
            // Capture ownership includes every reviewed declaration, but entity
            // ancestry can stop only at declarations that survive materialization.
            // Replaying every fact mirrors structural lowering when an unmaterialized
            // wrapper sits between a child declaration and its real parent.
            let mut materialized_declarations = BTreeSet::new();
            let mut unavailable_identity_ancestors = BTreeSet::new();
            let mut nearest_materialized_declaration = BTreeMap::<u64, Option<u64>>::new();
            let mut nearest_callable_declaration = BTreeMap::<u64, Option<u64>>::new();
            let mut typescript_lambdas =
                if self.analyzer.language == SemanticProjectLanguage::TypeScript {
                    TypeScriptLambdaScopes::new(
                        &facts,
                        self.request.limits().max_reported_memory_bytes(),
                        self.cancellation,
                    )?
                } else {
                    TypeScriptLambdaScopes::default()
                };
            let mut ecmascript_scopes = BTreeMap::<u64, Option<[u8; 32]>>::new();
            let mut ecmascript_scope_positions = BTreeMap::<Option<u64>, u64>::new();
            let mut ecmascript_class_scope_positions = BTreeMap::<Option<u64>, u64>::new();
            let mut ecmascript_variables = BTreeMap::<(Option<u64>, String, String), u64>::new();
            for (fact_index, declaration) in ordered_facts.iter().enumerate() {
                check_periodically(fact_index, self.cancellation)?;
                let declaration = *declaration;
                if declaration
                    .parent()
                    .is_some_and(|parent| unavailable_identity_ancestors.contains(&parent))
                {
                    unavailable_identity_ancestors.insert(declaration.local_id());
                    nearest_materialized_declaration.insert(declaration.local_id(), None);
                    nearest_callable_declaration.insert(declaration.local_id(), None);
                    if structural_entity_kind(declaration).is_some()
                        && !skip_native_shape(declaration)
                    {
                        self.push_source_gap(
                            input,
                            declaration.span(),
                            FactDomain::Entities,
                            "stable-scope-identity-unavailable",
                        )?;
                    }
                    continue;
                }
                let mut parent_declaration = declaration.parent().and_then(|parent| {
                    materialized_declarations
                        .contains(&parent)
                        .then_some(parent)
                        .or_else(|| {
                            nearest_materialized_declaration
                                .get(&parent)
                                .copied()
                                .flatten()
                        })
                });
                if declaration.syntax_kind().as_str() == "python.receiver_field.declaration" {
                    let initializer = parent_declaration
                        .filter(|parent| declaration_kinds.get(parent) == Some(&EntityKind::Method))
                        .and_then(|parent| facts_by_id.get(&parent));
                    parent_declaration = initializer.and_then(|method| {
                        enclosing_declaration_matching(
                            method,
                            &facts_by_id,
                            &declaration_kinds,
                            |kind| kind == EntityKind::Class,
                        )
                    });
                    if parent_declaration.is_none() {
                        nearest_materialized_declaration.insert(declaration.local_id(), None);
                        nearest_callable_declaration.insert(declaration.local_id(), None);
                        continue;
                    }
                }
                let python_scope = python_scopes.get(declaration.local_id());
                let enclosing_assignment = declaration.syntax_kind().as_str()
                    == "python.enclosing_assignment_variable.declaration";
                if enclosing_assignment
                    || is_python_anonymous_scope(declaration.syntax_kind().as_str())
                {
                    let owner = if enclosing_assignment {
                        parent_declaration
                            .and_then(|author| {
                                python_scopes
                                    .comprehension_binding_owner(author, declaration.span())
                            })
                            .filter(|owner| {
                                matches!(
                                    declaration_kinds.get(owner),
                                    Some(EntityKind::Function | EntityKind::Method)
                                )
                            })
                            .map(Some)
                    } else {
                        python_scope.map(|scope| scope.parent)
                    };
                    if let Some(owner) = owner
                        && owner.is_none_or(|parent| materialized_declarations.contains(&parent))
                    {
                        parent_declaration = owner;
                    } else {
                        unavailable_identity_ancestors.insert(declaration.local_id());
                        nearest_materialized_declaration.insert(declaration.local_id(), None);
                        nearest_callable_declaration.insert(declaration.local_id(), None);
                        self.push_source_gap(
                            input,
                            declaration.span(),
                            FactDomain::Entities,
                            "python-expression-scope-identity-unavailable",
                        )?;
                        continue;
                    }
                }
                let mut ecmascript_scope = declaration
                    .parent()
                    .and_then(|parent| ecmascript_scopes.get(&parent).copied().flatten());
                if javascript_constructor_scopes.contains(&declaration.local_id())
                    && parent_declaration.is_some_and(|owner| {
                        declaration_kinds.get(&owner) == Some(&EntityKind::Variable)
                    })
                {
                    // The initializer's Variable already carries the outer lexical scope.
                    ecmascript_scope = None;
                }
                if is_ecmascript {
                    if self.analyzer.language == SemanticProjectLanguage::TypeScript
                        && TypeScriptLambdaScopes::is_object(declaration)
                        && typescript_lambdas.contains_declaration(declaration.span())
                    {
                        let position = typescript_lambdas.next_position_for_kind(
                            parent_declaration,
                            ecmascript_scope,
                            "typescript.object.scope",
                            self.cancellation,
                        )?;
                        ecmascript_scope = Some(derive_structural_occurrence_identity(
                            "rootlight.typescript-object-source-scope/1",
                            ecmascript_scope,
                            "typescript.object.scope",
                            position,
                        ));
                    } else if self.analyzer.language == SemanticProjectLanguage::TypeScript
                        && TypeScriptLambdaScopes::is_lambda(declaration)
                    {
                        // Other scope kinds retain their existing shared-counter positions.
                        let legacy = ecmascript_scope_positions
                            .entry(declaration.parent())
                            .or_default();
                        *legacy = legacy.checked_add(1).ok_or(SinkError::AccountingOverflow)?;
                        if typescript_lambdas.contains_declaration(declaration.span()) {
                            let position = typescript_lambdas.next_position(
                                parent_declaration,
                                ecmascript_scope,
                                self.cancellation,
                            )?;
                            ecmascript_scope = Some(derive_structural_occurrence_identity(
                                "rootlight.ecmascript-lexical-scope/1",
                                ecmascript_scope,
                                declaration.syntax_kind().as_str(),
                                position,
                            ));
                        }
                    } else if declaration.kind() == SyntaxFactKind::Scope
                        && matches!(
                            declaration.syntax_kind().as_str(),
                            "javascript.lambda.scope"
                                | "typescript.lambda.scope"
                                | "typescript.class_expression.scope"
                                | "typescript.mapped_type.scope"
                                | "typescript.conditional.scope"
                        )
                    {
                        // Match native class ordinals independently of optional lambdas.
                        let positions = if declaration.syntax_kind().as_str()
                            == "typescript.class_expression.scope"
                        {
                            &mut ecmascript_class_scope_positions
                        } else {
                            &mut ecmascript_scope_positions
                        };
                        let next = positions.entry(declaration.parent()).or_default();
                        let position = *next;
                        *next = next.checked_add(1).ok_or(SinkError::AccountingOverflow)?;
                        ecmascript_scope = Some(derive_structural_occurrence_identity(
                            "rootlight.ecmascript-lexical-scope/1",
                            ecmascript_scope,
                            declaration.syntax_kind().as_str(),
                            position,
                        ));
                    }
                    ecmascript_scopes.insert(declaration.local_id(), ecmascript_scope);
                }
                if let Some(binding) = infer_bindings.get(&declaration.local_id()) {
                    ecmascript_scope = ecmascript_scopes.get(&binding.scope()).copied().flatten();
                    ecmascript_scopes.insert(declaration.local_id(), ecmascript_scope);
                }
                let rust_local = matches!(
                    declaration.syntax_kind().as_str(),
                    "rust.local_variable.declaration" | "rust.parameter.declaration"
                );
                let python_local = matches!(
                    declaration.syntax_kind().as_str(),
                    "python.local_variable.declaration"
                        | "python.directive_variable.declaration"
                        | "python.local_iteration_variable.declaration"
                        | "python.enclosing_assignment_variable.declaration"
                        | "python.rebound_local_variable.declaration"
                        | "python.doctest_function.declaration"
                        | "python.doctest_variable.declaration"
                ) || declaration.syntax_kind().as_str()
                    == "python.module_context_variable.declaration"
                    && python_import_statements
                        .range(..=declaration.span().start_byte())
                        .next_back()
                        .is_some_and(|(_, import)| contains_span(*import, declaration.span()));
                let immediate_function = is_ecmascript
                    && declaration.syntax_kind().as_str()
                        == "ecmascript.immediate_function.declaration";
                let rust_anonymous =
                    declaration.syntax_kind().as_str() == "rust.anonymous_function.declaration";
                let anonymous = rust_anonymous || immediate_function;
                let doctest_namespace =
                    declaration.syntax_kind().as_str() == "python.doctest_namespace.declaration";
                let javascript_bound_constructor = self.analyzer.language
                    == SemanticProjectLanguage::JavaScript
                    && declaration.syntax_kind().as_str()
                        == "javascript.bound_constructor_function.declaration";
                if (rust_local || rust_anonymous)
                    && let Some(bindings) = &rust_bindings
                {
                    parent_declaration = bindings.declaration_owner(declaration.local_id());
                }
                if let Some(binding) = infer_bindings.get(&declaration.local_id()) {
                    parent_declaration = nearest_materialized_declaration
                        .get(&binding.scope())
                        .copied()
                        .flatten();
                }
                let parent_callable = declaration.parent().and_then(|parent| {
                    nearest_callable_declaration.get(&parent).copied().flatten()
                });
                if skip_native_shape(declaration) || structural_entity_kind(declaration).is_none() {
                    nearest_materialized_declaration
                        .insert(declaration.local_id(), parent_declaration);
                    nearest_callable_declaration.insert(declaration.local_id(), parent_callable);
                    continue;
                }
                let typescript_parameter_property_field =
                    declaration.syntax_kind().as_str() == PARAMETER_PROPERTY_DECLARATION;
                if typescript_parameter_property_field
                    && (!declaration.parent().is_some_and(|class| {
                        parent_declaration == Some(class)
                            && declaration_kinds.get(&class) == Some(&EntityKind::Class)
                    }) || !parameter_properties
                        .owners
                        .get(&declaration.local_id())
                        .is_some_and(|&(constructor, parameter)| {
                            declaration_kinds.get(&constructor) == Some(&EntityKind::Method)
                                && declaration_kinds.get(&parameter) == Some(&EntityKind::Parameter)
                        }))
                {
                    nearest_materialized_declaration.insert(declaration.local_id(), None);
                    nearest_callable_declaration.insert(declaration.local_id(), None);
                    continue;
                }
                let typescript_function_type_return_field = self.analyzer.language
                    == SemanticProjectLanguage::TypeScript
                    && declaration.kind() == SyntaxFactKind::Declaration
                    && declaration.syntax_kind().as_str() == "typescript.field.declaration"
                    && definition_captures
                        .get(&declaration.local_id())
                        .is_some_and(|captures| {
                            captures.iter().any(|definition| {
                                definition.syntax_kind().as_str()
                                    == "typescript.type_alias.property_identifier.definition"
                            })
                        })
                    && !declaration.parent().is_some_and(|parent| {
                        facts_by_id.get(&parent).is_some_and(|owner| {
                            owner.kind() == SyntaxFactKind::Declaration
                                && owner.syntax_kind().as_str() != "typescript.lambda.scope"
                        })
                    });
                if typescript_function_type_return_field {
                    let owner = typescript_function_type_return_owner(
                        declaration,
                        &facts_by_id,
                        &definition_captures,
                        input.source().source_ref().span(),
                        self.cancellation,
                    )?;
                    let valid_owner = owner.filter(|owner| {
                        materialized_declarations.contains(owner)
                            && declaration_kinds.get(owner) == Some(&EntityKind::TypeAlias)
                    });
                    let Some(owner) = valid_owner else {
                        for domain in [
                            FactDomain::Entities,
                            FactDomain::Occurrences,
                            FactDomain::Relations,
                        ] {
                            self.push_source_gap(
                                input,
                                declaration.span(),
                                domain,
                                "typescript-function-type-return-field-owner-unavailable",
                            )?;
                        }
                        nearest_materialized_declaration.insert(declaration.local_id(), None);
                        nearest_callable_declaration
                            .insert(declaration.local_id(), parent_callable);
                        continue;
                    };
                    parent_declaration = Some(owner);
                }
                let typescript_interface_field = self.analyzer.language
                    == SemanticProjectLanguage::TypeScript
                    && definition_captures
                        .get(&declaration.local_id())
                        .is_some_and(|captures| {
                            captures.iter().any(|definition| {
                                definition.syntax_kind().as_str()
                                    == "typescript.interface_field.property_identifier.definition"
                            })
                        });
                let typescript_interface_function_return_field = typescript_interface_field
                    && !declaration.parent().is_some_and(|parent| {
                        facts_by_id.get(&parent).is_some_and(|owner| {
                            owner.kind() == SyntaxFactKind::Declaration
                                && owner.syntax_kind().as_str() != "typescript.lambda.scope"
                        })
                    });
                if typescript_interface_function_return_field {
                    let owner = typescript_interface_function_return_owner(
                        declaration,
                        &facts_by_id,
                        &definition_captures,
                        input.source().source_ref().span(),
                        self.cancellation,
                    )?;
                    let accepted_owner = owner.filter(|owner| {
                        materialized_declarations.contains(owner)
                            && declaration_kinds.get(owner) == Some(&EntityKind::Field)
                    });
                    let Some(owner) = accepted_owner else {
                        for domain in [
                            FactDomain::Entities,
                            FactDomain::Occurrences,
                            FactDomain::Relations,
                        ] {
                            self.push_source_gap(
                                input,
                                declaration.span(),
                                domain,
                                "typescript-interface-field-owner-unavailable",
                            )?;
                        }
                        nearest_materialized_declaration.insert(declaration.local_id(), None);
                        nearest_callable_declaration
                            .insert(declaration.local_id(), parent_callable);
                        continue;
                    };
                    parent_declaration = Some(owner);
                }
                let typescript_class_field = self.analyzer.language
                    == SemanticProjectLanguage::TypeScript
                    && definition_captures
                        .get(&declaration.local_id())
                        .is_some_and(|captures| {
                            captures.iter().any(|definition| {
                                definition.syntax_kind().as_str()
                                    == "typescript.class_field.property_identifier.definition"
                            })
                        });
                let typescript_alias_field = self.analyzer.language
                    == SemanticProjectLanguage::TypeScript
                    && definition_captures
                        .get(&declaration.local_id())
                        .is_some_and(|captures| {
                            captures.iter().any(|definition| {
                                definition.syntax_kind().as_str()
                                    == "typescript.alias_field.property_identifier.definition"
                            })
                        });
                let typescript_parameter_field = self.analyzer.language
                    == SemanticProjectLanguage::TypeScript
                    && definition_captures
                        .get(&declaration.local_id())
                        .is_some_and(|captures| {
                            captures.iter().any(|definition| {
                                definition.syntax_kind().as_str()
                                    == "typescript.parameter_field.property_identifier.definition"
                            })
                        });
                if typescript_parameter_field {
                    let owner = typescript_parameter_field_owner(
                        declaration,
                        &facts_by_id,
                        &definition_captures,
                        &text_for,
                        input.source().source_ref().span(),
                        self.cancellation,
                    )?;
                    let accepted_owner = owner.filter(|owner| {
                        materialized_declarations.contains(owner)
                            && declaration_kinds.get(owner) == Some(&EntityKind::Parameter)
                            && facts_by_id
                                .get(owner)
                                .and_then(|parameter| parameter.parent())
                                .and_then(|parent| facts_by_id.get(&parent))
                                .filter(|callable| {
                                    callable.syntax_kind().as_str()
                                        == "typescript.method.declaration"
                                })
                                .is_none_or(|method| {
                                    materialized_declarations.contains(&method.local_id())
                                        && declaration_kinds.get(&method.local_id())
                                            == Some(&EntityKind::Method)
                                })
                    });
                    let Some(owner) = accepted_owner else {
                        for domain in [
                            FactDomain::Entities,
                            FactDomain::Occurrences,
                            FactDomain::Relations,
                        ] {
                            self.push_source_gap(
                                input,
                                declaration.span(),
                                domain,
                                "typescript-parameter-field-owner-unavailable",
                            )?;
                        }
                        nearest_materialized_declaration.insert(declaration.local_id(), None);
                        nearest_callable_declaration
                            .insert(declaration.local_id(), parent_callable);
                        continue;
                    };
                    // The source certificate names a sibling NAME declaration; raw
                    // syntax parenting must still enclose the full written Field.
                    parent_declaration = Some(owner);
                }
                let typescript_variable_field = self.analyzer.language
                    == SemanticProjectLanguage::TypeScript
                    && definition_captures
                        .get(&declaration.local_id())
                        .is_some_and(|captures| {
                            captures.iter().any(|definition| {
                                definition.syntax_kind().as_str()
                                    == "typescript.variable_field.property_identifier.definition"
                            })
                        });
                if typescript_variable_field {
                    let direct_parent = declaration.parent();
                    let valid_parent = declaration.kind() == SyntaxFactKind::Declaration
                        && declaration.syntax_kind().as_str() == "typescript.field.declaration"
                        && direct_parent == parent_declaration
                        && direct_parent.is_some_and(|parent| {
                            materialized_declarations.contains(&parent)
                                && declaration_kinds.get(&parent) == Some(&EntityKind::Variable)
                                && facts_by_id.get(&parent).is_some_and(|owner| {
                                    owner.kind() == SyntaxFactKind::Declaration
                                        && owner.syntax_kind().as_str()
                                            == "typescript.variable.declaration"
                                })
                                && definition_captures.get(&parent).is_some_and(|captures| {
                                    select_unique_syntax_fact(captures).is_some_and(|definition| {
                                        definition.parent() == Some(parent)
                                            && definition.syntax_kind().as_str()
                                                == "typescript.identifier.definition"
                                    })
                                })
                        });
                    if !valid_parent {
                        for domain in [
                            FactDomain::Entities,
                            FactDomain::Occurrences,
                            FactDomain::Relations,
                        ] {
                            self.push_source_gap(
                                input,
                                declaration.span(),
                                domain,
                                "typescript-variable-field-owner-unavailable",
                            )?;
                        }
                        nearest_materialized_declaration.insert(declaration.local_id(), None);
                        nearest_callable_declaration
                            .insert(declaration.local_id(), parent_callable);
                        continue;
                    }
                }
                let typescript_function_return_field = self.analyzer.language
                    == SemanticProjectLanguage::TypeScript
                    && definition_captures
                        .get(&declaration.local_id())
                        .is_some_and(|captures| {
                            captures.iter().any(|definition| {
                                definition.syntax_kind().as_str()
                                    == "typescript.function_return_field.property_identifier.definition"
                            })
                        });
                if typescript_function_return_field {
                    let direct_parent = declaration.parent();
                    let valid_parent = declaration.kind() == SyntaxFactKind::Declaration
                        && declaration.syntax_kind().as_str() == "typescript.field.declaration"
                        && direct_parent == parent_declaration
                        && direct_parent.is_some_and(|parent| {
                            materialized_declarations.contains(&parent)
                                && declaration_kinds.get(&parent) == Some(&EntityKind::Function)
                                && facts_by_id.get(&parent).is_some_and(|owner| {
                                    owner.kind() == SyntaxFactKind::Declaration
                                        && matches!(
                                            owner.syntax_kind().as_str(),
                                            "typescript.function.declaration"
                                                | "typescript.function_signature.declaration"
                                        )
                                })
                                && definition_captures.get(&parent).is_some_and(|captures| {
                                    select_unique_syntax_fact(captures).is_some_and(|definition| {
                                        definition.parent() == Some(parent)
                                            && definition.syntax_kind().as_str()
                                                == "typescript.identifier.definition"
                                    })
                                })
                        });
                    if !valid_parent {
                        for domain in [
                            FactDomain::Entities,
                            FactDomain::Occurrences,
                            FactDomain::Relations,
                        ] {
                            self.push_source_gap(
                                input,
                                declaration.span(),
                                domain,
                                "typescript-function-return-field-owner-unavailable",
                            )?;
                        }
                        nearest_materialized_declaration.insert(declaration.local_id(), None);
                        nearest_callable_declaration
                            .insert(declaration.local_id(), parent_callable);
                        continue;
                    }
                }
                if typescript_interface_field || typescript_class_field || typescript_alias_field {
                    let (owner_kind, owner_label, outer_definition_label) =
                        if typescript_alias_field {
                            (
                                EntityKind::TypeAlias,
                                "typescript.type_alias.declaration",
                                "typescript.type_alias.property_identifier.definition",
                            )
                        } else if typescript_class_field {
                            (
                                EntityKind::Class,
                                "typescript.class.declaration",
                                "typescript.property_identifier.definition",
                            )
                        } else {
                            (
                                EntityKind::Interface,
                                "typescript.interface.declaration",
                                "typescript.property_identifier.definition",
                            )
                        };
                    let direct_parent = if typescript_interface_function_return_field {
                        parent_declaration
                    } else {
                        declaration.parent()
                    };
                    let valid_parent = declaration.kind() == SyntaxFactKind::Declaration
                        && declaration.syntax_kind().as_str() == "typescript.field.declaration"
                        && direct_parent == parent_declaration
                        && direct_parent.is_some_and(|parent| {
                            materialized_declarations.contains(&parent)
                                && declaration_kinds.get(&parent) == Some(&EntityKind::Field)
                                && facts_by_id.get(&parent).is_some_and(|outer| {
                                    outer.kind() == SyntaxFactKind::Declaration
                                        && outer.syntax_kind().as_str()
                                            == "typescript.field.declaration"
                                        && outer.parent().is_some_and(|owner| {
                                            materialized_declarations.contains(&owner)
                                                && declaration_kinds.get(&owner)
                                                    == Some(&owner_kind)
                                                && facts_by_id.get(&owner).is_some_and(|owner| {
                                                    owner.syntax_kind().as_str() == owner_label
                                                })
                                        })
                                })
                                && definition_captures.get(&parent).is_some_and(|captures| {
                                    select_unique_syntax_fact(captures).is_some_and(|definition| {
                                        definition.parent() == Some(parent)
                                            && definition.syntax_kind().as_str()
                                                == outer_definition_label
                                    })
                                })
                        });
                    if !valid_parent {
                        for domain in [
                            FactDomain::Entities,
                            FactDomain::Occurrences,
                            FactDomain::Relations,
                        ] {
                            self.push_source_gap(
                                input,
                                declaration.span(),
                                domain,
                                if typescript_alias_field {
                                    "typescript-alias-field-owner-unavailable"
                                } else if typescript_class_field {
                                    "typescript-class-field-owner-unavailable"
                                } else {
                                    "typescript-interface-field-owner-unavailable"
                                },
                            )?;
                        }
                        nearest_materialized_declaration.insert(declaration.local_id(), None);
                        nearest_callable_declaration
                            .insert(declaration.local_id(), parent_callable);
                        continue;
                    }
                }
                let mut identity_refused = false;
                let computed_method =
                    if declaration.syntax_kind().as_str() == COMPUTED_METHOD_DECLARATION {
                        let evidence = rootlight_adapter_sdk::typescript_computed_method_evidence(
                            &facts,
                            input.source().source_ref().span(),
                            declaration,
                            self.cancellation,
                        )?;
                        identity_refused = evidence.is_none();
                        evidence
                    } else {
                        None
                    };
                let draft = 'draft: {
                    if identity_refused {
                        break 'draft None;
                    }
                    let definition = definition_captures
                        .get(&declaration.local_id())
                        .and_then(|captures| select_unique_syntax_fact(captures))
                        .filter(|_| !immediate_function);
                    if definition.is_none() && !anonymous && !doctest_namespace {
                        break 'draft None;
                    }
                    if javascript_bound_constructor
                        && (!definition.is_some_and(|keyword| {
                            keyword.syntax_kind().as_str()
                                == "javascript.bound_function_keyword.definition"
                                && keyword.parent() == Some(declaration.local_id())
                                && keyword.span().start_byte() == declaration.span().start_byte()
                                && text_for(keyword.span()) == Some("function")
                        }) || !parent_declaration.is_some_and(|owner| {
                            declaration_kinds.get(&owner) == Some(&EntityKind::Variable)
                        }))
                    {
                        break 'draft None;
                    }
                    let quoted_interface_name = definition
                        .filter(|name| name.syntax_kind().as_str() == QUOTED_INTERFACE_DEFINITION);
                    if let Some(name) = quoted_interface_name {
                        let owner = declaration
                            .parent()
                            .filter(|owner| Some(*owner) == parent_declaration)
                            .filter(|owner| {
                                materialized_declarations.contains(owner)
                                    && declaration_kinds.get(owner) == Some(&EntityKind::Interface)
                            })
                            .and_then(|owner| {
                                Some((
                                    *facts_by_id.get(&owner)?,
                                    select_unique_syntax_fact(definition_captures.get(&owner)?)?,
                                ))
                            });
                        if self.analyzer.language != SemanticProjectLanguage::TypeScript
                            || !owner.is_some_and(|(interface, owner_name)| {
                                quoted_interface_definition_is_direct(
                                    declaration,
                                    name,
                                    interface,
                                    owner_name,
                                )
                            })
                        {
                            break 'draft None;
                        }
                    }
                    if (typescript_interface_field
                        || typescript_class_field
                        || typescript_alias_field
                        || typescript_variable_field
                        || typescript_function_return_field
                        || typescript_parameter_field)
                        && !definition.is_some_and(|definition| {
                            definition.parent() == Some(declaration.local_id())
                                && definition.syntax_kind().as_str()
                                    == if typescript_parameter_field {
                                        "typescript.parameter_field.property_identifier.definition"
                                    } else if typescript_function_return_field {
                                        "typescript.function_return_field.property_identifier.definition"
                                    } else if typescript_variable_field {
                                        "typescript.variable_field.property_identifier.definition"
                                    } else if typescript_alias_field {
                                        "typescript.alias_field.property_identifier.definition"
                                    } else if typescript_class_field {
                                        "typescript.class_field.property_identifier.definition"
                                    } else {
                                        "typescript.interface_field.property_identifier.definition"
                                    }
                        })
                    {
                        break 'draft None;
                    }
                    let name = if computed_method.is_some() {
                        Some(std::borrow::Cow::Borrowed("<computed-method>"))
                    } else if doctest_namespace {
                        Some(std::borrow::Cow::Borrowed("<doctest>"))
                    } else if anonymous || javascript_bound_constructor {
                        Some(std::borrow::Cow::Borrowed("<anonymous>"))
                    } else if let Some(definition) = quoted_interface_name {
                        let Some(written) = text_for(definition.span()) else {
                            break 'draft None;
                        };
                        let maximum = self.request.limits().ir().max_string_bytes;
                        if written.len() > maximum {
                            break 'draft None;
                        }
                        rootlight_adapter_sdk::decode_ecmascript_string_literal_with_owned_limit(
                            written,
                            maximum,
                            self.cancellation,
                        )?
                        .0
                        .filter(|name| !name.is_empty() && !name.chars().any(char::is_control))
                        .map(std::borrow::Cow::Owned)
                    } else {
                        definition.and_then(|definition| {
                            text_for(definition.span()).and_then(|name| {
                                rootlight_adapter_sdk::structural_captured_name_for_fact(
                                    self.analyzer.language.as_str(),
                                    definition,
                                    name,
                                    self.request.limits().ir().max_string_bytes,
                                )
                            })
                        })
                    };
                    let Some(name) = name else {
                        break 'draft None;
                    };
                    let name = name.as_ref();
                    let declaration_text = text_for(declaration.span())
                        .ok_or_else(|| provider_failure("project-declaration-span"))?;
                    let header = if doctest_namespace {
                        name.to_owned()
                    } else if let Some(method) = &computed_method {
                        text_for(method.parameters)
                            .ok_or_else(|| provider_failure("project-computed-method-parameters"))?
                            .to_owned()
                    } else {
                        declaration_header(self.analyzer.language, declaration_text)
                    };
                    if header.is_empty() {
                        break 'draft None;
                    }
                    let rust_impl_scope = (self.analyzer.language == SemanticProjectLanguage::Rust)
                        .then(|| {
                            enclosing_rust_impl_scope_before_declaration(declaration, &facts_by_id)
                        })
                        .flatten();
                    let scope_identity = if let Some(scope) = rust_impl_scope {
                        let Some(identity) = rust_impl_identities.get(&scope.local_id()).copied()
                        else {
                            break 'draft None;
                        };
                        Some(identity)
                    } else {
                        python_scope.map(|scope| scope.identity)
                    };
                    let declaring_type = rust_impl_scope
                        .and_then(|scope| rust_impl_types.get(&scope.local_id()).cloned())
                        .or_else(|| {
                            parent_declaration
                                .and_then(|parent| declaration_names.get(&parent).cloned())
                        });
                    let is_type_member = parent_declaration
                        .and_then(|parent| declaration_kinds.get(&parent))
                        .is_some_and(|kind| {
                            matches!(
                                kind,
                                EntityKind::Class
                                    | EntityKind::Struct
                                    | EntityKind::Enum
                                    | EntityKind::Trait
                                    | EntityKind::Interface
                                    | EntityKind::Protocol
                            )
                        })
                        || scope_identity.is_some();
                    let visibility = if typescript_parameter_property_field {
                        EntityVisibility::Unknown
                    } else {
                        declaration_visibility(
                            self.analyzer.language,
                            bytes,
                            declaration.span(),
                            &header,
                            name,
                        )
                    };
                    let Some(mut kind) =
                        structural_entity_kind_from_source(declaration, declaration_text)
                    else {
                        break 'draft None;
                    };
                    if is_type_member {
                        kind = structural_type_member_kind(declaration, kind);
                    }
                    let scope_identity = if let Some(method) = &computed_method {
                        Some(rootlight_adapter_sdk::typescript_computed_method_identity(
                            ecmascript_scope,
                            method.source_order,
                        ))
                    } else if is_ecmascript
                        && (kind == EntityKind::Variable
                            || immediate_function
                            || (kind == EntityKind::Field
                                && definition.is_some_and(|name| {
                                    name.syntax_kind().as_str()
                                        == "typescript.type_alias.property_identifier.definition"
                                })))
                    {
                        // Mirror native same-name identity while preserving the first written field.
                        let label = declaration.syntax_kind().as_str();
                        let next = ecmascript_variables
                            .entry((parent_declaration, label.to_owned(), name.to_owned()))
                            .or_default();
                        let position = *next;
                        *next = next.checked_add(1).ok_or(SinkError::AccountingOverflow)?;
                        if kind == EntityKind::Field && position == 0 {
                            ecmascript_scope
                        } else {
                            Some(derive_structural_occurrence_identity(
                                "rootlight.ecmascript-source-declaration/1",
                                ecmascript_scope,
                                label,
                                position,
                            ))
                        }
                    } else if is_ecmascript {
                        ecmascript_scope
                    } else if let Some(bindings) = &rust_bindings {
                        bindings.identity_scope(declaration.local_id(), scope_identity)
                    } else {
                        scope_identity
                    };
                    let signature = if let Some(method) = &computed_method {
                        canonical_symbol_signature(
                            text_for(method.parameters).ok_or_else(|| {
                                provider_failure("project-computed-method-parameters")
                            })?,
                            self.request.limits().ir().max_string_bytes,
                        )
                        .ok_or_else(|| provider_failure("project-computed-method-signature"))?
                    } else if supports_symbol_signature(kind) && !rust_anonymous {
                        signature_captures
                            .get(&declaration.local_id())
                            .and_then(|captures| select_unique_syntax_fact(captures))
                            .and_then(|signature| {
                                let text = text_for(signature.span())?;
                                let maximum = self.request.limits().ir().max_string_bytes;
                                if kind == EntityKind::Constructor
                                    && self.analyzer.language == SemanticProjectLanguage::Dart
                                {
                                    rootlight_adapter_sdk::canonical_dart_constructor_signature(
                                        text,
                                        signature.span(),
                                        definition?.span(),
                                        name,
                                        maximum,
                                    )
                                } else {
                                    canonical_symbol_signature(text, maximum)
                                }
                            })
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let arity = parameter_arity(&signature);
                    let identity_discriminator = if definition.is_some_and(|definition| {
                        definition.syntax_kind().as_str()
                            == "python.doctest_function_scope_name.definition"
                    }) {
                        let Some(identity) =
                            python_scopes.doctest_function_identity(declaration.local_id())
                        else {
                            identity_refused = true;
                            break 'draft None;
                        };
                        Some(identity.to_vec())
                    } else if typescript_parameter_property_field {
                        Some(rootlight_adapter_sdk::TYPESCRIPT_PARAMETER_PROPERTY_FIELD_DISCRIMINATOR.to_vec())
                    } else if kind == EntityKind::Field
                        && parameter_properties
                            .static_fields
                            .contains(&declaration.local_id())
                        && declaration.parent().is_some_and(|owner| {
                            parent_declaration == Some(owner)
                                && declaration_kinds.get(&owner) == Some(&EntityKind::Class)
                        })
                    {
                        // Keep each slot stable when its same-name counterpart comes or goes.
                        Some(
                            rootlight_adapter_sdk::TYPESCRIPT_STATIC_CLASS_FIELD_DISCRIMINATOR
                                .to_vec(),
                        )
                    } else if self.analyzer.language == SemanticProjectLanguage::TypeScript
                        && declaration.syntax_kind().as_str()
                            != "typescript.function_signature.declaration"
                    {
                        let class = parent_declaration
                            .filter(|parent| {
                                declaration_kinds.get(parent) == Some(&EntityKind::Class)
                            })
                            .and_then(|parent| facts_by_id.get(&parent).copied());
                        let own_formals = typescript_identity_formals(
                            declaration.local_id(),
                            signature_captures
                                .get(&declaration.local_id())
                                .map_or(&[], Vec::as_slice),
                            self.cancellation,
                        )?;
                        // Static members and overloads require a direct formal witness;
                        // a normalized public signature alone cannot certify their identity.
                        let identity_formals = own_formals
                            .and_then(|formal| text_for(formal.span()))
                            .and_then(|text| {
                                canonical_symbol_signature(
                                    text,
                                    self.request.limits().ir().max_string_bytes,
                                )
                            })
                            .unwrap_or_default();
                        match typescript_declaration_identity(
                            TypeScriptIdentityFacts {
                                declaration,
                                definition,
                                formals: own_formals,
                                class,
                                full_source: input.source().source_ref().span(),
                            },
                            |id| facts_by_id.get(&id).copied(),
                            text_for,
                            &identity_formals,
                            self.request.limits().ir().max_string_bytes,
                            self.cancellation,
                        )? {
                            TypeScriptDeclarationIdentity::Legacy => {
                                identity_refused = false;
                                None
                            }
                            TypeScriptDeclarationIdentity::Written(bytes) => {
                                identity_refused = false;
                                Some(bytes)
                            }
                            TypeScriptDeclarationIdentity::Unavailable => {
                                identity_refused = true;
                                break 'draft None;
                            }
                        }
                    } else {
                        None
                    };
                    break 'draft Some((
                        definition.map(SyntaxFact::span),
                        quoted_interface_name.map(SyntaxFact::local_id),
                        DeclarationDraft {
                            local_id: declaration.local_id(),
                            file: declaration.span().file(),
                            span: declaration.span(),
                            name: name.to_owned(),
                            header,
                            typescript_bases: typescript_bases
                                .remove(&declaration.local_id())
                                .unwrap_or_default(),
                            python_bases: python_bases
                                .remove(&declaration.local_id())
                                .unwrap_or_default(),
                            python_plain_class: python_plain_classes.contains(&declaration.span()),
                            signature,
                            identity_discriminator,
                            kind,
                            visibility,
                            parent_declaration,
                            formal_owner: signature_owners.owner(declaration.local_id()).and_then(
                                |owner| {
                                    Some((
                                        *scope_symbols.get(&owner)?,
                                        signature_owners.scope_name(owner)?.to_owned(),
                                    ))
                                },
                            ),
                            scope_identity,
                            jsx_written_site: matches!(
                                (self.analyzer.language, declaration.syntax_kind().as_str()),
                                (
                                    SemanticProjectLanguage::JavaScript,
                                    "javascript.jsx_element.declaration"
                                        | "javascript.jsx_attribute.declaration"
                                ) | (
                                    SemanticProjectLanguage::TypeScript,
                                    "typescript.jsx_element.declaration"
                                        | "typescript.jsx_attribute.declaration"
                                )
                            ),
                            declaring_type,
                            arity,
                            is_test: positive_test_declarations.contains(&declaration.local_id())
                                || declaration_is_test(
                                    self.analyzer.language,
                                    self.path_by_file
                                        .get(&declaration.span().file())
                                        .map(String::as_str)
                                        .unwrap_or_default(),
                                    name,
                                ),
                            synthetic: anonymous || doctest_namespace || computed_method.is_some(),
                            computed_method: computed_method.as_ref().map(|method| {
                                ComputedMethodDraft {
                                    name: method.name,
                                    parameters: method.parameters,
                                }
                            }),
                            quoted_interface_name: quoted_interface_name.map(SyntaxFact::span),
                            rust_local,
                            python_local,
                            typescript_class_member: self.analyzer.language
                                == SemanticProjectLanguage::TypeScript
                                && matches!(kind, EntityKind::Field | EntityKind::Method)
                                && parent_declaration
                                    .and_then(|parent| declaration_kinds.get(&parent))
                                    == Some(&EntityKind::Class),
                            typescript_ambient_function: self.analyzer.language
                                == SemanticProjectLanguage::TypeScript
                                && kind == EntityKind::Function
                                && declaration.syntax_kind().as_str()
                                    == "typescript.function_signature.declaration"
                                && parent_declaration
                                    .and_then(|parent| facts_by_id.get(&parent))
                                    .is_some_and(|owner| {
                                        owner.syntax_kind().as_str()
                                            == "typescript.ambient_external_module.declaration"
                                            && owner.span().start_byte()
                                                < declaration.span().start_byte()
                                            && owner.span().end_byte()
                                                > declaration.span().end_byte()
                                    }),
                            named_type_method_definition: definition
                                .filter(|name| {
                                    kind == EntityKind::Method
                                        && declaration.syntax_kind().as_str()
                                            == "typescript.method_signature.declaration"
                                        && name.syntax_kind().as_str()
                                            == "typescript.property_identifier.definition"
                                        && name.parent() == Some(declaration.local_id())
                                        && parent_declaration.is_some_and(|owner| {
                                            materialized_declarations.contains(&owner)
                                                && named_method_kinds
                                                    .get(&declaration.local_id())
                                                    .copied()
                                                    .flatten()
                                                    .is_some_and(|expected| {
                                                        declaration_kinds.get(&owner)
                                                            == Some(&expected)
                                                    })
                                        })
                                })
                                .map(SyntaxFact::span),
                            // Native admission certifies the property's exact named TypeAlias owner.
                            typescript_type_alias_field: self.analyzer.language
                                == SemanticProjectLanguage::TypeScript
                                && kind == EntityKind::Field
                                && declaration.syntax_kind().as_str()
                                    == "typescript.field.declaration"
                                && (declaration.parent() == parent_declaration
                                    || typescript_function_type_return_field)
                                && parent_declaration.is_some_and(|parent| {
                                    declaration_kinds.get(&parent) == Some(&EntityKind::TypeAlias)
                                        && facts_by_id.get(&parent).is_some_and(|owner| {
                                            owner.syntax_kind().as_str()
                                                == "typescript.type_alias.declaration"
                                        })
                                }),
                            typescript_function_type_return_field,
                            typescript_interface_field,
                            // Both forms use the source-owned Field path and its lexical exclusion.
                            typescript_class_field: typescript_class_field
                                || typescript_parameter_property_field,
                            typescript_alias_field,
                            typescript_variable_field,
                            typescript_function_return_field,
                            typescript_parameter_field,
                            typescript_lexical_type_alias: false,
                            typescript_class_expression: self.analyzer.language
                                == SemanticProjectLanguage::TypeScript
                                && kind == EntityKind::Class
                                && declaration.syntax_kind().as_str()
                                    == "typescript.class_expression.declaration",
                            source: source_for_span(input, declaration.span()),
                        },
                    ));
                };
                if let Some((definition_span, quoted_definition, mut draft)) = draft {
                    if let (Some(local_id), Some(span), Some(owner)) = (
                        quoted_definition,
                        draft.quoted_interface_name,
                        draft.parent_declaration,
                    ) {
                        self.budget
                            .expand(1, self.request.limits(), self.cancellation)?;
                        if self
                            .quoted_interface_definitions
                            .insert(
                                span,
                                QuotedInterfaceDefinition {
                                    local_id,
                                    owner,
                                    name: draft.name.clone(),
                                    declaration: draft.source.clone(),
                                },
                            )
                            .is_some()
                        {
                            return Err(provider_failure(
                                "project-quoted-interface-definition-identity",
                            ));
                        }
                    }
                    if is_ecmascript {
                        draft.typescript_lexical_type_alias = self.ecmascript_bindings.insert(
                            &draft,
                            declaration,
                            &facts_by_id,
                            &hoisted_bindings,
                            infer_bindings.get(&declaration.local_id()).copied(),
                            self.cancellation,
                        )?;
                    }
                    let callable_declaration =
                        is_callable_entity_kind(draft.kind).then_some(declaration.local_id());
                    if let Some(definition_span) = definition_span {
                        selected_definition_spans.insert(definition_span);
                    }
                    declaration_kinds.insert(declaration.local_id(), draft.kind);
                    declaration_names.insert(declaration.local_id(), draft.name.clone());
                    if draft.python_local
                        && draft.kind == EntityKind::Variable
                        && let Some(owner) = draft.parent_declaration
                        && matches!(
                            declaration_kinds.get(&owner),
                            Some(EntityKind::Function | EntityKind::Method)
                        )
                        && let Some(owner_fact) = facts_by_id.get(&owner)
                    {
                        self.python_local_targets
                            .entry((draft.file, owner))
                            .or_default()
                            .entry(draft.name.clone())
                            .and_modify(|target| *target = None)
                            .or_insert(Some(PythonLocalTarget {
                                declaration: draft.local_id,
                                source: draft.source.clone(),
                                owner: source_for_span(input, owner_fact.span()),
                                repeated_assignment: declaration.syntax_kind().as_str()
                                    == "python.rebound_local_variable.declaration",
                            }));
                    }
                    if self.analyzer.language == SemanticProjectLanguage::Python
                        && draft.kind == EntityKind::Parameter
                        && declaration.syntax_kind().as_str() == "python.parameter.declaration"
                        && definition_span.is_some()
                        && draft.formal_owner.is_none()
                        && let Some(owner) = draft.parent_declaration
                        && matches!(
                            declaration_kinds.get(&owner),
                            Some(EntityKind::Function | EntityKind::Method | EntityKind::Closure)
                        )
                        && let Some(owner_fact) = facts_by_id.get(&owner)
                    {
                        self.budget
                            .expand(1, self.request.limits(), self.cancellation)?;
                        self.python_formal_targets
                            .entry((draft.file, owner))
                            .or_default()
                            .entry(draft.name.clone())
                            .and_modify(|target| *target = None)
                            .or_insert(Some(PythonLocalTarget {
                                declaration: draft.local_id,
                                source: draft.source.clone(),
                                owner: source_for_span(input, owner_fact.span()),
                                repeated_assignment: false,
                            }));
                    }
                    if self.analyzer.language == SemanticProjectLanguage::TypeScript
                        || draft.jsx_written_site
                        || immediate_function
                    {
                        // Native lowering consumes the lexical discriminator at each
                        // materialized declaration. Reusing it below the retained
                        // container would count an enclosing anonymous scope twice.
                        ecmascript_scopes.insert(declaration.local_id(), None);
                    }
                    self.declarations.push(draft);
                    materialized_declarations.insert(declaration.local_id());
                    nearest_materialized_declaration
                        .insert(declaration.local_id(), Some(declaration.local_id()));
                    let callable = callable_declaration.or(parent_callable);
                    nearest_callable_declaration.insert(declaration.local_id(), callable);
                } else if identity_refused {
                    unavailable_identity_ancestors.insert(declaration.local_id());
                    nearest_materialized_declaration.insert(declaration.local_id(), None);
                    nearest_callable_declaration.insert(declaration.local_id(), None);
                    self.push_source_gap(
                        input,
                        declaration.span(),
                        FactDomain::Entities,
                        "stable-scope-identity-unavailable",
                    )?;
                } else {
                    nearest_materialized_declaration
                        .insert(declaration.local_id(), parent_declaration);
                    nearest_callable_declaration.insert(declaration.local_id(), parent_callable);
                }
            }

            if self.analyzer.language == SemanticProjectLanguage::TypeScript {
                let mut collisions = BTreeSet::new();
                {
                    let mut legacy_groups = BTreeMap::new();
                    for (index, draft) in self.declarations[declaration_start..].iter().enumerate()
                    {
                        check_periodically(index, self.cancellation)?;
                        if draft.kind == EntityKind::Function {
                            let key = (
                                draft.parent_declaration,
                                draft.scope_identity,
                                draft.name.as_str(),
                                draft.signature.as_str(),
                            );
                            let count = legacy_groups.entry(key).or_insert(0usize);
                            *count = count.checked_add(1).ok_or(SinkError::AccountingOverflow)?;
                        }
                    }
                    for (index, draft) in self.declarations[declaration_start..].iter().enumerate()
                    {
                        check_periodically(index, self.cancellation)?;
                        let key = (
                            draft.parent_declaration,
                            draft.scope_identity,
                            draft.name.as_str(),
                            draft.signature.as_str(),
                        );
                        if draft.kind == EntityKind::Function
                            && legacy_groups.get(&key).is_some_and(|count| *count > 1)
                            && facts_by_id.get(&draft.local_id).is_some_and(|fact| {
                                fact.syntax_kind().as_str()
                                    == "typescript.function_signature.declaration"
                            })
                        {
                            collisions.insert(draft.local_id);
                        }
                    }
                }
                // Complete legacy membership is fixed before any certificate can
                // refuse a member. A survivor never retries under a weaker key.
                let mut refused = BTreeSet::new();
                for index in declaration_start..self.declarations.len() {
                    check_periodically(index, self.cancellation)?;
                    let draft = &self.declarations[index];
                    let inherited_refusal = draft
                        .parent_declaration
                        .is_some_and(|parent| refused.contains(&parent));
                    if !inherited_refusal && !collisions.contains(&draft.local_id) {
                        continue;
                    }
                    let local_id = draft.local_id;
                    let span = draft.span;
                    let identity = if inherited_refusal {
                        TypeScriptDeclarationIdentity::Unavailable
                    } else if let Some(declaration) = facts_by_id.get(&local_id).copied() {
                        typescript_declaration_identity(
                            TypeScriptIdentityFacts {
                                declaration,
                                definition: definition_captures
                                    .get(&local_id)
                                    .and_then(|captures| select_unique_syntax_fact(captures)),
                                formals: typescript_identity_formals(
                                    local_id,
                                    signature_captures.get(&local_id).map_or(&[], Vec::as_slice),
                                    self.cancellation,
                                )?,
                                class: None,
                                full_source: input.source().source_ref().span(),
                            },
                            |id| facts_by_id.get(&id).copied(),
                            text_for,
                            &draft.signature,
                            self.request.limits().ir().max_string_bytes,
                            self.cancellation,
                        )?
                    } else {
                        TypeScriptDeclarationIdentity::Unavailable
                    };
                    if let TypeScriptDeclarationIdentity::Written(bytes) = identity {
                        self.declarations[index].identity_discriminator = Some(bytes);
                    } else {
                        refused.insert(local_id);
                        if let Some(definitions) = definition_captures.get(&local_id) {
                            for definition in definitions {
                                selected_definition_spans.remove(&definition.span());
                            }
                        }
                        self.push_source_gap(
                            input,
                            span,
                            FactDomain::Entities,
                            "stable-scope-identity-unavailable",
                        )?;
                    }
                }
                if !refused.is_empty() {
                    self.declarations.retain(|draft| {
                        draft.file != input.source().source_ref().span().file()
                            || !refused.contains(&draft.local_id)
                    });
                    materialized_declarations.retain(|id| !refused.contains(id));
                    declaration_kinds.retain(|id, _| !refused.contains(id));
                    declaration_names.retain(|id, _| !refused.contains(id));
                    for owner in nearest_materialized_declaration
                        .values_mut()
                        .chain(nearest_callable_declaration.values_mut())
                    {
                        if owner.is_some_and(|id| refused.contains(&id)) {
                            *owner = None;
                        }
                    }
                }
            }

            let duplicate_parameter_properties = duplicate_typescript_parameter_properties(
                &self.declarations[declaration_start..],
                &parameter_properties,
                self.cancellation,
            )?;
            if !duplicate_parameter_properties.is_empty() {
                self.declarations.retain(|declaration| {
                    declaration.file != input.source().source_ref().span().file()
                        || !duplicate_parameter_properties.contains(&declaration.local_id)
                });
                materialized_declarations.retain(|id| !duplicate_parameter_properties.contains(id));
            }

            for (fact_index, fact) in facts.iter().enumerate() {
                check_periodically(fact_index, self.cancellation)?;
                if skip_native_shape(fact)
                    || (fact.syntax_kind().as_str() == PARAMETER_PROPERTY_DEFINITION
                        && !fact
                            .parent()
                            .is_some_and(|parent| materialized_declarations.contains(&parent)))
                {
                    continue;
                }
                for &(domain, detail) in rust_binding_gaps(fact)
                    .iter()
                    .chain(structural_preprocessor_context_gaps(fact))
                {
                    self.push_source_gap(input, fact.span(), domain, detail)?;
                }
                if let Some((language, detail)) = formal_binding_context_metadata(fact)
                    && self.analyzer.language == language
                {
                    if matches!(
                        fact.syntax_kind().as_str(),
                        "python.assignment_binding_unavailable.signature"
                            | "python.module_assignment_unavailable.signature"
                    ) {
                        for domain in [
                            FactDomain::Entities,
                            FactDomain::Occurrences,
                            FactDomain::Relations,
                        ] {
                            self.push_source_gap(input, fact.span(), domain, detail)?;
                        }
                    } else {
                        self.push_source_gap(input, fact.span(), FactDomain::Relations, detail)?;
                    }
                }
                match fact.kind() {
                    SyntaxFactKind::Import => {
                        if matches!(
                            fact.syntax_kind().as_str(),
                            "typescript.dynamic_import_literal.import"
                                | "javascript.dynamic_import_literal.import"
                        ) {
                            if let Some(text) = text_for(fact.span()) {
                                let (module, _) = rootlight_adapter_sdk::decode_ecmascript_string_literal_with_owned_limit(
                                    text, self.request.limits().ir().max_string_bytes, self.cancellation,
                                )?;
                                if let Some(module) = module.filter(|value| !value.is_empty()) {
                                    self.budget.expand(
                                        1,
                                        self.request.limits(),
                                        self.cancellation,
                                    )?;
                                    self.dynamic_imports
                                        .try_reserve(1)
                                        .map_err(|_| SinkError::AllocationFailed)?;
                                    self.dynamic_imports.push(DynamicImportDraft {
                                        source: source_for_span(input, fact.span()),
                                        module,
                                        spelling_hash: content_hash(text.as_bytes()),
                                        syntax_kind: fact.syntax_kind().as_str().to_owned(),
                                    });
                                }
                            }
                            continue;
                        }
                        if ecmascript::is_native_import(fact) {
                            if let Some(import) = self.parsed[file_index]
                                .native_imports
                                .remove(&fact.local_id())
                            {
                                self.budget.expand(
                                    import.reference_names.len(),
                                    self.request.limits(),
                                    self.cancellation,
                                )?;
                                let import_index = self.imports.len();
                                self.import_reference_names.extend(
                                    import
                                        .reference_names
                                        .into_iter()
                                        .map(|(span, name)| (span, (import_index, name))),
                                );
                                self.push_import(ImportDraft {
                                    file: fact.span().file(),
                                    span: fact.span(),
                                    source: source_for_span(input, fact.span()),
                                    module: import.module,
                                    bindings: import.bindings,
                                    type_only: import.type_only,
                                })?;
                            } else {
                                self.push_relation_gap(
                                    input,
                                    fact.span(),
                                    "ecmascript-import-evidence-unavailable",
                                )?;
                            }
                            continue;
                        }
                        let Some(text) = text_for(fact.span()) else {
                            continue;
                        };
                        let imports = parse_import(self.analyzer.language, text);
                        if self.analyzer.language == SemanticProjectLanguage::Python
                            && let Some((module, _)) = imports.first()
                        {
                            self.budget
                                .expand(1, self.request.limits(), self.cancellation)?;
                            let file = fact.span().file();
                            self.occurrences.push(OccurrenceDraft {
                                file,
                                name: module.clone(),
                                spelling_hash: content_hash(text.as_bytes()),
                                qualifier: None,
                                call_text: None,
                                arity: None,
                                syntax_kind: PYTHON_IMPORT_STATEMENT.to_owned(),
                                role: OccurrenceRole::ImportUse,
                                enclosing_declaration: fact.parent().and_then(|parent| {
                                    nearest_materialized_declaration
                                        .get(&parent)
                                        .copied()
                                        .flatten()
                                }),
                                enclosing: enclosing_scope(fact, &facts_by_id, &scope_symbols)
                                    .or_else(|| self.module_by_file.get(&file).copied()),
                                source: source_for_span(input, fact.span()),
                            });
                        }
                        if self.analyzer.language == SemanticProjectLanguage::Dart
                            && imports.is_empty()
                        {
                            self.push_relation_gap(
                                input,
                                fact.span(),
                                "dart-library-directive-resolution-unavailable",
                            )?;
                        }
                        for import in imports {
                            self.push_import(ImportDraft {
                                file: fact.span().file(),
                                span: fact.span(),
                                source: source_for_span(input, fact.span()),
                                module: import.0,
                                bindings: import.1,
                                type_only: BTreeSet::new(),
                            })?;
                        }
                    }
                    SyntaxFactKind::Occurrence => {
                        if let Some(parent) = fact.parent().and_then(|id| facts_by_id.get(&id))
                            && let Some(role) = ecmascript::lexical_effect(fact, parent)
                        {
                            self.budget.expand(
                                dynamic_with.len().saturating_add(1),
                                self.request.limits(),
                                self.cancellation,
                            )?;
                            if !dynamic_with
                                .iter()
                                .any(|span| contains_span(*span, fact.span()))
                            {
                                let effects = self
                                    .ecmascript_lexical_effects
                                    .entry(fact.span())
                                    .or_default();
                                if effects.iter().any(|(previous, _)| *previous == role) {
                                    return Err(provider_failure(
                                        "project-lexical-effect-duplicate",
                                    ));
                                }
                                effects.push((role, source_for_span(input, parent.span())));
                            }
                            continue;
                        }
                        let native_invocation = ecmascript::unproved_invocation(fact)
                            || matches!(
                                fact.syntax_kind().as_str(),
                                "javascript.bound_function_constructor.call"
                                    | "ecmascript.immediate_function.call"
                            );
                        if native_invocation
                            && argument_calls.contains(&fact.span())
                            && let Some(scope) =
                                call_lambda(fact, None, &facts_by_id, self.cancellation)?
                            && !immediate_functions.contains(&scope.span())
                            && let std::collections::btree_map::Entry::Vacant(entry) =
                                callback_symbols.entry(scope.local_id())
                        {
                            let span = scope.span();
                            let original = original_callback_scopes.contains(&span);
                            entry.insert(self.materialize_callback(
                                input,
                                span,
                                if original { "" } else { "argument:" },
                                &mut callback_ordinals,
                            )?);
                        }
                        // Native invocations keep their existing dispatch authority.
                        if is_call_name_fact(fact)
                            || ecmascript::references::is_member_path(fact)
                            || ecmascript::unproved_invocation(fact)
                            || ecmascript::unproved_source_effect(fact)
                            || fact.syntax_kind().as_str()
                                == "javascript.bound_function_constructor.call"
                        {
                            continue;
                        }
                        let Some(observed_text) = text_for(fact.span()) else {
                            continue;
                        };
                        let call = is_call_fact(fact);
                        let python_effect =
                            if self.analyzer.language == SemanticProjectLanguage::Python {
                                python_written_effect_role(fact.syntax_kind().as_str())
                            } else {
                                None
                            };
                        let terminal_name = terminal_call_names
                            .get(&fact.local_id())
                            .and_then(|terminal| facts_by_id.get(terminal))
                            .and_then(|terminal| text_for(terminal.span()));
                        let augmentation_definition = self.analyzer.language
                            == SemanticProjectLanguage::TypeScript
                            && fact.syntax_kind().as_str()
                                == "typescript.module_augmentation_name.definition"
                            && selected_definition_spans.contains(&fact.span());
                        let quoted_interface_definition =
                            fact.syntax_kind().as_str() == QUOTED_INTERFACE_DEFINITION;
                        let bound_function_keyword = fact.syntax_kind().as_str()
                            == "javascript.bound_function_keyword.definition"
                            && selected_definition_spans.contains(&fact.span());
                        let public_name = if bound_function_keyword {
                            Some("<anonymous>".to_owned())
                        } else if quoted_interface_definition {
                            self.quoted_interface_definitions
                                .get(&fact.span())
                                .filter(|proof| proof.local_id == fact.local_id())
                                .map(|proof| proof.name.clone())
                        } else if augmentation_definition {
                            rootlight_adapter_sdk::typescript_module_augmentation_name(
                                observed_text,
                                self.request.limits().ir().max_string_bytes,
                                self.cancellation,
                            )?
                        } else if fact.syntax_kind().as_str() == COMPUTED_METHOD_DEFINITION {
                            Some("<computed-method>".to_owned())
                        } else if matches!(
                            fact.syntax_kind().as_str(),
                            "typescript.export_name.reference" | "javascript.export_name.reference"
                        ) {
                            ecmascript::exports::export_name(
                                bytes,
                                fact.span(),
                                self.request.limits().ir().max_string_bytes,
                                self.cancellation,
                            )?
                        } else {
                            None
                        };
                        let member = if call
                            || ecmascript::references::is_member_name(fact.syntax_kind().as_str())
                        {
                            member_paths
                                .get(&fact.span().end_byte())
                                .copied()
                                .flatten()
                                .filter(|span| contains_span(*span, fact.span()))
                                .and_then(text_for)
                                .map(|text| {
                                    ecmascript::references::parse_member_path(
                                        text,
                                        self.request.limits().ir().max_string_bytes,
                                        self.cancellation,
                                    )
                                })
                                .transpose()?
                                .flatten()
                        } else {
                            None
                        };
                        let ecmascript_name = matches!(
                            self.analyzer.language,
                            SemanticProjectLanguage::JavaScript
                                | SemanticProjectLanguage::TypeScript
                        )
                        .then(|| {
                            canonical_ecmascript_identifier(
                                if call {
                                    terminal_name.unwrap_or(observed_text)
                                } else {
                                    observed_text
                                },
                                self.request.limits().ir().max_string_bytes,
                            )
                        })
                        .flatten();
                        let rust_name = (self.analyzer.language == SemanticProjectLanguage::Rust)
                            .then(|| {
                                rootlight_adapter_sdk::canonical_rust_identifier(
                                    if call {
                                        terminal_name.unwrap_or(observed_text)
                                    } else {
                                        observed_text
                                    },
                                    self.request.limits().ir().max_string_bytes,
                                )
                            })
                            .flatten();
                        let rust_path = (self.analyzer.language == SemanticProjectLanguage::Rust
                            && fact.syntax_kind().as_str() == "rust.scoped_call.scoped_call")
                            .then(|| {
                                rust_modules::path_name(
                                    observed_text,
                                    self.request.limits().ir().max_string_bytes,
                                )
                            })
                            .flatten();
                        let parsed_name = if python_effect.is_some()
                            || matches!(
                                fact.syntax_kind().as_str(),
                                "rust.generic_call.call"
                                    | "python.computed_callee.call"
                                    | "python.generic_origin.call"
                                    | "python.returned_function.call"
                                    | "python.doctest_callee.call"
                                    | "python.doctest_generic_origin.call"
                                    | "python.doctest_returned_function.call"
                                    | "python.doctest_module_callee.call"
                            ) {
                            // Keep the entire expression as source evidence for this site.
                            Some(ParsedOccurrenceName {
                                name: observed_text,
                                qualifier: None,
                            })
                        } else if let Some(name) = public_name.as_deref() {
                            Some(ParsedOccurrenceName {
                                name,
                                qualifier: None,
                            })
                        } else if let Some((qualifier, name)) = &member {
                            Some(ParsedOccurrenceName {
                                name,
                                qualifier: Some(qualifier),
                            })
                        } else if let Some((qualifier, name)) = &rust_path {
                            Some(ParsedOccurrenceName {
                                name,
                                qualifier: Some(qualifier),
                            })
                        } else if let Some(name) = rust_name.as_deref() {
                            Some(ParsedOccurrenceName {
                                name,
                                qualifier: call
                                    .then(|| {
                                        terminal_name.and_then(|terminal| {
                                            call_receiver(observed_text, terminal)
                                        })
                                    })
                                    .flatten(),
                            })
                        } else if let Some(name) = ecmascript_name.as_deref() {
                            Some(ParsedOccurrenceName {
                                name,
                                qualifier: if call {
                                    terminal_name
                                        .and_then(|terminal| call_receiver(observed_text, terminal))
                                } else {
                                    None
                                },
                            })
                        } else if matches!(
                            self.analyzer.language,
                            SemanticProjectLanguage::JavaScript
                                | SemanticProjectLanguage::TypeScript
                        ) {
                            None
                        } else if call {
                            terminal_name
                                .and_then(|name| {
                                    let parsed = if self.analyzer.language
                                        == SemanticProjectLanguage::Dart
                                    {
                                        dart::call_name(name).map(|(name, qualifier)| {
                                            ParsedOccurrenceName { name, qualifier }
                                        })
                                    } else {
                                        occurrence_name(name, true)
                                    };
                                    parsed.map(|parsed| ParsedOccurrenceName {
                                        name: parsed.name,
                                        qualifier: parsed
                                            .qualifier
                                            .or_else(|| call_receiver(observed_text, parsed.name)),
                                    })
                                })
                                .or_else(|| occurrence_name(observed_text, true))
                        } else {
                            occurrence_name(observed_text, false)
                        };
                        let Some(parsed_name) = parsed_name else {
                            continue;
                        };
                        if self.analyzer.language == SemanticProjectLanguage::Go
                            && fact.syntax_kind().as_str() == "go.package_identifier.definition"
                        {
                            match self.package_by_file.entry(fact.span().file()) {
                                std::collections::btree_map::Entry::Vacant(entry) => {
                                    entry.insert(parsed_name.name.to_owned());
                                }
                                std::collections::btree_map::Entry::Occupied(entry)
                                    if entry.get() == parsed_name.name => {}
                                std::collections::btree_map::Entry::Occupied(_) => {
                                    return Err(provider_failure("go-package-scope"));
                                }
                            }
                        }
                        let in_import = self.imports.iter().any(|import| {
                            import.file == fact.span().file()
                                && contains_span(import.span, fact.span())
                        });
                        let nearest_declaration = fact.parent().and_then(|parent| {
                            nearest_materialized_declaration
                                .get(&parent)
                                .copied()
                                .flatten()
                        });
                        // A written JSX name and its lexical component use can share a span.
                        let jsx_component_use = matches!(
                            fact.syntax_kind().as_str(),
                            "typescript.identifier.reference" | "javascript.identifier.reference"
                        ) && nearest_declaration
                            .and_then(|owner| declaration_kinds.get(&owner))
                            == Some(&EntityKind::MarkupElement);
                        let python_lexical_import = in_import
                            && fact.syntax_kind().as_str() == PYTHON_IMPORT_BINDING
                            && selected_definition_spans.contains(&fact.span());
                        let role = if let Some(role) = python_effect {
                            role
                        } else if python_lexical_import {
                            OccurrenceRole::ImportUse
                        } else if selected_definition_spans.contains(&fact.span())
                            && !jsx_component_use
                        {
                            OccurrenceRole::Definition
                        } else if in_import {
                            OccurrenceRole::ImportUse
                        } else if call {
                            OccurrenceRole::CallSite
                        } else if matches!(
                            fact.syntax_kind().as_str(),
                            "python.type_parameter_use.reference"
                                | "typescript.type_identifier.reference"
                                | "rust.type_identifier.reference"
                                | "typescript.type_member_name.reference"
                                | "typescript.type_export_local.reference"
                                | "javascript.type_export_local.reference"
                        ) {
                            OccurrenceRole::TypeUse
                        } else {
                            OccurrenceRole::Reference
                        };
                        // A local declaration can contain a call without being its
                        // executable owner; call graphs must retain the callable scope.
                        // Parser recovery can leave the parent-first cache incomplete,
                        // so the bounded ancestry walk provides the same exact fallback.
                        let scoped_module_binding =
                            matches!(
                                fact.syntax_kind().as_str(),
                                "python.module_context_read.reference"
                                    | "python.module_read.reference"
                                    | "python.module_context_value_read.reference"
                                    | "python.module_context_write.reference"
                            ) && self.python_scope_targets.contains_key(&(fact.span(), role));
                        let import_annotation_owner =
                            rootlight_adapter_sdk::python_import_annotation_role(
                                fact.syntax_kind().as_str(),
                            )
                            .and_then(|_| self.python_scope_targets.get(&(fact.span(), role)))
                            .and_then(|definition| facts_by_id.get(definition))
                            .and_then(|definition| {
                                enclosing_callable_declaration(
                                    definition,
                                    &facts_by_id,
                                    &declaration_kinds,
                                )
                            });
                        let label = fact.syntax_kind().as_str();
                        let nested_doctest_site = label.starts_with("python.doctest_nested_");
                        let written_site_owner = python_scopes
                            .written_site_owner(fact.local_id())
                            .filter(|owner| {
                                matches!(
                                    role,
                                    OccurrenceRole::CallSite
                                        | OccurrenceRole::Read
                                        | OccurrenceRole::Reference
                                ) && owner.is_none_or(|id| declaration_kinds.contains_key(&id))
                            });
                        let python_written_owner = scoped_module_binding
                            || python_lexical_import
                            || import_annotation_owner.is_some()
                            || python_effect.is_some()
                            || rootlight_adapter_sdk::python_receiver_field_role(
                                fact.syntax_kind().as_str(),
                            )
                            .is_some()
                            || (matches!(
                                role,
                                OccurrenceRole::Reference | OccurrenceRole::CallSite
                            ) && self
                                .python_scope_targets
                                .get(&(fact.span(), OccurrenceRole::Read))
                                .and_then(|declaration| declaration_kinds.get(declaration))
                                .is_some_and(|kind| {
                                    matches!(kind, EntityKind::Function | EntityKind::Class)
                                }))
                            || fact.syntax_kind().as_str()
                                == "python.module_context_read.reference"
                            || matches!(
                                label,
                                "python.qualified_call.call"
                                    | rootlight_adapter_sdk::PYTHON_MODULE_MEMBER_CALL
                            )
                            || written_site_owner.is_some()
                            || nested_doctest_site;
                        let doctest_site =
                            rootlight_adapter_sdk::python_doctest_binding_role(label).is_some()
                                || matches!(
                                    label,
                                    "python.doctest_callee.call"
                                        | "python.doctest_generic_origin.call"
                                        | "python.doctest_returned_function.call"
                                        | "python.doctest_module_callee.call"
                                );
                        let doctest_owner = if doctest_site && !nested_doctest_site {
                            enclosing_declaration_matching(
                                fact,
                                &facts_by_id,
                                &declaration_kinds,
                                |kind| kind == EntityKind::Namespace,
                            )
                            .filter(|id| {
                                facts_by_id.get(id).is_some_and(|scope| {
                                    scope.syntax_kind().as_str()
                                        == "python.doctest_namespace.declaration"
                                })
                            })
                        } else {
                            None
                        };
                        let enclosing_declaration = if let Some(owner) = written_site_owner {
                            owner
                        } else if doctest_owner.is_some() {
                            doctest_owner
                        } else if import_annotation_owner.is_some() {
                            import_annotation_owner
                        } else if scoped_module_binding {
                            None
                        } else if python_written_owner {
                            enclosing_declaration_matching(
                                fact,
                                &facts_by_id,
                                &declaration_kinds,
                                |kind| kind == EntityKind::Class || is_callable_entity_kind(kind),
                            )
                        } else if role == OccurrenceRole::CallSite
                            || matches!(
                                fact.syntax_kind().as_str(),
                                "python.local_read.reference"
                                    | "python.local_iteration_read.reference"
                                    | "python.captured_formal_read.reference"
                                    | "python.captured_local_read.reference"
                                    | PYTHON_FORMAL_REFERENCE
                            )
                            || (self.analyzer.language == SemanticProjectLanguage::Go
                                && fact.syntax_kind().as_str() == "go.function_value.reference")
                        {
                            fact.parent()
                                .and_then(|parent| {
                                    nearest_callable_declaration.get(&parent).copied().flatten()
                                })
                                .or_else(|| {
                                    enclosing_callable_declaration(
                                        fact,
                                        &facts_by_id,
                                        &declaration_kinds,
                                    )
                                })
                                .or(nearest_declaration)
                        } else {
                            nearest_declaration
                        };
                        let class_base = python_base_owners
                            .get(&fact.span())
                            .copied()
                            .filter(|class| enclosing_declaration == Some(*class))
                            .filter(|_| {
                                matches!(role, OccurrenceRole::Read | OccurrenceRole::Reference)
                            });
                        let enclosing_declaration = if let Some(class) = class_base {
                            facts_by_id
                                .get(&class)
                                .and_then(|class| class.parent())
                                .and_then(|parent| nearest_materialized_declaration.get(&parent))
                                .copied()
                                .flatten()
                        } else if role == OccurrenceRole::Definition {
                            enclosing_declaration
                        } else {
                            python_scopes.evaluation_owner(enclosing_declaration, fact.span())
                        };
                        let module = self.module_by_file.get(&fact.span().file()).copied();
                        let enclosing = if python_written_owner
                            || (class_base.is_some() && enclosing_declaration.is_none())
                        {
                            module
                        } else {
                            enclosing_scope(fact, &facts_by_id, &scope_symbols).or(module)
                        };
                        let legacy_call = fact.syntax_kind().as_str()
                            == "typescript.direct_module_call_site.call";
                        let argument_call = argument_calls.contains(&fact.span());
                        if role == OccurrenceRole::CallSite && (legacy_call || argument_call) {
                            let owner = enclosing_declaration.filter(|owner| {
                                declaration_kinds
                                    .get(owner)
                                    .is_some_and(|kind| is_callable_entity_kind(*kind))
                            });
                            if (argument_call || owner.is_some())
                                && let Some(scope) =
                                    call_lambda(fact, owner, &facts_by_id, self.cancellation)?
                            {
                                let caller = scope.span();
                                if (argument_call || callback_captures.contains(&fact.span()))
                                    && !immediate_functions.contains(&caller)
                                {
                                    let symbol = if let Some(symbol) =
                                        callback_symbols.get(&scope.local_id())
                                    {
                                        *symbol
                                    } else {
                                        let original = original_callback_scopes.contains(&caller)
                                            || callback_captures.contains(&fact.span());
                                        let symbol = self.materialize_callback(
                                            input,
                                            caller,
                                            if original { "" } else { "argument:" },
                                            &mut callback_ordinals,
                                        )?;
                                        callback_symbols.insert(scope.local_id(), symbol);
                                        symbol
                                    };
                                    self.budget.expand(
                                        1,
                                        self.request.limits(),
                                        self.cancellation,
                                    )?;
                                    self.typescript_callback_owners.insert(fact.span(), symbol);
                                } else if legacy_call {
                                    self.push_source_gap(
                                        input,
                                        fact.span(),
                                        FactDomain::Relations,
                                        "typescript-callable-owner-unmaterialized",
                                    )?;
                                }
                            }
                        }
                        if role != OccurrenceRole::Definition
                            && let Some(bindings) = &rust_bindings
                        {
                            let macro_extent = rust_macro_extents
                                .partition_point(|(start, _)| *start <= fact.span().start_byte())
                                .checked_sub(1)
                                .and_then(|index| rust_macro_extents.get(index))
                                .is_some_and(|(_, end)| *end >= fact.span().end_byte());
                            if macro_extent {
                                self.rust_bindings.insert((fact.span(), role), None);
                            } else {
                                if role == OccurrenceRole::CallSite
                                    && let Some(proof) = bindings.direct_call(
                                        fact,
                                        observed_text,
                                        self.cancellation,
                                    )?
                                    && let Some(definition) = facts_by_id.get(&proof.definition)
                                {
                                    self.rust_direct_calls.insert(
                                        fact.span(),
                                        RustDirectCallDraft {
                                            declaration: proof.declaration,
                                            definition: definition.span(),
                                            canonical_name: proof.canonical_name,
                                        },
                                    );
                                }
                                match bindings.lookup(fact, parsed_name.name, self.cancellation)? {
                                    RustBindingLookup::Definition(definition) => {
                                        self.rust_bindings.insert(
                                            (fact.span(), role),
                                            bindings.definition_declaration(definition),
                                        );
                                    }
                                    RustBindingLookup::Blocked => {
                                        self.rust_bindings.insert((fact.span(), role), None);
                                    }
                                    RustBindingLookup::NotLocal => {}
                                }
                            }
                        }
                        let draft = OccurrenceDraft {
                            file: fact.span().file(),
                            name: parsed_name.name.to_owned(),
                            spelling_hash: content_hash(
                                if self.analyzer.language == SemanticProjectLanguage::Rust
                                    || fact.syntax_kind().as_str() == COMPUTED_METHOD_DEFINITION
                                    || augmentation_definition
                                    || quoted_interface_definition
                                    || bound_function_keyword
                                {
                                    observed_text.as_bytes()
                                } else {
                                    parsed_name.name.as_bytes()
                                },
                            ),
                            qualifier: parsed_name.qualifier.map(str::to_owned),
                            call_text: call.then(|| observed_text.to_owned()),
                            arity: call.then(|| call_arity(observed_text)).flatten(),
                            syntax_kind: fact.syntax_kind().as_str().to_owned(),
                            role,
                            enclosing_declaration,
                            enclosing,
                            source: source_for_span(input, fact.span()),
                        };
                        if let Some(lambda) = python_scopes.direct_lambda(fact.local_id()) {
                            self.python_scope_targets
                                .insert((fact.span(), OccurrenceRole::CallSite), lambda);
                        }
                        if let Some((_, imported)) = self.import_reference_names.get(&fact.span())
                            && ((role == OccurrenceRole::ImportUse
                                && matches!(
                                    fact.syntax_kind().as_str(),
                                    "typescript.import_name.reference"
                                        | "javascript.import_name.reference"
                                ))
                                || (role == OccurrenceRole::Definition
                                    && enclosing_declaration.is_some_and(|owner| {
                                        declaration_kinds.get(&owner) == Some(&EntityKind::Import)
                                    })))
                            && materialized_import_names.insert(fact.span())
                        {
                            // One native field may also define the local Import;
                            // its remote module roles retain separate targets.
                            self.budget.expand(
                                if role == OccurrenceRole::Definition {
                                    2
                                } else {
                                    1
                                },
                                self.request.limits(),
                                self.cancellation,
                            )?;
                            let reference = OccurrenceDraft {
                                name: imported.clone(),
                                spelling_hash: content_hash(imported.as_bytes()),
                                syntax_kind: format!(
                                    "{}.import_name.reference",
                                    self.analyzer.language.as_str()
                                ),
                                role: OccurrenceRole::Reference,
                                enclosing_declaration: None,
                                ..draft.clone()
                            };
                            if role == OccurrenceRole::Definition {
                                self.occurrences.push(OccurrenceDraft {
                                    role: OccurrenceRole::ImportUse,
                                    ..reference.clone()
                                });
                            }
                            self.occurrences.push(reference);
                        }
                        self.occurrences.push(draft);
                    }
                    _ => {}
                }
            }
            // A complete native witness still identifies the callback when
            // the project consumes the member path without emitting that CallSite.
            for (scope, span) in argument_scopes {
                self.cancellation.check()?;
                if !callback_symbols.contains_key(&scope) && !immediate_functions.contains(&span) {
                    let prefix = if original_callback_scopes.contains(&span) {
                        ""
                    } else {
                        "argument:"
                    };
                    self.materialize_callback(input, span, prefix, &mut callback_ordinals)?;
                    written_callables.remove(&span);
                }
            }
            if !written_callables.is_empty() {
                for (index, scope) in facts.iter().enumerate() {
                    check_periodically(index, self.cancellation)?;
                    let span = scope.span();
                    if TypeScriptLambdaScopes::is_lambda(scope)
                        && let Some(prefix) = written_callables.remove(&span)
                        && !callback_symbols.contains_key(&scope.local_id())
                        && !immediate_functions.contains(&span)
                    {
                        self.materialize_callback(input, span, prefix, &mut callback_ordinals)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn materialize_callback(
        &mut self,
        input: &ProjectSourceInput<'_>,
        span: SourceSpan,
        identity_prefix: &'static str,
        ordinals: &mut BTreeMap<(&'static str, ContentHash), u64>,
    ) -> Result<SymbolId, AdapterError> {
        let name = "<anonymous>";
        let body = source_text(input.source().bytes(), span)
            .ok_or_else(|| provider_failure("project-typescript-callback-source"))?;
        let digest = content_hash(body.as_bytes());
        let ordinal = ordinals.entry((identity_prefix, digest)).or_default();
        let discriminator = format!("{identity_prefix}{digest}:{ordinal}");
        *ordinal = ordinal
            .checked_add(1)
            .ok_or(SinkError::AccountingOverflow)?;
        let module = self.module_for(input)?;
        let container = ContainerRef::Entity(module);
        let claim = self.symbol_claim(EntityKind::Closure, container, name, &discriminator, None);
        let source = source_for_span(input, span);
        let provenance = self.provenance_for(input)?;
        let mut flags = generated_flag(input.is_generated());
        flags.push(EntityFlag::Synthetic);
        self.push_record(IrRecord::Entity(EntityRecord {
            id: claim.symbol,
            repository: source.repository(),
            generation: source.generation(),
            kind: EntityKind::Closure,
            language: self.analyzer.language.as_str().to_owned(),
            tier: STRUCTURAL_TIER,
            canonical_name: name.to_owned(),
            display_name: name.to_owned(),
            qualified_name: format!("{}::{name}@{discriminator}", input.source().path().as_str()),
            container: Some(container),
            visibility: EntityVisibility::Private,
            flags,
            provenance,
            evidence: direct_evidence(source.clone()),
        }))?;
        self.push_record(IrRecord::Extension(
            new_symbol_identity_claim_envelope(
                &claim,
                source.generation(),
                provenance,
                source.clone(),
            )
            .map_err(|_| provider_failure("project-typescript-callback-identity"))?,
        ))?;
        self.state_mut(input)?.increment(FactDomain::Entities)?;
        self.state_mut(input)?.increment(FactDomain::Extensions)?;
        self.push_relation(
            span.file(),
            RelationEndpoint::Entity(module),
            RelationPredicate::Contains,
            RelationEndpoint::Entity(claim.symbol),
            EXACT_CONFIDENCE,
            EvidenceKind::Syntax,
            source,
        )?;
        Ok(claim.symbol)
    }

    fn materialize_entities(&mut self) -> Result<(), AdapterError> {
        let mut materialized_symbols = self
            .entities
            .iter()
            .map(|entity| entity.symbol)
            .collect::<BTreeSet<_>>();
        let mut qualified_by_declaration = BTreeMap::<(FileId, u64), String>::new();
        let mut computed_method_owned_symbols = BTreeSet::new();
        let structural_containers = self
            .entities
            .iter()
            .filter(|entity| matches!(entity.kind, EntityKind::Module | EntityKind::Namespace))
            .cloned()
            .collect::<Vec<_>>();
        for entity in structural_containers {
            let subject = if entity.kind == EntityKind::Module {
                RelationEndpoint::File(entity.file)
            } else {
                RelationEndpoint::Entity(
                    self.module_by_file
                        .get(&entity.file)
                        .copied()
                        .ok_or_else(|| provider_failure("project-module"))?,
                )
            };
            self.push_relation(
                entity.file,
                subject,
                RelationPredicate::Contains,
                RelationEndpoint::Entity(entity.symbol),
                EXACT_CONFIDENCE,
                EvidenceKind::Syntax,
                entity.source,
            )?;
        }

        let mut jsx_sites = BTreeMap::<_, u64>::new();
        for index in 0..self.declarations.len() {
            check_periodically(index, self.cancellation)?;
            let draft = self.declarations[index].clone();
            let direct_parent = draft.parent_declaration.and_then(|parent| {
                self.symbol_by_declaration
                    .get(&(draft.file, parent))
                    .copied()
            });
            let method_parameter_materialized = if draft.typescript_parameter_field {
                let mut raw_facts = &[][..];
                for (index, parsed) in self.parsed.iter().enumerate() {
                    check_periodically(index, self.cancellation)?;
                    if parsed.input.source().source_ref().span().file() == draft.file {
                        raw_facts = parsed.facts.as_slice();
                        break;
                    }
                }
                match typescript_method_parameter_drafts(
                    &draft,
                    &self.declarations,
                    raw_facts,
                    self.cancellation,
                )? {
                    TypeScriptMethodParameterOwner::Legacy => true,
                    TypeScriptMethodParameterOwner::Unavailable => false,
                    TypeScriptMethodParameterOwner::Method { parameter, method } => {
                        let method_symbol = self
                            .symbol_by_declaration
                            .get(&(draft.file, method.local_id))
                            .copied();
                        if let (Some(parameter_symbol), Some(method_symbol)) =
                            (direct_parent, method_symbol)
                        {
                            typescript_method_parameter_materialized(
                                &self.records,
                                TypeScriptOwnerSource {
                                    symbol: parameter_symbol,
                                    source: &parameter.source,
                                },
                                TypeScriptOwnerSource {
                                    symbol: method_symbol,
                                    source: &method.source,
                                },
                                self.cancellation,
                            )?
                        } else {
                            false
                        }
                    }
                }
            } else {
                true
            };
            if (draft.typescript_function_type_return_field
                || draft.typescript_interface_field
                || draft.quoted_interface_name.is_some()
                || draft.typescript_class_field
                || draft.typescript_alias_field
                || draft.typescript_variable_field
                || draft.typescript_function_return_field
                || draft.typescript_parameter_field)
                && (!direct_parent.is_some_and(|parent| materialized_symbols.contains(&parent))
                    || !method_parameter_materialized)
            {
                let input = self.input_for_file(draft.file)?.clone();
                for domain in [
                    FactDomain::Entities,
                    FactDomain::Occurrences,
                    FactDomain::Relations,
                ] {
                    self.push_source_gap(
                        &input,
                        draft.span,
                        domain,
                        if draft.typescript_function_type_return_field {
                            "typescript-function-type-return-field-owner-unavailable"
                        } else if draft.typescript_parameter_field {
                            "typescript-parameter-field-owner-unavailable"
                        } else if draft.typescript_function_return_field {
                            "typescript-function-return-field-owner-unavailable"
                        } else if draft.typescript_variable_field {
                            "typescript-variable-field-owner-unavailable"
                        } else if draft.typescript_alias_field {
                            "typescript-alias-field-owner-unavailable"
                        } else if draft.typescript_class_field {
                            "typescript-class-field-owner-unavailable"
                        } else {
                            "typescript-interface-field-owner-unavailable"
                        },
                    )?;
                }
                continue;
            }
            let container = draft
                .formal_owner
                .as_ref()
                .map(|(owner, _)| *owner)
                .or(direct_parent)
                .map(ContainerRef::Entity)
                .or_else(|| {
                    uses_explicit_file_module(self.analyzer.language)
                        .then(|| {
                            self.module_by_file
                                .get(&draft.file)
                                .copied()
                                .map(ContainerRef::Entity)
                        })
                        .flatten()
                })
                .unwrap_or(ContainerRef::File(draft.file));
            let mut scope_identity = draft.scope_identity;
            if draft.jsx_written_site {
                // Distinct written sites can share a semantic container and name.
                // Keep the existing identity for each first occurrence.
                let kind = rootlight_ir::entity_kind_identity_label(draft.kind);
                let next = jsx_sites
                    .entry((container, scope_identity, kind, draft.name.clone()))
                    .or_default();
                let position = *next;
                *next = next.checked_add(1).ok_or(SinkError::AccountingOverflow)?;
                if position > 0 {
                    scope_identity = Some(derive_structural_occurrence_identity(
                        "rootlight.project-ecmascript-jsx-written-site/1",
                        scope_identity,
                        kind,
                        position,
                    ));
                }
            }
            let claim = self.symbol_claim_with_discriminator(
                draft.kind,
                container,
                &draft.name,
                draft
                    .identity_discriminator
                    .as_deref()
                    .unwrap_or(draft.signature.as_bytes()),
                scope_identity,
            );
            let symbol = claim.symbol;
            let computed_method_owned = draft.computed_method.is_some()
                || direct_parent
                    .is_some_and(|parent| computed_method_owned_symbols.contains(&parent));
            if computed_method_owned {
                // Follow actual body containers, never the outer key evaluation scope.
                computed_method_owned_symbols.insert(symbol);
            }
            if draft.rust_local {
                self.rust_local_symbols.insert(symbol);
            }
            if draft.python_local {
                self.python_local_symbols.insert(symbol);
            }
            if draft.python_plain_class {
                self.python_plain_classes.insert(symbol);
            }
            if self.analyzer.language == SemanticProjectLanguage::Python
                && draft.kind == EntityKind::Method
                && let Some(owner) = direct_parent
            {
                self.python_method_owners.insert(symbol, owner);
            }
            if self.analyzer.language == SemanticProjectLanguage::Python
                && draft.parent_declaration.is_none()
                && matches!(draft.kind, EntityKind::Function | EntityKind::Class)
            {
                self.python_module_callables.insert(symbol);
            }
            if draft.typescript_class_expression
                || draft.computed_method.is_some()
                || draft.typescript_type_alias_field
                || draft.typescript_interface_field
                || draft.quoted_interface_name.is_some()
                || draft.typescript_class_field
                || draft.typescript_alias_field
                || draft.typescript_variable_field
                || draft.typescript_function_return_field
                || draft.typescript_parameter_field
                || draft.typescript_lexical_type_alias
            {
                self.typescript_owner_bound_symbols.insert(symbol);
            }
            let state = self
                .states
                .get(&draft.file)
                .ok_or_else(|| provider_failure("project-file-state"))?;
            let qualified_name = if let Some((_, owner)) = &draft.formal_owner {
                format!("{}::{owner}::{}", state.path, draft.name)
            } else {
                draft
                    .parent_declaration
                    .and_then(|parent| qualified_by_declaration.get(&(draft.file, parent)))
                    .map_or_else(
                        || format!("{}::{}", state.path, draft.name),
                        |parent| format!("{parent}::{}", draft.name),
                    )
            };
            self.symbol_by_declaration
                .insert((draft.file, draft.local_id), symbol);
            qualified_by_declaration.insert((draft.file, draft.local_id), qualified_name.clone());
            // Resolution needs every declaration span even when repeated
            // declarations intentionally share one public stable entity.
            self.entities.push(SemanticEntity {
                symbol,
                name: draft.name.clone(),
                kind: draft.kind,
                visibility: draft.visibility,
                declaring_type: draft.declaring_type.clone(),
                arity: draft.arity,
                is_test: draft.is_test,
                file: draft.file,
                span: draft.span,
                source: draft.source.clone(),
            });
            if !materialized_symbols.insert(symbol) {
                continue;
            }
            let provenance = state.provenance;
            let mut flags = generated_flag(self.input_for_file(draft.file)?.is_generated());
            if draft.is_test {
                flags.push(EntityFlag::Test);
            }
            if draft.synthetic {
                flags.push(EntityFlag::Synthetic);
            }
            self.push_record(IrRecord::Entity(EntityRecord {
                id: symbol,
                repository: draft.source.repository(),
                generation: draft.source.generation(),
                kind: draft.kind,
                language: self.analyzer.language.as_str().to_owned(),
                tier: STRUCTURAL_TIER,
                canonical_name: draft.name.clone(),
                display_name: if let Some((span, error)) = draft
                    .computed_method
                    .map(|method| (method.name, "project-computed-method-name"))
                    .or(draft
                        .quoted_interface_name
                        .map(|span| (span, "project-quoted-interface-name")))
                {
                    source_text(self.input_for_file(draft.file)?.source().bytes(), span)
                        .ok_or_else(|| provider_failure(error))?
                        .to_owned()
                } else {
                    draft.name.clone()
                },
                qualified_name,
                container: Some(container),
                visibility: draft.visibility,
                flags,
                provenance,
                evidence: direct_evidence(draft.source.clone()),
            }))?;
            self.push_record(IrRecord::Extension(
                new_symbol_identity_claim_envelope(
                    &claim,
                    draft.source.generation(),
                    provenance,
                    draft.source.clone(),
                )
                .map_err(|_| provider_failure("project-symbol-identity-claim"))?,
            ))?;
            let input = self.input_for_file(draft.file)?;
            let header_bytes = if matches!(input.encoding().as_str(), "utf-16le" | "utf-16be") {
                draft
                    .header
                    .encode_utf16()
                    .count()
                    .checked_mul(2)
                    .ok_or_else(|| provider_failure("project-signature-length"))?
            } else {
                draft.header.len()
            };
            let signature_span = if let Some(method) = draft.computed_method {
                method.parameters
            } else {
                SourceSpan::new(
                    draft.file,
                    draft.span.start_byte(),
                    draft
                        .span
                        .start_byte()
                        .checked_add(
                            u64::try_from(header_bytes)
                                .map_err(|_| provider_failure("project-signature-length"))?,
                        )
                        .ok_or_else(|| provider_failure("project-signature-length"))?,
                )
                .map_err(|_| provider_failure("project-signature-span"))?
            };
            let signature_source = source_for_span(input, signature_span);
            let lexical = LexicalEvidenceV1::from_complete_text(
                LexicalEvidenceKind::Signature,
                FactRef::Entity(symbol),
                LexicalEvidenceFormat::SourceText,
                &draft.header,
            )
            .map_err(|_| provider_failure("project-signature"))?;
            let envelope = new_lexical_evidence_envelope(
                draft.source.repository(),
                draft.source.generation(),
                provenance,
                signature_source,
                &lexical,
            )
            .map_err(|_| provider_failure("project-signature-envelope"))?;
            self.push_record(IrRecord::Extension(envelope))?;
            self.state_mut_by_file(draft.file)?
                .increment(FactDomain::Entities)?;
            self.state_mut_by_file(draft.file)?
                .increment(FactDomain::Extensions)?;
            self.state_mut_by_file(draft.file)?
                .increment(FactDomain::Extensions)?;
            let subject = match container {
                ContainerRef::Repository(repository) => RelationEndpoint::Repository(repository),
                ContainerRef::File(file) => RelationEndpoint::File(file),
                ContainerRef::Entity(entity) => RelationEndpoint::Entity(entity),
            };
            self.push_relation(
                draft.file,
                subject,
                RelationPredicate::Declares,
                RelationEndpoint::Entity(symbol),
                EXACT_CONFIDENCE,
                EvidenceKind::Syntax,
                draft.source.clone(),
            )?;
            let named_method_owner = direct_parent.filter(|parent| {
                draft.named_type_method_definition.is_some()
                    && container == ContainerRef::Entity(*parent)
                    && materialized_symbols.contains(parent)
            });
            if let (Some(name), Some(owner)) =
                (draft.named_type_method_definition, named_method_owner)
            {
                self.budget
                    .expand(1, self.request.limits(), self.cancellation)?;
                self.named_method_owners.insert((name, symbol), owner);
            }
            if draft.rust_local
                || draft.python_local
                || draft.synthetic
                || computed_method_owned
                || named_method_owner.is_some()
                || draft.jsx_written_site
                || draft.kind == EntityKind::Parameter
                || draft.typescript_class_member
                || (draft.typescript_ambient_function
                    && direct_parent.is_some_and(|parent| {
                        container == ContainerRef::Entity(parent)
                            && materialized_symbols.contains(&parent)
                    }))
                || draft.typescript_type_alias_field
                || draft.typescript_interface_field
                || draft.quoted_interface_name.is_some()
                || draft.typescript_class_field
                || draft.typescript_alias_field
                || draft.typescript_variable_field
                || draft.typescript_function_return_field
                || draft.typescript_parameter_field
            {
                self.push_relation(
                    draft.file,
                    subject,
                    RelationPredicate::Contains,
                    RelationEndpoint::Entity(symbol),
                    EXACT_CONFIDENCE,
                    EvidenceKind::Syntax,
                    draft.source,
                )?;
            }
        }
        Ok(())
    }

    fn bound_ecmascript_member_candidates(
        &self,
        occurrence: &OccurrenceDraft,
        definitions: &ProjectDefinitionIndex,
        mut resolution: ResolutionCandidates,
        maximum_symbols: usize,
    ) -> Result<BoundedResolutionCandidates, AdapterError> {
        if maximum_symbols == 0 || resolution.symbols.len() <= maximum_symbols {
            return bound_resolution_candidates(resolution, maximum_symbols);
        }
        let total = resolution.symbols.len();
        let memory_limit = self.request.limits().max_reported_memory_bytes();
        let workspace = |census_capacity: usize, heap_capacity: usize| {
            let bytes = census_capacity
                .checked_mul(std::mem::size_of::<Option<&SemanticEntity>>())
                .and_then(|bytes| {
                    heap_capacity
                        .checked_mul(std::mem::size_of::<((&str, u64, u64), SymbolId)>())
                        .and_then(|heap| bytes.checked_add(heap))
                })
                .and_then(|bytes| {
                    resolution
                        .symbols
                        .capacity()
                        .checked_mul(std::mem::size_of::<SymbolId>())
                        .and_then(|symbols| bytes.checked_add(symbols))
                })
                .ok_or(SinkError::AccountingOverflow)?;
            if bytes > memory_limit {
                return Err(AdapterError::Sink(SinkError::StreamLimit {
                    resource: ResourceKind::ReportedMemoryBytes,
                    observed: bytes,
                    limit: memory_limit,
                }));
            }
            Ok(())
        };
        workspace(total, maximum_symbols)?;
        self.budget.expand(
            total
                .checked_add(maximum_symbols)
                .ok_or(SinkError::AccountingOverflow)?,
            self.request.limits(),
            self.cancellation,
        )?;
        let mut census: Vec<Option<&SemanticEntity>> = Vec::new();
        census
            .try_reserve_exact(total)
            .map_err(|_| SinkError::AllocationFailed)?;
        census.resize(total, None);
        let mut selected = BinaryHeap::new();
        selected
            .try_reserve_exact(maximum_symbols)
            .map_err(|_| SinkError::AllocationFailed)?;
        workspace(census.capacity(), selected.capacity())?;
        let source_lookup_work =
            usize::try_from(usize::BITS - self.path_by_file.len().max(1).leading_zeros())
                .map_err(|_| SinkError::AccountingOverflow)?;
        let source_key = |entity: &SemanticEntity| {
            self.budget
                .expand(source_lookup_work, self.request.limits(), self.cancellation)?;
            if entity.span.file() != entity.file || entity.source.span() != entity.span {
                return Err(provider_failure("project-member-candidate-source"));
            }
            let path = self
                .path_by_file
                .get(&entity.file)
                .ok_or_else(|| provider_failure("project-member-candidate-source"))?;
            Ok::<_, AdapterError>((
                path.as_str(),
                entity.span.start_byte(),
                entity.span.end_byte(),
            ))
        };
        let census_height = usize::try_from(usize::BITS - total.leading_zeros())
            .map_err(|_| SinkError::AccountingOverflow)?;
        let mut maximum_path_chunks = 0usize;
        // Repeated declarations may share a symbol. Its minimum written source
        // address supplies one repository-independent selection key.
        for entity in definitions.get(&occurrence.name).into_iter().flatten() {
            self.budget
                .expand(1, self.request.limits(), self.cancellation)?;
            if entity.kind != EntityKind::Method {
                continue;
            }
            let key = source_key(entity)?;
            let chunks = key
                .0
                .len()
                .checked_add(63)
                .ok_or(SinkError::AccountingOverflow)?
                / 64;
            maximum_path_chunks = maximum_path_chunks.max(chunks);
            let work = census_height
                .checked_add(maximum_path_chunks)
                .and_then(|value| value.checked_add(4))
                .ok_or(SinkError::AccountingOverflow)?;
            self.budget
                .expand(work, self.request.limits(), self.cancellation)?;
            let position = resolution
                .symbols
                .binary_search(&entity.symbol)
                .map_err(|_| provider_failure("project-member-candidate-census"))?;
            let replace = match census[position] {
                None => true,
                Some(previous) => key < source_key(previous)?,
            };
            if replace {
                census[position] = Some(entity);
            }
        }
        let height = usize::try_from(usize::BITS - maximum_symbols.leading_zeros())
            .map_err(|_| SinkError::AccountingOverflow)?;
        // Charge an upper bound for each heap adjustment's key comparisons
        // before entering standard-library code.
        let heap_work = height
            .checked_add(1)
            .and_then(|value| value.checked_mul(4))
            .and_then(|comparisons| {
                maximum_path_chunks
                    .checked_add(4)
                    .and_then(|bytes| comparisons.checked_mul(bytes))
            })
            .ok_or(SinkError::AccountingOverflow)?;
        // The least omitted physical key can equal the heap boundary only
        // when repository-specific SymbolIds split an otherwise identical key.
        let mut first_omitted: Option<(&str, u64, u64)> = None;
        for entry in &census {
            self.budget
                .expand(heap_work, self.request.limits(), self.cancellation)?;
            let entity =
                entry.ok_or_else(|| provider_failure("project-member-candidate-census"))?;
            let candidate = (source_key(entity)?, entity.symbol);
            if selected.len() < maximum_symbols {
                selected.push(candidate);
                continue;
            }
            let mut boundary = selected
                .peek_mut()
                .ok_or_else(|| provider_failure("project-member-candidate-boundary"))?;
            let omitted = if candidate < *boundary {
                std::mem::replace(&mut *boundary, candidate).0
            } else {
                candidate.0
            };
            first_omitted = Some(first_omitted.map_or(omitted, |first| first.min(omitted)));
        }
        let boundary =
            first_omitted.ok_or_else(|| provider_failure("project-member-candidate-boundary"))?;
        // A physical equivalence group is either admitted whole or omitted.
        while selected
            .peek()
            .is_some_and(|candidate| candidate.0 == boundary)
        {
            self.budget
                .expand(heap_work, self.request.limits(), self.cancellation)?;
            selected.pop();
        }
        drop(census);
        resolution.symbols.clear();
        for (_, symbol) in selected {
            self.budget
                .expand(1, self.request.limits(), self.cancellation)?;
            resolution.symbols.push(symbol);
        }
        self.budget.expand(
            heap_work
                .checked_mul(resolution.symbols.len())
                .ok_or(SinkError::AccountingOverflow)?,
            self.request.limits(),
            self.cancellation,
        )?;
        let mut bounded = bound_resolution_candidates(resolution, maximum_symbols)?;
        bounded.total_count = u64::try_from(total).map_err(|_| SinkError::AccountingOverflow)?;
        self.cancellation.check()?;
        Ok(bounded)
    }

    fn materialize_imports_and_occurrences(
        &mut self,
    ) -> Result<(ProjectDefinitionIndex, ProjectImportTargetIndex), AdapterError> {
        let definitions = self.definition_index()?;
        let import_targets = self.import_target_index()?;
        let mut definition_occurrences = BTreeMap::new();
        let mut python_initializers = BTreeMap::new();
        let mut python_bound_reads = BTreeMap::new();
        let mut python_formal_writes = BTreeSet::new();
        if self.analyzer.language == SemanticProjectLanguage::Python {
            for (index, definition) in self.occurrences.iter().enumerate() {
                check_periodically(index, self.cancellation)?;
                if definition.role == OccurrenceRole::Reference
                    && definition.syntax_kind == PYTHON_FORMAL_REFERENCE
                    && let Some(symbol) = self.python_formal_target(definition)
                {
                    self.budget
                        .expand(1, self.request.limits(), self.cancellation)?;
                    python_bound_reads.insert(definition.source.span(), symbol);
                } else if definition.syntax_kind == PYTHON_FORMAL_WRITE
                    && let Some(symbol) = self.python_formal_target(definition)
                {
                    self.budget
                        .expand(1, self.request.limits(), self.cancellation)?;
                    python_formal_writes.insert(symbol);
                }
                if definition.role != OccurrenceRole::Definition
                    || !matches!(
                        definition.syntax_kind.as_str(),
                        "python.local_variable_name.definition"
                            | "python.directive_variable_name.definition"
                            | "python.conditional_module_variable_name.definition"
                            | "python.module_variable_name.definition"
                    )
                {
                    continue;
                }
                if let Some(symbol) = definition.enclosing_declaration.and_then(|declaration| {
                    self.symbol_by_declaration
                        .get(&(definition.file, declaration))
                        .copied()
                }) {
                    python_initializers
                        .entry(definition.source.span())
                        .and_modify(|previous| *previous = None)
                        .or_insert(Some((definition.source.clone(), symbol)));
                }
            }
        }

        for index in 0..self.occurrences.len() {
            check_periodically(index, self.cancellation)?;
            let draft = self.occurrences[index].clone();
            if matches!(
                draft.syntax_kind.as_str(),
                PYTHON_WRITTEN_NAME_LOAD | PYTHON_AUGMENTED_TARGET_LOAD
            ) && python_bound_reads.contains_key(&draft.source.span())
            {
                continue;
            }
            if draft.syntax_kind == PARAMETER_PROPERTY_DEFINITION
                && !draft.enclosing_declaration.is_some_and(|declaration| {
                    self.symbol_by_declaration
                        .contains_key(&(draft.file, declaration))
                })
            {
                continue;
            }
            let maximum_symbols = self.request.limits().ir().max_nested_items_per_record;
            let (lexical_target, import_read_target, redeclared_target) = if draft.role
                == OccurrenceRole::Reference
                && draft.qualifier.is_none()
                && !ecmascript::references::is_member_name(&draft.syntax_kind)
                && let Some(effects) = self.ecmascript_lexical_effects.get(&draft.source.span())
            {
                let reads_only = effects
                    .iter()
                    .all(|(role, _)| *role == OccurrenceRole::Read);
                let visible = self.ecmascript_bindings.visible(
                    &draft,
                    &draft.name,
                    reads_only,
                    self.cancellation,
                )?;
                if let [binding] = visible.as_slice()
                    && let Some(symbol) = self
                        .symbol_by_declaration
                        .get(&(draft.file, binding.declaration))
                {
                    if binding.kind == EntityKind::Import {
                        (None, Some(*symbol), None)
                    } else if definitions.get(&draft.name).is_some_and(|entities| {
                        entities.iter().any(|entity| {
                            entity.symbol == *symbol
                                && entity.file == draft.file
                                && (matches!(
                                    entity.kind,
                                    EntityKind::Parameter | EntityKind::Variable
                                ) || (reads_only
                                    && matches!(
                                        entity.kind,
                                        EntityKind::Constant
                                            | EntityKind::Function
                                            | EntityKind::Class
                                            | EntityKind::Enum
                                    )))
                        })
                    }) {
                        (Some(*symbol), None, None)
                    } else {
                        (None, None, None)
                    }
                } else if visible.len() > 1
                    && visible.len() <= maximum_symbols
                    && visible
                        .iter()
                        .all(|binding| binding.hoisted_var && binding.kind == EntityKind::Variable)
                {
                    // Each written var in the selected scope names the same mutable binding.
                    let symbol_set = visible
                        .iter()
                        .map(|binding| {
                            self.symbol_by_declaration
                                .get(&(draft.file, binding.declaration))
                                .copied()
                        })
                        .collect::<Option<BTreeSet<_>>>();
                    let target = if let Some(symbols) =
                        symbol_set.filter(|symbols| symbols.len() == visible.len())
                    {
                        Some(OccurrenceTarget::Candidates {
                            symbols: symbols.into_iter().collect(),
                            total_count: u64::try_from(visible.len())
                                .map_err(|_| SinkError::AccountingOverflow)?,
                            completeness: CoverageStatus::Complete,
                        })
                    } else {
                        None
                    };
                    (None, None, target)
                } else {
                    (None, None, None)
                }
            } else {
                (None, None, None)
            };
            // An exact written lexical use takes precedence over same-named bindings
            // in sibling blocks, including arguments of generic calls in TSX.
            let initialized = if draft.role == OccurrenceRole::Write
                && draft.syntax_kind == "python.written_store.reference"
            {
                python_initializers
                    .get(&draft.source.span())
                    .and_then(Option::as_ref)
                    .filter(|(source, _)| source == &draft.source)
                    .map(|(_, symbol)| *symbol)
            } else {
                None
            };
            let class_base_import =
                if matches!(draft.role, OccurrenceRole::Read | OccurrenceRole::Reference) {
                    self.python_class_base_import_target(
                        draft.source.span(),
                        &draft.name,
                        &definitions,
                        &import_targets,
                    )?
                } else {
                    None
                };
            let unbounded = if let Some(symbol) =
                lexical_target.or(initialized).or(class_base_import)
            {
                ResolutionCandidates {
                    symbols: vec![symbol],
                    kind: ResolutionKind::Binding,
                }
            } else if let Some(OccurrenceTarget::Candidates { symbols, .. }) = &redeclared_target {
                ResolutionCandidates {
                    symbols: symbols.clone(),
                    kind: ResolutionKind::Binding,
                }
            } else if draft.syntax_kind == "python.qualified_call.call"
                && let Some(candidates) = self.python_annotated_dispatch(
                    &draft,
                    &python_bound_reads,
                    &python_formal_writes,
                    &definitions,
                    &import_targets,
                )?
            {
                candidates
            } else {
                self.resolve_occurrence(
                    &draft,
                    &definitions,
                    &import_targets,
                    false,
                    import_read_target.is_some(),
                )?
            };
            let resolution = if matches!(
                self.analyzer.language,
                SemanticProjectLanguage::JavaScript | SemanticProjectLanguage::TypeScript
            ) && draft.role == OccurrenceRole::CallSite
                && matches!(
                    draft.syntax_kind.as_str(),
                    "typescript.member_call.call" | "javascript.member_call.call"
                )
                && unbounded.kind == ResolutionKind::DynamicDispatch
            {
                self.bound_ecmascript_member_candidates(
                    &draft,
                    &definitions,
                    unbounded,
                    maximum_symbols,
                )?
            } else {
                bound_resolution_candidates(unbounded, maximum_symbols)?
            };
            let candidates = &resolution.symbols;
            if draft.role == OccurrenceRole::CallSite
                && matches!(
                    draft.syntax_kind.as_str(),
                    "typescript.member_call.call" | "javascript.member_call.call"
                )
                && resolution.kind == ResolutionKind::DynamicDispatch
                && !self
                    .ecmascript_receiver_calls
                    .contains(&draft.source.span())
            {
                // Local receivers already own a gap from namespace shadow analysis.
                // Imported values require the same explicit dispatch limitation.
                let input = self.input_for_file(draft.file)?;
                self.push_relation_gap(
                    input,
                    draft.source.span(),
                    "ecmascript-member-call-target-unavailable",
                )?;
            }
            // Imported-name fields refer to declarations even for type-only
            // imports; runtime restrictions apply to ordinary local value uses.
            let import_name_field = matches!(
                draft.syntax_kind.as_str(),
                "typescript.import_name.reference" | "javascript.import_name.reference"
            ) && self
                .import_reference_names
                .contains_key(&draft.source.span());
            if candidates.is_empty()
                && !import_name_field
                && self
                    .imports
                    .iter()
                    .any(|import| import.file == draft.file && !import.admits(&draft))
            {
                let input = self.input_for_file(draft.file)?;
                self.push_relation_gap(
                    input,
                    draft.source.span(),
                    "ecmascript-type-only-value-use",
                )?;
            }
            if candidates.is_empty()
                && self.analyzer.language == SemanticProjectLanguage::Java
                && matches!(
                    draft.syntax_kind.as_str(),
                    "java.local_receiver.reference" | "java.unproven_local_receiver.reference"
                )
            {
                let input = self.input_for_file(draft.file)?;
                self.push_relation_gap(
                    input,
                    draft.source.span(),
                    "java-native-local-receiver-project-owner-join-unavailable",
                )?;
            }
            if self.analyzer.language == SemanticProjectLanguage::Php
                && php::site(&draft.syntax_kind)
                && candidates.is_empty()
            {
                let input = self.input_for_file(draft.file)?.clone();
                self.push_relation_gap(
                    &input,
                    draft.source.span(),
                    "php-native-instance-call-project-proof-unavailable",
                )?;
            }
            if candidates.is_empty() && ecmascript::references::is_member_name(&draft.syntax_kind) {
                let input = self.input_for_file(draft.file)?;
                self.push_relation_gap(
                    input,
                    draft.source.span(),
                    "ecmascript-member-target-unavailable",
                )?;
            }
            if candidates.is_empty()
                && draft.role == OccurrenceRole::Reference
                && matches!(
                    draft.syntax_kind.as_str(),
                    "typescript.import_name.reference" | "javascript.import_name.reference"
                )
            {
                let input = self.input_for_file(draft.file)?;
                self.push_relation_gap(
                    input,
                    draft.source.span(),
                    "ecmascript-import-name-target-unavailable",
                )?;
            }
            if candidates.is_empty()
                && (matches!(
                    draft.syntax_kind.as_str(),
                    "typescript.export_name.reference" | "javascript.export_name.reference"
                ) || (matches!(
                    draft.syntax_kind.as_str(),
                    "typescript.export_local.reference" | "javascript.export_local.reference"
                ) && self.imports_for_file(draft.file).any(|import| {
                    import.admits(&draft)
                        && import.bindings.iter().any(|binding| {
                            matches!(binding, ImportBinding::Named { local, .. } if local == &draft.name)
                        })
                })))
            {
                let input = self.input_for_file(draft.file)?;
                self.push_relation_gap(
                    input,
                    draft.source.span(),
                    "ecmascript-export-target-unavailable",
                )?;
            }
            let confidence_value = match draft.role {
                OccurrenceRole::Definition => EXACT_CONFIDENCE,
                OccurrenceRole::ImportUse => IMPORT_CONFIDENCE,
                OccurrenceRole::CallSite => self.analyzer.language.inferred_call_confidence(),
                _ => {
                    if candidates.is_empty() {
                        FALLBACK_REFERENCE_CONFIDENCE
                    } else {
                        STATIC_CALL_CONFIDENCE
                    }
                }
            };
            let target = occurrence_target(&draft.name, &resolution);
            let python_relation_gap = match draft.syntax_kind.as_str() {
                "python.parameter_callee.call" => {
                    Some("python-parameter-call-dispatch-unavailable")
                }
                "python.computed_callee.call"
                | "python.generic_origin.call"
                | "python.returned_function.call"
                    if candidates.is_empty() =>
                {
                    Some("python-computed-call-target-unavailable")
                }
                "python.qualified_call.call" | rootlight_adapter_sdk::PYTHON_MODULE_MEMBER_CALL
                    if candidates.is_empty() =>
                {
                    Some("python-qualified-call-target-unavailable")
                }
                "python.doctest_callee.call"
                | "python.doctest_module_callee.call"
                | "python.doctest_generic_origin.call"
                | "python.doctest_returned_function.call"
                    if candidates.is_empty() =>
                {
                    Some("python-doctest-namespace-binding-unavailable")
                }
                label
                    if rootlight_adapter_sdk::python_type_parameter_use_role(label).is_some()
                        && candidates.is_empty() =>
                {
                    Some("python-written-type-parameter-binding-unavailable")
                }
                label
                    if rootlight_adapter_sdk::is_python_scope_directive(label)
                        && candidates.is_empty() =>
                {
                    Some("python-written-scope-directive-binding-unavailable")
                }
                _ => None,
            };
            if let Some(detail) = python_relation_gap {
                let input = self.input_for_file(draft.file)?.clone();
                self.push_relation_gap(&input, draft.source.span(), detail)?;
            }
            self.materialize_rust_direct_call(&draft)?;
            if self.rust_trait_calls.contains_key(&draft.source.span()) {
                let input = self.input_for_file(draft.file)?.clone();
                self.push_source_gap(
                    &input,
                    draft.source.span(),
                    FactDomain::Relations,
                    "rust-trait-dispatch-runtime-implementation-unverified",
                )?;
            }
            if self.rust_module_calls.contains_key(&draft.source.span()) {
                let input = self.input_for_file(draft.file)?.clone();
                self.push_source_gap(
                    &input,
                    draft.source.span(),
                    FactDomain::Relations,
                    "rust-call-typecheck-and-instantiation-unverified",
                )?;
            }
            if self.analyzer.language == SemanticProjectLanguage::Rust
                && candidates.is_empty()
                && draft.role != OccurrenceRole::Definition
            {
                let detail = if draft.role == OccurrenceRole::CallSite {
                    if draft.syntax_kind == "rust.generic_call.call" {
                        "rust-generic-instantiation-and-typecheck-unverified"
                    } else if matches!(draft.syntax_kind.as_str(), "rust.scoped_call.scoped_call")
                        || self.imports.iter().any(|import| import.file == draft.file)
                    {
                        "rust-written-module-call-proof-unavailable"
                    } else {
                        "rust-call-dispatch-target-unavailable"
                    }
                } else {
                    "rust-namespace-and-binding-target-unavailable"
                };
                let input = self.input_for_file(draft.file)?.clone();
                self.push_source_gap(&input, draft.source.span(), FactDomain::Relations, detail)?;
            }
            let provenance = self.provenance_for_file(draft.file)?;
            let quoted_interface = if draft.syntax_kind == QUOTED_INTERFACE_DEFINITION {
                let Some(proof) = self.quoted_interface_definitions.get(&draft.source.span())
                else {
                    continue;
                };
                let Some(owner) = self
                    .symbol_by_declaration
                    .get(&(draft.file, proof.owner))
                    .copied()
                else {
                    continue;
                };
                if draft.role != OccurrenceRole::Definition
                    || !matches!(&target, OccurrenceTarget::Resolved { .. })
                {
                    continue;
                }
                Some((owner, proof.declaration.clone()))
            } else {
                None
            };
            let enclosing = if draft.role == OccurrenceRole::CallSite
                && let Some(owner) = self.typescript_callback_owners.get(&draft.source.span())
            {
                Some(*owner)
            } else if let Some((owner, _)) = &quoted_interface {
                Some(*owner)
            } else if draft.role == OccurrenceRole::Definition
                && let OccurrenceTarget::Resolved { symbol } = &target
                && let Some(owner) = self
                    .named_method_owners
                    .get(&(draft.source.span(), *symbol))
            {
                Some(*owner)
            } else if draft.role == OccurrenceRole::Definition
                && draft.syntax_kind == COMPUTED_METHOD_DEFINITION
            {
                draft
                    .enclosing_declaration
                    .and_then(|local| {
                        self.declarations
                            .iter()
                            .find(|d| d.file == draft.file && d.local_id == local)
                    })
                    .and_then(|method| method.parent_declaration)
                    .and_then(|parent| {
                        self.symbol_by_declaration
                            .get(&(draft.file, parent))
                            .copied()
                    })
                    .or_else(|| self.module_by_file.get(&draft.file).copied())
            } else {
                rust_inherent_owners::definition_enclosing(
                    &self.rust_definition_owners,
                    &draft,
                    &target,
                )
                .or_else(|| {
                    draft
                        .enclosing_declaration
                        .and_then(|declaration| {
                            self.symbol_by_declaration
                                .get(&(draft.file, declaration))
                                .copied()
                        })
                        .or(draft.enclosing)
                })
            };
            self.materialize_go_route(&draft, &definitions)?;
            let enum_member_read = matches!(target, OccurrenceTarget::Resolved { .. })
                && draft.role == OccurrenceRole::Reference
                && draft.syntax_kind == "typescript.member_name.reference"
                && self
                    .typescript_enum_member_uses
                    .contains(&draft.source.span());
            let lexical_effects = if enum_member_read
                || lexical_target.is_some()
                || import_read_target.is_some()
                || redeclared_target.is_some()
            {
                self.ecmascript_lexical_effects
                    .remove(&draft.source.span())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let syntax_kind = if redeclared_target.is_some() {
                match self.analyzer.language {
                    SemanticProjectLanguage::JavaScript => "javascript.lexical_value.reference",
                    SemanticProjectLanguage::TypeScript => "typescript.lexical_value.reference",
                    _ => return Err(provider_failure("project-redeclared-var-language")),
                }
                .to_owned()
            } else {
                draft.syntax_kind
            };
            let mut record = OccurrenceRecord {
                id: FactId::from_bytes([0; 20]),
                repository: draft.source.repository(),
                generation: draft.source.generation(),
                file: draft.file,
                source: draft.source.clone(),
                role: draft.role,
                enclosing,
                target,
                syntactic_text_hash: draft.spelling_hash,
                syntax_kind,
                provenance,
                confidence: confidence(confidence_value)?,
                evidence: direct_evidence(
                    quoted_interface.map_or_else(|| draft.source.clone(), |(_, source)| source),
                ),
            };
            if record.role == OccurrenceRole::Definition
                && record.syntax_kind == COMPUTED_METHOD_DEFINITION
                && let OccurrenceTarget::Resolved { symbol } = record.target
            {
                let method = self
                    .entities
                    .iter()
                    .find(|entity| entity.symbol == symbol)
                    .ok_or_else(|| provider_failure("project-computed-method-definition"))?;
                record.evidence = direct_evidence(method.source.clone());
            }
            if go::occurrence(&record.syntax_kind)
                && let Some(proof) = self.go_bindings.get(&record.source.span())
            {
                record.evidence.derivation = proof.derivation.clone();
            } else if php::site(&record.syntax_kind)
                && let Some(proof) = self.php_bindings.get(&record.source.span())
            {
                record.evidence.derivation = proof.derivation.clone();
            } else if let Some(proof) = self.rust_module_calls.get(&record.source.span()) {
                record.evidence.derivation = proof.derivation.clone();
            } else if let Some(proof) = self.rust_trait_calls.get(&record.source.span()) {
                record.evidence.derivation = proof.derivation.clone();
            }
            record.id = derive_occurrence_record_id(&record)
                .map_err(|_| provider_failure("project-occurrence-identity"))?;
            if draft.role == OccurrenceRole::Definition {
                for symbol in candidates {
                    definition_occurrences.insert(*symbol, record.id);
                }
            }
            for (role, operation) in lexical_effects {
                let mut effect = record.clone();
                effect.role = role;
                let (syntax, predicate) = match (self.analyzer.language, role) {
                    (SemanticProjectLanguage::TypeScript, OccurrenceRole::Read)
                        if enum_member_read =>
                    {
                        (
                            "typescript.value_load_member.reference",
                            RelationPredicate::Reads,
                        )
                    }
                    (SemanticProjectLanguage::TypeScript, OccurrenceRole::Read) => {
                        ("typescript.lexical_value.read", RelationPredicate::Reads)
                    }
                    (SemanticProjectLanguage::TypeScript, OccurrenceRole::Write) => {
                        ("typescript.lexical_value.write", RelationPredicate::Writes)
                    }
                    (SemanticProjectLanguage::JavaScript, OccurrenceRole::Read) => {
                        ("javascript.lexical_value.read", RelationPredicate::Reads)
                    }
                    (SemanticProjectLanguage::JavaScript, OccurrenceRole::Write) => {
                        ("javascript.lexical_value.write", RelationPredicate::Writes)
                    }
                    _ => return Err(provider_failure("project-lexical-effect-role")),
                };
                effect.syntax_kind = syntax.to_owned();
                let parents = if let Some(symbol) = import_read_target {
                    // The authored load and local declaration prove the Read. Its
                    // independent Reference may acquire a different resolver identity.
                    effect.target = OccurrenceTarget::Resolved { symbol };
                    effect.confidence = confidence(STATIC_CALL_CONFIDENCE)?;
                    vec![FactRef::Entity(symbol)]
                } else if redeclared_target.is_some()
                    && let OccurrenceTarget::Candidates { symbols, .. } = &effect.target
                {
                    symbols.iter().copied().map(FactRef::Entity).collect()
                } else {
                    vec![FactRef::Fact(record.id)]
                };
                effect.evidence = FactEvidence {
                    source: Some(operation.clone()),
                    derivation: parents,
                };
                effect.id = derive_occurrence_record_id(&effect)
                    .map_err(|_| provider_failure("project-lexical-effect-identity"))?;
                let symbols = match &effect.target {
                    OccurrenceTarget::Resolved { symbol } => std::slice::from_ref(symbol),
                    OccurrenceTarget::Candidates { symbols, .. } if redeclared_target.is_some() => {
                        symbols
                    }
                    _ => return Err(provider_failure("project-lexical-effect-target")),
                };
                for symbol in symbols {
                    self.push_relation(
                        effect.file,
                        RelationEndpoint::Occurrence(effect.id),
                        predicate,
                        RelationEndpoint::Entity(*symbol),
                        effect.confidence.get(),
                        EvidenceKind::Derived,
                        operation.clone(),
                    )?;
                }
                if role == OccurrenceRole::Write {
                    let input = self.input_for_file(effect.file)?.clone();
                    self.push_relation_gap(
                        &input,
                        operation.span(),
                        "ecmascript-assignment-legality-unverified",
                    )?;
                }
                self.push_record(IrRecord::Occurrence(effect))?;
                self.state_mut_by_file(draft.file)?
                    .increment(FactDomain::Occurrences)?;
            }
            if self.analyzer.language == SemanticProjectLanguage::Python
                && record.role == OccurrenceRole::Reference
                && record.syntax_kind == PYTHON_FORMAL_REFERENCE
                && let (Some(owner), OccurrenceTarget::Resolved { symbol }) =
                    (record.enclosing, &record.target)
            {
                self.materialize_python_formal_read(&record, owner, *symbol)?;
            }
            self.add_occurrence_relations(&record, candidates)?;
            self.push_record(IrRecord::Occurrence(record))?;
            self.state_mut_by_file(draft.file)?
                .increment(FactDomain::Occurrences)?;
        }

        for (symbol, occurrence) in definition_occurrences {
            let Some(entity) = self
                .entities
                .iter()
                .find(|entity| entity.symbol == symbol)
                .cloned()
            else {
                continue;
            };
            self.push_relation(
                entity.file,
                RelationEndpoint::Entity(symbol),
                RelationPredicate::DefinesAt,
                RelationEndpoint::Occurrence(occurrence),
                EXACT_CONFIDENCE,
                EvidenceKind::Syntax,
                entity.source,
            )?;
        }

        for index in 0..self.imports.len() {
            check_periodically(index, self.cancellation)?;
            let import = self.imports[index].clone();
            let targets = import_targets
                .get(&(import.file, import.module.clone()))
                .cloned()
                .unwrap_or_default();
            if targets.is_empty() && self.analyzer.language == SemanticProjectLanguage::Dart {
                let input = self.input_for_file(import.file)?;
                self.push_relation_gap(input, import.span, "dart-library-uri-target-unavailable")?;
            }
            for target_file in targets {
                let Some(target_module) = self.module_by_file.get(&target_file).copied() else {
                    continue;
                };
                self.push_relation(
                    import.file,
                    RelationEndpoint::File(import.file),
                    RelationPredicate::Imports,
                    RelationEndpoint::Entity(target_module),
                    IMPORT_CONFIDENCE,
                    EvidenceKind::Derived,
                    import.source.clone(),
                )?;
            }
        }
        self.materialize_dynamic_imports()?;
        Ok((definitions, import_targets))
    }

    fn materialize_dynamic_imports(&mut self) -> Result<(), AdapterError> {
        for import in std::mem::take(&mut self.dynamic_imports) {
            self.cancellation.check()?;
            let file = import.source.span().file();
            let path = self
                .path_by_file
                .get(&file)
                .ok_or_else(|| provider_failure("project-dynamic-import-file"))?;
            let candidates = if self
                .module_resolution
                .supports_dynamic_specifier(path, &import.module)
            {
                self.module_target_files(path, &import.module)?
            } else {
                Vec::new()
            };
            let symbol = match candidates.as_slice() {
                [target] => self.module_by_file.get(target).copied(),
                _ => None,
            };
            let target = symbol.map_or(
                OccurrenceTarget::Unresolved {
                    text_hash: import.spelling_hash,
                },
                |symbol| OccurrenceTarget::Resolved { symbol },
            );
            let source = import.source;
            let mut record = OccurrenceRecord {
                id: FactId::from_bytes([0; 20]),
                repository: source.repository(),
                generation: source.generation(),
                file,
                source: source.clone(),
                role: OccurrenceRole::ImportUse,
                enclosing: self.module_by_file.get(&file).copied(),
                target,
                syntactic_text_hash: import.spelling_hash,
                syntax_kind: import.syntax_kind,
                provenance: self.provenance_for_file(file)?,
                confidence: confidence(if symbol.is_some() {
                    IMPORT_CONFIDENCE
                } else {
                    0
                })?,
                evidence: direct_evidence(source.clone()),
            };
            record.id = derive_occurrence_record_id(&record)
                .map_err(|_| provider_failure("project-dynamic-import-identity"))?;
            self.push_record(IrRecord::Occurrence(record))?;
            self.state_mut_by_file(file)?
                .increment(FactDomain::Occurrences)?;
            if let Some(symbol) = symbol {
                self.push_relation(
                    file,
                    RelationEndpoint::File(file),
                    RelationPredicate::Imports,
                    RelationEndpoint::Entity(symbol),
                    IMPORT_CONFIDENCE,
                    EvidenceKind::Derived,
                    source,
                )?;
            } else {
                let input = self.input_for_file(file)?.clone();
                self.push_relation_gap(
                    &input,
                    source.span(),
                    "ecmascript-dynamic-import-target-unavailable",
                )?;
            }
        }
        Ok(())
    }

    fn materialize_rust_direct_call(
        &mut self,
        call: &OccurrenceDraft,
    ) -> Result<bool, AdapterError> {
        if call.role != OccurrenceRole::CallSite {
            return Ok(false);
        }
        let Some(proof) = self.rust_direct_calls.get(&call.source.span()).copied() else {
            return Ok(false);
        };
        let Some(target) = self
            .symbol_by_declaration
            .get(&(call.file, proof.declaration))
            .copied()
        else {
            return Ok(false);
        };
        let provenance = self.provenance_for_file(call.file)?;
        let entity_matches = self.records.iter().any(|record| {
            matches!(record, IrRecord::Entity(entity)
                if entity.id == target
                    && entity.kind == EntityKind::Function
                    && !entity.flags.contains(&EntityFlag::Synthetic)
                    && entity.provenance == provenance
                    && content_hash(entity.canonical_name.as_bytes()) == proof.canonical_name)
        });
        let definition_matches = self.occurrences.iter().any(|definition| {
            definition.file == call.file
                && definition.role == OccurrenceRole::Definition
                && definition.enclosing_declaration == Some(proof.declaration)
                && definition.source.span() == proof.definition
                && definition.source.repository() == call.source.repository()
                && definition.source.generation() == call.source.generation()
                && definition.source.content_hash() == call.source.content_hash()
                && content_hash(definition.name.as_bytes()) == proof.canonical_name
        });
        if !entity_matches || !definition_matches {
            return Ok(false);
        }
        // The resolver owns call-target adoption. This envelope retains the
        // written definition proof while the producer occurrence stays unresolved.
        let envelope = new_rust_direct_call_envelope(
            call.source.repository(),
            call.source.generation(),
            provenance,
            call.source.clone(),
            RustDirectCall {
                target,
                definition: proof.definition,
                canonical_name: proof.canonical_name,
            },
        )
        .map_err(|_| provider_failure("project-rust-direct-call-proof"))?;
        self.push_record(IrRecord::Extension(envelope))?;
        self.state_mut_by_file(call.file)?
            .increment(FactDomain::Extensions)?;
        Ok(true)
    }

    fn materialize_go_route(
        &mut self,
        occurrence: &OccurrenceDraft,
        definitions: &BTreeMap<String, Vec<SemanticEntity>>,
    ) -> Result<(), AdapterError> {
        if self.analyzer.language != SemanticProjectLanguage::Go
            || occurrence.role != OccurrenceRole::CallSite
        {
            return Ok(());
        }
        let Some(call) = occurrence.call_text.as_deref() else {
            return Ok(());
        };
        let Some(receiver) = occurrence.qualifier.as_deref() else {
            return Ok(());
        };
        let Some(verb) = gin_http_verb(&occurrence.name) else {
            return Ok(());
        };
        let gin_aliases = self
            .imports
            .iter()
            .filter(|import| {
                import.file == occurrence.file && import.module == "github.com/gin-gonic/gin"
            })
            .flat_map(|import| &import.bindings)
            .filter_map(|binding| match binding {
                ImportBinding::Namespace { local } => Some(local.as_str()),
                ImportBinding::Named { .. }
                | ImportBinding::Wildcard
                | ImportBinding::SideEffect
                | ImportBinding::Dart(_) => None,
            })
            .collect::<BTreeSet<_>>();
        if gin_aliases.is_empty() {
            return Ok(());
        }
        let input = self.input_for_file(occurrence.file)?;
        if !reviewed_gin_receiver(
            input.source().bytes(),
            occurrence,
            receiver,
            &gin_aliases,
            &self.occurrences,
        ) {
            return Ok(());
        }

        let Some(arguments) = call_arguments(call) else {
            return self.push_go_route_diagnostic(occurrence);
        };
        let Some(path) = arguments
            .first()
            .and_then(|argument| literal_route_path(argument))
        else {
            return self.push_go_route_diagnostic(occurrence);
        };
        // Gin executes a variadic handler chain in order, so the final locally
        // resolvable callable is the endpoint behind any wrapper or middleware.
        let handler = arguments
            .iter()
            .skip(1)
            .flat_map(|argument| tokenize_identifiers(argument))
            .filter_map(|name| {
                let mut candidates = definitions.get(&name)?.iter().filter(|entity| {
                    matches!(entity.kind, EntityKind::Function | EntityKind::Method)
                        && self
                            .package_by_file
                            .get(&entity.file)
                            .zip(self.package_by_file.get(&occurrence.file))
                            .is_some_and(|(candidate, current)| candidate == current)
                });
                let candidate = candidates.next()?;
                candidates.next().is_none().then_some(candidate.symbol)
            })
            .next_back();
        let Some(handler) = handler else {
            return self.push_go_route_diagnostic(occurrence);
        };
        let route_name = format!("{verb} {path}");
        let module = self
            .module_by_file
            .get(&occurrence.file)
            .copied()
            .ok_or_else(|| provider_failure("project-module"))?;
        let claim = self.symbol_claim(
            EntityKind::Route,
            ContainerRef::Entity(module),
            &route_name,
            &route_name,
            None,
        );
        let route = claim.symbol;
        if !self.entities.iter().any(|entity| entity.symbol == route) {
            let provenance = self.provenance_for_file(occurrence.file)?;
            self.push_record(IrRecord::Entity(EntityRecord {
                id: route,
                repository: occurrence.source.repository(),
                generation: occurrence.source.generation(),
                kind: EntityKind::Route,
                language: self.analyzer.language.as_str().to_owned(),
                tier: STRUCTURAL_TIER,
                canonical_name: route_name.clone(),
                display_name: route_name.clone(),
                qualified_name: format!(
                    "{}::{route_name}",
                    self.path_by_file
                        .get(&occurrence.file)
                        .map(String::as_str)
                        .unwrap_or_default()
                ),
                container: Some(ContainerRef::Entity(module)),
                visibility: EntityVisibility::Public,
                flags: vec![EntityFlag::Synthetic],
                provenance,
                evidence: direct_evidence(occurrence.source.clone()),
            }))?;
            self.push_record(IrRecord::Extension(
                new_symbol_identity_claim_envelope(
                    &claim,
                    occurrence.source.generation(),
                    provenance,
                    occurrence.source.clone(),
                )
                .map_err(|_| provider_failure("project-symbol-identity-claim"))?,
            ))?;
            self.entities.push(SemanticEntity {
                symbol: route,
                name: route_name,
                kind: EntityKind::Route,
                visibility: EntityVisibility::Public,
                declaring_type: None,
                arity: None,
                is_test: false,
                file: occurrence.file,
                span: occurrence.source.span(),
                source: occurrence.source.clone(),
            });
            self.state_mut_by_file(occurrence.file)?
                .increment(FactDomain::Entities)?;
            self.state_mut_by_file(occurrence.file)?
                .increment(FactDomain::Extensions)?;
        }
        self.push_relation(
            occurrence.file,
            RelationEndpoint::Entity(handler),
            RelationPredicate::ServesRoute,
            RelationEndpoint::Entity(route),
            STATIC_CALL_CONFIDENCE,
            EvidenceKind::Derived,
            occurrence.source.clone(),
        )
    }

    fn push_go_route_diagnostic(
        &mut self,
        occurrence: &OccurrenceDraft,
    ) -> Result<(), AdapterError> {
        let diagnostic = AdapterDiagnostic::new(
            DiagnosticCode::new(GO_GIN_ROUTE_INCOMPLETE_CODE)
                .map_err(|_| provider_failure("project-diagnostic-code"))?,
            DiagnosticSeverity::Info,
            Some(occurrence.source.clone()),
            CoverageStatus::Bounded,
        );
        let input = self.input_for_file(occurrence.file)?.clone();
        self.push_diagnostic(&input, &diagnostic)
    }

    fn materialize_inheritance(
        &mut self,
        definitions: &ProjectDefinitionIndex,
        import_targets: &ProjectImportTargetIndex,
    ) -> Result<(), AdapterError> {
        let ecmascript = matches!(
            self.analyzer.language,
            SemanticProjectLanguage::TypeScript | SemanticProjectLanguage::JavaScript
        );
        let entity_positions = if ecmascript {
            self.entities
                .iter()
                .enumerate()
                .map(|(index, entity)| (entity.symbol, index))
                .collect::<BTreeMap<_, _>>()
        } else {
            BTreeMap::new()
        };
        for index in 0..self.declarations.len() {
            check_periodically(index, self.cancellation)?;
            let declaration = self.declarations[index].clone();
            let Some(subject) = self
                .symbol_by_declaration
                .get(&(declaration.file, declaration.local_id))
                .copied()
            else {
                continue;
            };
            if self.analyzer.language == SemanticProjectLanguage::Python {
                self.materialize_python_class_bases(
                    &declaration,
                    subject,
                    definitions,
                    import_targets,
                )?;
                continue;
            }
            let bases = if self.analyzer.language == SemanticProjectLanguage::TypeScript {
                let input = self.input_for_file(declaration.file)?;
                let maximum = self.request.limits().ir().max_string_bytes;
                declaration
                    .typescript_bases
                    .iter()
                    .filter(|base| contains_span(declaration.span, base.span))
                    .map(|base| {
                        let name = source_text(input.source().bytes(), base.span)
                            .and_then(|text| {
                                text.split('.')
                                    .map(|part| {
                                        canonical_ecmascript_identifier(part.trim(), maximum)
                                    })
                                    .collect::<Option<Vec<_>>>()
                            })
                            .map(|parts| parts.join("."));
                        (
                            base.predicate,
                            base.role,
                            name,
                            source_for_span(input, base.span),
                        )
                    })
                    .collect()
            } else {
                inheritance_names(
                    self.analyzer.language,
                    declaration.kind,
                    &declaration.header,
                )
                .into_iter()
                .map(|(predicate, name)| {
                    (
                        predicate,
                        OccurrenceRole::TypeUse,
                        Some(name),
                        declaration.source.clone(),
                    )
                })
                .collect::<Vec<_>>()
            };
            for (predicate, role, name, source) in bases {
                let Some(name) = name else {
                    self.push_relation_gap(
                        self.input_for_file(declaration.file)?,
                        source.span(),
                        "typescript-heritage-target-unavailable",
                    )?;
                    continue;
                };
                let target = if ecmascript {
                    let (qualifier, local_name) = name
                        .rsplit_once('.')
                        .map_or((None, name.as_str()), |(qualifier, local)| {
                            (Some(qualifier.to_owned()), local)
                        });
                    let occurrence = OccurrenceDraft {
                        file: declaration.file,
                        name: local_name.to_owned(),
                        spelling_hash: content_hash(local_name.as_bytes()),
                        qualifier,
                        call_text: None,
                        arity: None,
                        syntax_kind: format!("{}.type.reference", self.analyzer.language.as_str()),
                        role,
                        enclosing_declaration: Some(declaration.local_id),
                        enclosing: Some(subject),
                        source: source.clone(),
                    };
                    // A same-spelled declaration elsewhere is not evidence of an
                    // imported base; use reviewed bindings without global fallback.
                    let resolution = self.resolve_occurrence(
                        &occurrence,
                        definitions,
                        import_targets,
                        false,
                        false,
                    )?;
                    match resolution.symbols.as_slice() {
                        [symbol] => entity_positions
                            .get(symbol)
                            .and_then(|index| self.entities.get(*index))
                            .filter(|entity| {
                                inheritance_target_kind(entity.kind)
                                    || (role == OccurrenceRole::Reference
                                        && matches!(
                                            entity.kind,
                                            EntityKind::Variable | EntityKind::Function
                                        ))
                            })
                            .cloned(),
                        _ => None,
                    }
                } else {
                    definitions
                        .get(&name)
                        .and_then(|entities| entities.first())
                        .filter(|entity| inheritance_target_kind(entity.kind))
                        .cloned()
                };
                let target = match target {
                    Some(target) => target,
                    None => self.external_entity(declaration.file, &name, source.clone())?,
                };
                self.push_relation(
                    declaration.file,
                    RelationEndpoint::Entity(subject),
                    predicate,
                    RelationEndpoint::Entity(target.symbol),
                    STATIC_CALL_CONFIDENCE,
                    EvidenceKind::Syntax,
                    source,
                )?;
            }
        }

        if self.analyzer.language == SemanticProjectLanguage::Rust {
            for parsed_index in 0..self.parsed.len() {
                let parsed = &self.parsed[parsed_index];
                let text = rust_source::RustSourceText::new(
                    parsed.input.source().bytes(),
                    parsed.input.encoding().as_str(),
                    &[],
                    self.request.limits(),
                    self.cancellation,
                )?;
                for (type_name, trait_name) in rust_impl_pairs(text.as_str()) {
                    let Some(subject) = definitions
                        .get(&type_name)
                        .and_then(|entities| entities.first())
                        .cloned()
                    else {
                        continue;
                    };
                    let target = match definitions
                        .get(&trait_name)
                        .and_then(|entities| entities.first())
                        .cloned()
                    {
                        Some(target) => target,
                        None => {
                            self.external_entity(subject.file, &trait_name, subject.source.clone())?
                        }
                    };
                    self.push_relation(
                        subject.file,
                        RelationEndpoint::Entity(subject.symbol),
                        RelationPredicate::Implements,
                        RelationEndpoint::Entity(target.symbol),
                        STATIC_CALL_CONFIDENCE,
                        EvidenceKind::Syntax,
                        subject.source.clone(),
                    )?;
                }
            }
        }
        Ok(())
    }

    fn materialize_python_class_bases(
        &mut self,
        declaration: &DeclarationDraft,
        child: SymbolId,
        definitions: &ProjectDefinitionIndex,
        import_targets: &ProjectImportTargetIndex,
    ) -> Result<(), AdapterError> {
        if declaration.kind != EntityKind::Class || declaration.python_bases.is_empty() {
            return Ok(());
        }
        let file = declaration.file;
        let input = self.input_for_file(file)?.clone();
        let enclosing = declaration
            .parent_declaration
            .and_then(|owner| self.symbol_by_declaration.get(&(file, owner)).copied())
            .or_else(|| self.module_by_file.get(&file).copied());
        let provenance = self.provenance_for_file(file)?;
        for &span in &declaration.python_bases {
            self.cancellation.check()?;
            if !contains_span(declaration.span, span) {
                return Err(provider_failure("python-class-base-source"));
            }
            let written = source_text(input.source().bytes(), span)
                .ok_or_else(|| provider_failure("python-class-base-source"))?;
            let spelling_hash = content_hash(written.as_bytes());
            let source = source_for_span(&input, span);
            let local = self
                .python_scope_targets
                .get(&(span, OccurrenceRole::Read))
                .and_then(|binding| self.symbol_by_declaration.get(&(file, *binding)))
                .copied()
                .filter(|symbol| {
                    definitions.get(written).is_some_and(|entities| {
                        entities.iter().any(|entity| {
                            entity.symbol == *symbol && entity.kind == EntityKind::Class
                        })
                    })
                });
            let origin = if local.is_some() {
                local
            } else {
                self.python_class_base_import_target(span, written, definitions, import_targets)?
            };
            let confirmed = origin.filter(|symbol| self.python_plain_classes.contains(symbol));
            let mut occurrence = OccurrenceRecord {
                id: FactId::from_bytes([0; 20]),
                repository: source.repository(),
                generation: source.generation(),
                file,
                source: source.clone(),
                role: OccurrenceRole::InheritanceUse,
                enclosing,
                target: confirmed.map_or(
                    OccurrenceTarget::Unresolved {
                        text_hash: spelling_hash,
                    },
                    |symbol| OccurrenceTarget::Resolved { symbol },
                ),
                syntactic_text_hash: spelling_hash,
                syntax_kind: "python.class_base.inheritance_use".to_owned(),
                provenance,
                confidence: confidence(if confirmed.is_some() {
                    STATIC_CALL_CONFIDENCE
                } else {
                    0
                })?,
                evidence: direct_evidence(source.clone()),
            };
            occurrence.id = derive_occurrence_record_id(&occurrence)
                .map_err(|_| provider_failure("python-class-base-identity"))?;
            self.push_record(IrRecord::Occurrence(occurrence))?;
            self.state_mut_by_file(file)?
                .increment(FactDomain::Occurrences)?;
            if let Some(parent) = confirmed {
                self.push_relation(
                    file,
                    RelationEndpoint::Entity(child),
                    RelationPredicate::Extends,
                    RelationEndpoint::Entity(parent),
                    STATIC_CALL_CONFIDENCE,
                    EvidenceKind::Derived,
                    source,
                )?;
            } else {
                self.push_relation_gap(&input, span, "python-class-base-target-unavailable")?;
            }
        }
        Ok(())
    }

    fn python_class_base_import_target(
        &self,
        base: SourceSpan,
        name: &str,
        definitions: &ProjectDefinitionIndex,
        import_targets: &ProjectImportTargetIndex,
    ) -> Result<Option<SymbolId>, AdapterError> {
        let Some(binding) = self.python_class_base_imports.get(&base).copied() else {
            return Ok(None);
        };
        self.python_named_import_target(binding, name, definitions, import_targets, |kind| {
            kind == EntityKind::Class
        })
    }

    fn python_named_import(&self, binding: SourceSpan, name: &str) -> Option<(&ImportDraft, &str)> {
        let mut imports = self
            .imports_for_file(binding.file())
            .filter(|import| contains_span(import.span, binding));
        let import = imports.next()?;
        if imports.next().is_some() {
            return None;
        }
        let mut names = import.bindings.iter().filter_map(|binding| match binding {
            ImportBinding::Named { local, imported } if local == name => Some(imported.as_str()),
            _ => None,
        });
        let name = names.next()?;
        names.next().is_none().then_some((import, name))
    }

    fn python_named_import_target(
        &self,
        binding: SourceSpan,
        name: &str,
        definitions: &ProjectDefinitionIndex,
        import_targets: &ProjectImportTargetIndex,
        admitted_kind: impl Fn(EntityKind) -> bool,
    ) -> Result<Option<SymbolId>, AdapterError> {
        let Some((import, name)) = self.python_named_import(binding, name) else {
            return Ok(None);
        };
        let Some([provider]) = import_targets
            .get(&(binding.file(), import.module.clone()))
            .map(Vec::as_slice)
        else {
            return Ok(None);
        };
        let Some(candidates) = definitions.get(name) else {
            return Ok(None);
        };
        self.budget
            .expand(candidates.len(), self.request.limits(), self.cancellation)?;
        let mut callables = candidates.iter().filter(|entity| {
            entity.file == *provider
                && admitted_kind(entity.kind)
                && self.python_module_callables.contains(&entity.symbol)
        });
        Ok(callables
            .next()
            .filter(|_| callables.next().is_none())
            .map(|entity| entity.symbol))
    }

    fn python_module_member_target(
        &self,
        occurrence: &OccurrenceDraft,
        definitions: &ProjectDefinitionIndex,
        import_targets: &ProjectImportTargetIndex,
    ) -> Result<Option<SymbolId>, AdapterError> {
        let Some((binding, receiver)) = self
            .python_module_member_imports
            .get(&occurrence.source.span())
            .copied()
            .zip(occurrence.qualifier.as_deref())
        else {
            return Ok(None);
        };
        let Some((import, name)) = self.python_named_import(binding, receiver) else {
            return Ok(None);
        };
        let Some(packages) = import_targets.get(&(binding.file(), import.module.clone())) else {
            return Ok(None);
        };
        let Some(provider) = self.python_child_module_file(import, packages, name)? else {
            return Ok(None);
        };
        let Some(candidates) = definitions.get(&occurrence.name) else {
            return Ok(None);
        };
        self.budget
            .expand(candidates.len(), self.request.limits(), self.cancellation)?;
        let mut exports = candidates.iter().filter(|entity| {
            entity.file == provider
                && self.python_module_export_spans.contains(&entity.span)
                && self.python_module_callables.contains(&entity.symbol)
        });
        Ok(exports
            .next()
            .filter(|_| exports.next().is_none())
            .map(|entity| entity.symbol))
    }

    fn materialize_generated_mappings(&mut self) -> Result<(), AdapterError> {
        for input_index in 0..self.request.inputs().len() {
            check_periodically(input_index, self.cancellation)?;
            let input = &self.request.inputs()[input_index];
            for mapping in input.origins() {
                let Some(origin_input) = self
                    .request
                    .inputs()
                    .iter()
                    .find(|candidate| candidate.source().path() == mapping.origin_path())
                else {
                    return Err(provider_failure("project-origin-input"));
                };
                let from = source_for_span(input, mapping.generated());
                let to = source_for_span(origin_input, mapping.origin());
                let mut provenance = ProvenanceRecord {
                    id: FactId::from_bytes([0; 20]),
                    repository: from.repository(),
                    generation: from.generation(),
                    producer_kind: ProducerKind::Derivation,
                    producer: self.analyzer.descriptor.identity().clone(),
                    binary_digest: self.analyzer.binary_digest,
                    frontend_version: Some(FRONTEND_VERSION.to_owned()),
                    language: self.analyzer.language.as_str().to_owned(),
                    tier: STRUCTURAL_TIER,
                    build_context: self.request.build_context(),
                    input_sources: vec![
                        input.source().source_ref().clone(),
                        origin_input.source().source_ref().clone(),
                    ],
                    evidence_sources: vec![from.clone(), to.clone()],
                    derivation_parents: vec![FactRef::Fact(self.provenance_for(input)?)],
                    rule: Some(mapping.provenance_rule()),
                };
                provenance.id = derive_provenance_record_id(&provenance)
                    .map_err(|_| provider_failure("project-mapping-provenance-identity"))?;
                let provenance_id = provenance.id;
                let mut record = SourceMappingRecord {
                    id: FactId::from_bytes([0; 20]),
                    repository: from.repository(),
                    generation: from.generation(),
                    from: from.clone(),
                    to,
                    kind: SourceMappingKind::GeneratedToOrigin,
                    provenance: provenance_id,
                    evidence: FactEvidence {
                        source: Some(from),
                        derivation: vec![FactRef::File(
                            origin_input.source().source_ref().span().file(),
                        )],
                    },
                };
                record.id = derive_source_mapping_record_id(&record)
                    .map_err(|_| provider_failure("project-mapping-identity"))?;
                self.push_record(IrRecord::Provenance(provenance))?;
                self.push_record(IrRecord::SourceMapping(record))?;
                self.state_mut(input)?.increment(FactDomain::Provenance)?;
                self.state_mut(input)?
                    .increment(FactDomain::SourceMappings)?;
            }
        }
        Ok(())
    }

    fn materialize_parser_diagnostics(&mut self) -> Result<(), AdapterError> {
        let limits = self.request.limits();
        let maximum_diagnostics = limits
            .ir()
            .max_diagnostics
            .min(limits.ir_stream().max_diagnostics());
        let diagnostic_count = self.parsed.iter().try_fold(0_usize, |total, parsed| {
            total
                .checked_add(parsed.diagnostics.len())
                .ok_or_else(|| provider_failure("project-diagnostic-accounting"))
        })?;
        // The sink accounts raw records before canonical deduplication, so keep
        // one raw slot for an explicit truncation summary whenever the cap binds.
        let reserve_summary =
            usize::from(maximum_diagnostics > 0 && diagnostic_count > maximum_diagnostics);
        let mut remaining_diagnostics = maximum_diagnostics.saturating_sub(reserve_summary);
        let mut omitted_diagnostics = 0_usize;
        let mut first_omitted_input = None;

        for parsed_index in 0..self.parsed.len() {
            check_periodically(parsed_index, self.cancellation)?;
            let input = self.parsed[parsed_index].input;
            let diagnostics = self.parsed[parsed_index].diagnostics.clone();
            let recovery_spans = self.parsed[parsed_index]
                .facts
                .iter()
                .filter(|fact| fact.kind() == SyntaxFactKind::ErrorRecovery)
                .map(SyntaxFact::span)
                .collect::<BTreeSet<_>>();

            for (diagnostic_index, diagnostic) in diagnostics.iter().enumerate() {
                check_periodically(diagnostic_index, self.cancellation)?;
                if remaining_diagnostics > 0 {
                    self.push_diagnostic(input, diagnostic)?;
                    remaining_diagnostics -= 1;
                } else {
                    self.record_diagnostic_coverage(input, diagnostic)?;
                    omitted_diagnostics = omitted_diagnostics
                        .checked_add(1)
                        .ok_or_else(|| provider_failure("project-diagnostic-accounting"))?;
                    first_omitted_input.get_or_insert(parsed_index);
                }
            }

            let spans = if recovery_spans.is_empty()
                && self.parsed[parsed_index].parse_status != CoverageStatus::Complete
            {
                BTreeSet::from([input.source().source_ref().span()])
            } else {
                recovery_spans
            };
            for span in spans {
                self.push_skipped_region(input, span)?;
            }
        }
        if reserve_summary > 0 {
            let parsed_index = first_omitted_input
                .ok_or_else(|| provider_failure("project-diagnostic-summary"))?;
            let input = self.parsed[parsed_index].input;
            let diagnostic = AdapterDiagnostic::new(
                DiagnosticCode::new(PROJECT_DIAGNOSTICS_TRUNCATED_CODE)
                    .map_err(|_| provider_failure("project-diagnostic-code"))?,
                DiagnosticSeverity::Warning,
                Some(input.source().source_ref().clone()),
                CoverageStatus::Bounded,
            );
            self.push_diagnostic(input, &diagnostic)?;
        }
        debug_assert!(
            reserve_summary == 0 || omitted_diagnostics > 0,
            "a reserved summary requires at least one omitted parser diagnostic"
        );
        Ok(())
    }

    fn materialize_coverage(mut self) -> Result<ProjectFacts, AdapterError> {
        let mut overall_status = CoverageStatus::Complete;
        let mut covered_source_bytes = self.request.total_source_bytes();
        let mut skipped_regions = 0_usize;
        let mut totals = BTreeMap::<FactDomain, (CoverageStatus, usize, usize, usize)>::new();
        let mut incomplete_relations_by_file = BTreeMap::<FileId, usize>::new();
        for record in &self.records {
            let IrRecord::Occurrence(occurrence) = record else {
                continue;
            };
            let relationship_is_incomplete = occurrence.role == OccurrenceRole::CallSite
                && match &occurrence.target {
                    OccurrenceTarget::Resolved { .. } => false,
                    OccurrenceTarget::Candidates { completeness, .. } => {
                        *completeness != CoverageStatus::Complete
                    }
                    OccurrenceTarget::Unresolved { .. } => true,
                };
            if relationship_is_incomplete {
                let count = incomplete_relations_by_file
                    .entry(occurrence.file)
                    .or_default();
                *count = count
                    .checked_add(1)
                    .ok_or_else(|| provider_failure("project-accounting"))?;
            }
        }

        let files = self.states.keys().copied().collect::<Vec<_>>();
        for (file_index, file) in files.iter().enumerate() {
            check_periodically(file_index, self.cancellation)?;
            let state = self
                .states
                .get(file)
                .ok_or_else(|| provider_failure("project-file-state"))?
                .clone();
            overall_status = merge_status(overall_status, state.status);
            covered_source_bytes = covered_source_bytes.saturating_sub(state.skipped_bytes);
            skipped_regions = skipped_regions
                .checked_add(state.skipped_regions)
                .ok_or_else(|| provider_failure("project-accounting"))?;
            for domain in ALL_DOMAINS {
                let indexed = state.domain_counts.get(&domain).copied().unwrap_or(0);
                let incomplete_relations = if domain == FactDomain::Relations {
                    incomplete_relations_by_file
                        .get(&state.file)
                        .copied()
                        .unwrap_or(0)
                } else {
                    0
                };
                let domain_status = if domain == FactDomain::SourceMappings {
                    generated_mapping_coverage(self.input_for_file(state.file)?)
                } else if incomplete_relations > 0 {
                    CoverageStatus::Bounded
                } else if state.status == CoverageStatus::Complete
                    || matches!(domain, FactDomain::Files | FactDomain::Provenance)
                {
                    CoverageStatus::Complete
                } else {
                    CoverageStatus::Bounded
                };
                overall_status = merge_status(overall_status, domain_status);
                let skipped = if domain == FactDomain::Relations {
                    incomplete_relations
                        .checked_add(usize::from(state.status != CoverageStatus::Complete))
                        .ok_or_else(|| provider_failure("project-accounting"))?
                } else {
                    usize::from(domain_status != CoverageStatus::Complete)
                };
                let discovered = indexed
                    .checked_add(skipped)
                    .ok_or_else(|| provider_failure("project-accounting"))?;
                let mut record = CoverageRecord {
                    id: FactId::from_bytes([0; 20]),
                    repository: self.request.inputs()[0].source().source_ref().repository(),
                    generation: self.request.inputs()[0].source().source_ref().generation(),
                    scope: CoverageScope::File(state.file),
                    domain,
                    tier: STRUCTURAL_TIER,
                    status: domain_status,
                    discovered: u64::try_from(discovered)
                        .map_err(|_| provider_failure("project-accounting"))?,
                    indexed: u64::try_from(indexed)
                        .map_err(|_| provider_failure("project-accounting"))?,
                    skipped: u64::try_from(skipped)
                        .map_err(|_| provider_failure("project-accounting"))?,
                    provenance: state.provenance,
                    evidence: direct_evidence(
                        self.input_for_file(state.file)?
                            .source()
                            .source_ref()
                            .clone(),
                    ),
                };
                record.id = derive_coverage_record_id(&record)
                    .map_err(|_| provider_failure("project-coverage-identity"))?;
                self.push_record(IrRecord::Coverage(record))?;
                let aggregate = totals
                    .entry(domain)
                    .or_insert((CoverageStatus::Complete, 0, 0, 0));
                aggregate.0 = merge_status(aggregate.0, domain_status);
                aggregate.1 = aggregate
                    .1
                    .checked_add(discovered)
                    .ok_or_else(|| provider_failure("project-accounting"))?;
                aggregate.2 = aggregate
                    .2
                    .checked_add(indexed)
                    .ok_or_else(|| provider_failure("project-accounting"))?;
                aggregate.3 = aggregate
                    .3
                    .checked_add(skipped)
                    .ok_or_else(|| provider_failure("project-accounting"))?;
            }
        }
        let domain_coverage = totals
            .into_iter()
            .map(|(domain, (status, discovered, indexed, skipped))| {
                DomainCoverage::new(domain, status, discovered, indexed, skipped)
                    .map_err(AdapterError::from)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let syntax_nodes = self.parsed.iter().try_fold(0_usize, |total, parsed| {
            total
                .checked_add(parsed.syntax_nodes)
                .ok_or_else(|| provider_failure("project-accounting"))
        })?;
        let max_syntax_depth = self
            .parsed
            .iter()
            .map(|parsed| parsed.max_syntax_depth)
            .max()
            .unwrap_or(0);
        Ok(ProjectFacts {
            records: self.records,
            status: overall_status,
            covered_source_bytes,
            skipped_regions,
            domain_coverage,
            syntax_nodes,
            max_syntax_depth,
        })
    }

    fn provenance(&self, source: &SourceRef) -> Result<ProvenanceRecord, AdapterError> {
        let mut record = ProvenanceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: source.repository(),
            generation: source.generation(),
            producer_kind: self.analyzer.descriptor.kind(),
            producer: self.analyzer.descriptor.identity().clone(),
            binary_digest: self.analyzer.binary_digest,
            frontend_version: Some(FRONTEND_VERSION.to_owned()),
            language: self.analyzer.language.as_str().to_owned(),
            tier: STRUCTURAL_TIER,
            build_context: self.request.build_context(),
            input_sources: vec![source.clone()],
            evidence_sources: vec![source.clone()],
            derivation_parents: Vec::new(),
            rule: Some("rootlight.project-structural.v1".to_owned()),
        };
        record.id = derive_provenance_record_id(&record)
            .map_err(|_| provider_failure("project-provenance-identity"))?;
        Ok(record)
    }

    fn symbol_claim(
        &self,
        kind: EntityKind,
        container: ContainerRef,
        name: &str,
        signature: &str,
        scope_identity: Option<[u8; 32]>,
    ) -> SymbolIdentityClaim {
        self.symbol_claim_with_discriminator(
            kind,
            container,
            name,
            signature.as_bytes(),
            scope_identity,
        )
    }

    fn symbol_claim_with_discriminator(
        &self,
        kind: EntityKind,
        container: ContainerRef,
        name: &str,
        signature_discriminator: &[u8],
        scope_identity: Option<[u8; 32]>,
    ) -> SymbolIdentityClaim {
        let mut container_identity = Vec::new();
        match container {
            ContainerRef::Repository(repository) => {
                container_identity.push(0);
                container_identity.extend_from_slice(repository.as_bytes());
            }
            ContainerRef::File(file) => {
                container_identity.push(1);
                container_identity.extend_from_slice(file.as_bytes());
            }
            ContainerRef::Entity(entity) => {
                container_identity.push(2);
                container_identity.extend_from_slice(entity.as_bytes());
            }
        }
        if let Some(scope_identity) = scope_identity {
            container_identity.push(3);
            container_identity.extend_from_slice(&scope_identity);
        }
        let mut claim = SymbolIdentityClaim {
            symbol: SymbolId::from_bytes([0; 20]),
            repository: self.request.inputs()[0].source().source_ref().repository(),
            language: self.analyzer.language.as_str().to_owned(),
            kind,
            container: Some(container),
            container_identity,
            declared_identity: name.to_owned(),
            signature_discriminator: signature_discriminator.to_vec(),
            build_context_discriminator: self.request.build_context().digest().as_bytes().to_vec(),
        };
        claim.symbol = claim.derived_symbol();
        claim
    }

    fn module_for(&self, input: &ProjectSourceInput<'_>) -> Result<SymbolId, AdapterError> {
        self.module_by_file
            .get(&input.source().source_ref().span().file())
            .copied()
            .ok_or_else(|| provider_failure("project-module"))
    }

    fn state_mut(
        &mut self,
        input: &ProjectSourceInput<'_>,
    ) -> Result<&mut FileBuildState, AdapterError> {
        self.state_mut_by_file(input.source().source_ref().span().file())
    }

    fn state_mut_by_file(&mut self, file: FileId) -> Result<&mut FileBuildState, AdapterError> {
        self.states
            .get_mut(&file)
            .ok_or_else(|| provider_failure("project-file-state"))
    }

    fn provenance_for(&self, input: &ProjectSourceInput<'_>) -> Result<FactId, AdapterError> {
        self.provenance_for_file(input.source().source_ref().span().file())
    }

    fn provenance_for_file(&self, file: FileId) -> Result<FactId, AdapterError> {
        self.states
            .get(&file)
            .map(|state| state.provenance)
            .ok_or_else(|| provider_failure("project-provenance"))
    }

    fn input_for_file(
        &self,
        file: FileId,
    ) -> Result<&'request ProjectSourceInput<'source>, AdapterError> {
        self.request
            .inputs()
            .iter()
            .find(|input| input.source().source_ref().span().file() == file)
            .ok_or_else(|| provider_failure("project-file-input"))
    }

    fn definition_index(&self) -> Result<ProjectDefinitionIndex, AdapterError> {
        self.budget.expand(
            self.entities.len(),
            self.request.limits(),
            self.cancellation,
        )?;
        let mut index = BTreeMap::<String, Vec<SemanticEntity>>::new();
        for entity in &self.entities {
            if self.analyzer.language == SemanticProjectLanguage::Python
                && entity.kind == EntityKind::Field
            {
                // Python instance fields require the source-backed receiver path.
                continue;
            }
            // Import declarations identify the local alias, not the callable or
            // value behind it. Their definitions bind directly; references follow
            // the reviewed import-target path instead of adding the alias as a candidate.
            // Class-expression names, local TypeAliases and certified type-only fields
            // require their source-owned binding path instead of a file-wide spelling match.
            if !self.rust_local_symbols.contains(&entity.symbol)
                && !self.python_local_symbols.contains(&entity.symbol)
                && !self.typescript_owner_bound_symbols.contains(&entity.symbol)
                && !matches!(
                    entity.kind,
                    EntityKind::Module
                        | EntityKind::Namespace
                        | EntityKind::Import
                        | EntityKind::Export
                )
            {
                index
                    .entry(entity.name.clone())
                    .or_default()
                    .push(entity.clone());
            }
        }
        for candidates in index.values_mut() {
            candidates.sort_by_key(|entity| (entity.file, entity.span.start_byte(), entity.symbol));
        }
        Ok(index)
    }

    fn import_target_index(&self) -> Result<ProjectImportTargetIndex, AdapterError> {
        let mut index = BTreeMap::new();
        for import in &self.imports {
            self.budget
                .expand(1, self.request.limits(), self.cancellation)?;
            let current_path = self
                .path_by_file
                .get(&import.file)
                .map(String::as_str)
                .unwrap_or_default();
            let mut targets = self.module_target_files(current_path, &import.module)?;
            targets.sort_unstable();
            targets.dedup();
            index.insert((import.file, import.module.clone()), targets);
        }
        Ok(index)
    }

    fn module_target_files(
        &self,
        current_path: &str,
        module: &str,
    ) -> Result<Vec<FileId>, AdapterError> {
        let paths = self
            .path_by_file
            .iter()
            .map(|(file, path)| (*file, path.as_str()));
        let charge = || {
            self.budget.expand(
                self.path_by_file.len(),
                self.request.limits(),
                self.cancellation,
            )
        };
        if self.analyzer.language == SemanticProjectLanguage::TypeScript {
            return self.module_resolution.typescript_native_targets(
                current_path,
                module,
                paths,
                charge,
            );
        }
        if self.analyzer.language == SemanticProjectLanguage::Python {
            let Some((package, module)) = python_module_paths(current_path, module) else {
                return Ok(Vec::new());
            };
            charge()?;
            let mut package_files = Vec::new();
            let mut module_files = Vec::new();
            for (file, path) in paths {
                if path == package {
                    package_files.push(file);
                } else if module.as_deref() == Some(path) {
                    module_files.push(file);
                }
            }
            return Ok(if package_files.is_empty() {
                module_files
            } else {
                package_files
            });
        }
        let select = |matches_module_path: &dyn Fn(&str) -> bool| {
            charge()?;
            let matches = paths
                .clone()
                .filter_map(|(file, path)| matches_module_path(path).then_some(file));
            Ok::<Vec<FileId>, AdapterError>(matches.collect())
        };
        if let Some(candidates) = self.module_resolution.candidates(current_path, module) {
            for candidate in candidates {
                let targets = select(&|path| {
                    if self.analyzer.language == SemanticProjectLanguage::JavaScript {
                        javascript_module_path_matches(&candidate, path)
                    } else {
                        module_path_matches(&candidate, path)
                    }
                })?;
                if !targets.is_empty() {
                    return Ok(targets);
                }
            }
            return Ok(Vec::new());
        }
        select(&|path| module_matches(self.analyzer.language, current_path, module, path))
    }

    fn imports_for_file(&self, file: FileId) -> impl Iterator<Item = &ImportDraft> {
        self.imports_by_file
            .get(&file)
            .into_iter()
            .flatten()
            .filter_map(|index| self.imports.get(*index))
    }

    /// Resolve a source-backed child of a package with no written initializer bindings.
    fn python_child_module_file(
        &self,
        import: &ImportDraft,
        packages: &[FileId],
        imported: &str,
    ) -> Result<Option<FileId>, AdapterError> {
        let [initializer] = packages else {
            return Ok(None);
        };
        if !self
            .path_by_file
            .get(initializer)
            .is_some_and(|path| path.ends_with("/__init__.py"))
            || !self
                .input_for_file(*initializer)?
                .source()
                .bytes()
                .is_empty()
        {
            return Ok(None);
        }
        let Some(current_path) = self.path_by_file.get(&import.file) else {
            return Ok(None);
        };
        let child = python_child_specifier(&import.module, imported);
        let files = self.module_target_files(current_path, &child)?;
        let [file] = files.as_slice() else {
            return Ok(None);
        };
        Ok(Some(*file))
    }

    fn admit_resolution_candidates(
        &self,
        occurrence: &OccurrenceDraft,
        definitions: &ProjectDefinitionIndex,
        import_targets: &ProjectImportTargetIndex,
    ) -> Result<(), AdapterError> {
        let reserve = |count| {
            self.budget
                .expand(count, self.request.limits(), self.cancellation)
        };
        let count = |name: &str| definitions.get(name).map_or(0, Vec::len);
        reserve(count(&occurrence.name))?;
        if let Some(qualifier) = &occurrence.qualifier {
            reserve(count(qualifier))?;
        }
        if let Some(targets) = self
            .namespace_occurrence_targets
            .get(&occurrence.source.span())
        {
            reserve(targets.len())?;
        }
        if matches!(
            self.analyzer.language,
            SemanticProjectLanguage::Java
                | SemanticProjectLanguage::Cpp
                | SemanticProjectLanguage::CSharp
                | SemanticProjectLanguage::Php
                | SemanticProjectLanguage::C
        ) && occurrence.role == OccurrenceRole::CallSite
        {
            reserve(self.entities.len())?;
        }
        // Reserve every source that the binding recipe may expand, before it
        // collects symbols. A refused reservation never supplies a partial total.
        for import in self.imports_for_file(occurrence.file) {
            reserve(1)?;
            reserve(import.bindings.len())?;
            let targets = import_targets
                .get(&(import.file, import.module.clone()))
                .map_or(&[][..], Vec::as_slice);
            reserve(targets.len())?;
            for binding in &import.bindings {
                let name = match binding {
                    ImportBinding::Named { local, imported } if local == &occurrence.name => {
                        imported
                    }
                    ImportBinding::Wildcard | ImportBinding::Dart(_) => &occurrence.name,
                    ImportBinding::Namespace { local }
                        if occurrence.qualifier.as_ref() == Some(local) =>
                    {
                        &occurrence.name
                    }
                    _ => continue,
                };
                reserve(
                    count(name)
                        .checked_mul(targets.len())
                        .ok_or(SinkError::AccountingOverflow)?,
                )?;
                for target in targets {
                    reserve(
                        self.exports
                            .get(target)
                            .and_then(|exports| exports.get(name))
                            .map_or(0, Vec::len),
                    )?;
                }
            }
        }
        Ok(())
    }

    fn resolve_dart_occurrence(
        &self,
        occurrence: &OccurrenceDraft,
        definitions: &BTreeMap<String, Vec<SemanticEntity>>,
        import_targets: &BTreeMap<(FileId, String), Vec<FileId>>,
    ) -> ResolutionCandidates {
        let mut symbols = BTreeSet::new();
        let candidates = definitions.get(&occurrence.name).into_iter().flatten();
        if occurrence.qualifier.is_none() {
            symbols.extend(
                candidates
                    .clone()
                    .filter(|entity| {
                        entity.file == occurrence.file && entity.declaring_type.is_none()
                    })
                    .map(|entity| entity.symbol),
            );
            // A declaration shadows imports. Until lexical receiver inference is
            // available, nested same-name declarations must not produce a false
            // high-confidence binding to an imported function.
            let nested_shadow = candidates
                .clone()
                .any(|entity| entity.file == occurrence.file && entity.declaring_type.is_some());
            if nested_shadow || !symbols.is_empty() {
                if nested_shadow {
                    symbols.clear();
                }
                return ResolutionCandidates {
                    symbols: symbols.into_iter().collect(),
                    kind: ResolutionKind::Binding,
                };
            }
        } else if occurrence.qualifier.as_ref().is_some_and(|qualifier| {
            definitions
                .get(qualifier)
                .into_iter()
                .flatten()
                .any(|entity| entity.file == occurrence.file)
        }) {
            return ResolutionCandidates {
                symbols: Vec::new(),
                kind: ResolutionKind::Binding,
            };
        }
        for import in self.imports_for_file(occurrence.file) {
            if !import.bindings.iter().any(|binding| matches!(binding,
                ImportBinding::Dart(namespace) if namespace.admits(occurrence.qualifier.as_deref(), &occurrence.name))) {
                continue;
            }
            let Some(targets) = import_targets.get(&(import.file, import.module.clone())) else {
                continue;
            };
            symbols.extend(
                candidates
                    .clone()
                    .filter(|entity| {
                        targets.contains(&entity.file)
                            && entity.declaring_type.is_none()
                            && entity.visibility == EntityVisibility::Public
                    })
                    .map(|entity| entity.symbol),
            );
        }
        ResolutionCandidates {
            symbols: symbols.into_iter().collect(),
            kind: ResolutionKind::Binding,
        }
    }

    fn python_formal_target(&self, occurrence: &OccurrenceDraft) -> Option<SymbolId> {
        let owner = occurrence.enclosing_declaration?;
        self.symbol_by_declaration.get(&(occurrence.file, owner))?;
        let targets = self.python_formal_targets.get(&(occurrence.file, owner))?;
        let target = targets.get(occurrence.name.as_str())?.as_ref()?;
        if !target.admits(occurrence) {
            return None;
        }
        self.symbol_by_declaration
            .get(&(occurrence.file, target.declaration))
            .copied()
    }

    fn resolve_occurrence(
        &self,
        occurrence: &OccurrenceDraft,
        definitions: &BTreeMap<String, Vec<SemanticEntity>>,
        import_targets: &BTreeMap<(FileId, String), Vec<FileId>>,
        permit_global_fallback: bool,
        exact_import_binding: bool,
    ) -> Result<ResolutionCandidates, AdapterError> {
        self.budget
            .expand(1, self.request.limits(), self.cancellation)?;
        if occurrence.role == OccurrenceRole::Definition {
            return Ok(ResolutionCandidates {
                // Definition captures are already bound to their nearest
                // materialized declaration. Re-resolving by name would let an
                // enclosing same-name declaration contaminate the exact site.
                symbols: occurrence
                    .enclosing_declaration
                    .and_then(|declaration| {
                        self.symbol_by_declaration
                            .get(&(occurrence.file, declaration))
                    })
                    .copied()
                    .into_iter()
                    .collect(),
                kind: ResolutionKind::Binding,
            });
        }
        if self.analyzer.language == SemanticProjectLanguage::Python
            && occurrence.role == OccurrenceRole::CallSite
            && occurrence.syntax_kind == "python.from_import_call.call"
        {
            let target = match self
                .python_from_call_imports
                .get(&occurrence.source.span())
                .copied()
            {
                Some(binding) => self.python_named_import_target(
                    binding,
                    &occurrence.name,
                    definitions,
                    import_targets,
                    |kind| matches!(kind, EntityKind::Function | EntityKind::Class),
                )?,
                None => None,
            };
            return Ok(ResolutionCandidates {
                symbols: target.into_iter().collect(),
                kind: ResolutionKind::Binding,
            });
        }
        if self.analyzer.language == SemanticProjectLanguage::Python
            && occurrence.role == OccurrenceRole::CallSite
            && occurrence.syntax_kind == rootlight_adapter_sdk::PYTHON_MODULE_MEMBER_CALL
        {
            let target =
                self.python_module_member_target(occurrence, definitions, import_targets)?;
            return Ok(ResolutionCandidates {
                symbols: target.into_iter().collect(),
                kind: ResolutionKind::Binding,
            });
        }
        if ecmascript::computed_keys::is_reference(&occurrence.syntax_kind) {
            return Ok(ResolutionCandidates {
                symbols: self
                    .typescript_computed_keys
                    .get(&occurrence.source.span())
                    .copied()
                    .flatten()
                    .into_iter()
                    .collect(),
                kind: ResolutionKind::Binding,
            });
        }
        if self.analyzer.language == SemanticProjectLanguage::Python
            && matches!(
                (occurrence.role, occurrence.syntax_kind.as_str()),
                (OccurrenceRole::Reference, PYTHON_FORMAL_REFERENCE)
                    | (OccurrenceRole::Write, PYTHON_FORMAL_WRITE)
            )
        {
            return Ok(ResolutionCandidates {
                symbols: self.python_formal_target(occurrence).into_iter().collect(),
                kind: ResolutionKind::Binding,
            });
        }
        if self.analyzer.language == SemanticProjectLanguage::Python
            && rootlight_adapter_sdk::python_scope_binding_role(&occurrence.syntax_kind).is_some()
            && (occurrence.syntax_kind != "python.module_read.reference"
                || self
                    .python_scope_targets
                    .contains_key(&(occurrence.source.span(), occurrence.role)))
        {
            let target = self
                .python_scope_targets
                .get(&(occurrence.source.span(), occurrence.role))
                .and_then(|declaration| {
                    self.symbol_by_declaration
                        .get(&(occurrence.file, *declaration))
                });
            return Ok(ResolutionCandidates {
                symbols: target.copied().into_iter().collect(),
                kind: ResolutionKind::Binding,
            });
        }
        if self.analyzer.language == SemanticProjectLanguage::Python
            && matches!(
                occurrence.syntax_kind.as_str(),
                "python.local_read.reference" | "python.local_value_read.reference"
            )
        {
            let symbol = occurrence
                .enclosing_declaration
                .and_then(|owner| {
                    self.python_local_targets
                        .get(&(occurrence.file, owner))
                        .and_then(|targets| targets.get(occurrence.name.as_str()))
                })
                .and_then(Option::as_ref)
                .filter(|target| target.admits(occurrence))
                .and_then(|target| {
                    self.symbol_by_declaration
                        .get(&(occurrence.file, target.declaration))
                })
                .copied()
                .filter(|symbol| self.python_local_symbols.contains(symbol));
            return Ok(ResolutionCandidates {
                symbols: symbol.into_iter().collect(),
                kind: ResolutionKind::Binding,
            });
        }
        if self.analyzer.language == SemanticProjectLanguage::Python
            && occurrence.syntax_kind == "python.declared_captured_callable.call"
        {
            let target = self
                .python_scope_targets
                .get(&(occurrence.source.span(), OccurrenceRole::Read))
                .and_then(|declaration| {
                    self.symbol_by_declaration
                        .get(&(occurrence.file, *declaration))
                });
            return Ok(ResolutionCandidates {
                symbols: target.copied().into_iter().collect(),
                kind: ResolutionKind::Binding,
            });
        }
        if self.analyzer.language == SemanticProjectLanguage::Python
            && occurrence.role == OccurrenceRole::CallSite
            && matches!(
                occurrence.syntax_kind.as_str(),
                "python.declared_module_callable.call" | "python.call.call"
            )
            && let Some(symbol) = self
                .python_scope_targets
                .get(&(occurrence.source.span(), OccurrenceRole::Read))
                .and_then(|declaration| {
                    self.symbol_by_declaration
                        .get(&(occurrence.file, *declaration))
                })
                .filter(|symbol| self.python_module_callables.contains(symbol))
        {
            return Ok(ResolutionCandidates {
                symbols: vec![*symbol],
                kind: ResolutionKind::Binding,
            });
        }
        if self.analyzer.language == SemanticProjectLanguage::Python
            && matches!(
                occurrence.syntax_kind.as_str(),
                "python.declared_module_callable.call" | "python.doctest_module_callee.call"
            )
        {
            let candidates = definitions.get(&occurrence.name).into_iter().flatten();
            let mut selected = candidates.filter(|entity| {
                entity.file == occurrence.file
                    && self.python_module_callables.contains(&entity.symbol)
            });
            let one = selected.next().filter(|_| selected.next().is_none());
            return Ok(ResolutionCandidates {
                symbols: one.into_iter().map(|entity| entity.symbol).collect(),
                kind: ResolutionKind::Binding,
            });
        }
        if self.analyzer.language == SemanticProjectLanguage::Python
            && occurrence.syntax_kind == "python.computed_callee.call"
        {
            let target = self
                .python_scope_targets
                .get(&(occurrence.source.span(), OccurrenceRole::CallSite))
                .and_then(|declaration| {
                    self.symbol_by_declaration
                        .get(&(occurrence.file, *declaration))
                });
            return Ok(ResolutionCandidates {
                symbols: target.copied().into_iter().collect(),
                kind: ResolutionKind::Binding,
            });
        }
        if self.analyzer.language == SemanticProjectLanguage::Python
            && python_module_target_unavailable(&occurrence.syntax_kind)
        {
            return Ok(ResolutionCandidates {
                symbols: Vec::new(),
                kind: ResolutionKind::Binding,
            });
        }
        if self.analyzer.language == SemanticProjectLanguage::Java
            && matches!(
                occurrence.syntax_kind.as_str(),
                "java.local_receiver.reference" | "java.unproven_local_receiver.reference"
            )
        {
            return Ok(ResolutionCandidates {
                symbols: Vec::new(),
                kind: ResolutionKind::Binding,
            });
        }
        // The Structural native formal certificate has no project-layer owner join.
        // Retained metadata reports that limit instead of name-only adoption.
        if self.analyzer.language == SemanticProjectLanguage::Cpp
            && matches!(
                occurrence.syntax_kind.as_str(),
                "cpp.const_formal_receiver.reference" | "cpp.unproven_const_formal.reference"
            )
        {
            return Ok(ResolutionCandidates {
                symbols: Vec::new(),
                kind: ResolutionKind::Binding,
            });
        }
        if self.analyzer.language == SemanticProjectLanguage::Php
            && occurrence.syntax_kind.starts_with("php.ordinary_")
        {
            return Ok(ResolutionCandidates {
                symbols: Vec::new(),
                kind: ResolutionKind::Binding,
            });
        }
        if self.analyzer.language == SemanticProjectLanguage::Php
            && (occurrence.syntax_kind.starts_with("php.this_method.")
                || occurrence
                    .syntax_kind
                    .starts_with("php.unproven_this_method."))
        {
            return Ok(ResolutionCandidates {
                symbols: if php::site(&occurrence.syntax_kind)
                    && occurrence.role == OccurrenceRole::CallSite
                {
                    self.php_bindings
                        .get(&occurrence.source.span())
                        .map(|proof| vec![proof.target])
                        .unwrap_or_default()
                } else {
                    Vec::new()
                },
                kind: ResolutionKind::Binding,
            });
        }
        if self.analyzer.language == SemanticProjectLanguage::Go
            && go::occurrence(&occurrence.syntax_kind)
            && let Some(proof) = self.go_bindings.get(&occurrence.source.span())
        {
            return Ok(ResolutionCandidates {
                symbols: vec![proof.target],
                kind: ResolutionKind::Binding,
            });
        }
        if self.analyzer.language == SemanticProjectLanguage::Go
            && (matches!(
                occurrence.syntax_kind.as_str(),
                "go.call_formal.reference"
                    | "go.unproven_call_formal.reference"
                    | "go.package_function_candidate.reference"
                    | "go.function_value.reference"
            ) || occurrence
                .syntax_kind
                .starts_with("go.direct_file_function.")
                || occurrence
                    .syntax_kind
                    .starts_with("go.unproven_direct_function."))
        {
            return Ok(ResolutionCandidates {
                symbols: Vec::new(),
                kind: ResolutionKind::Binding,
            });
        }
        if self.analyzer.language == SemanticProjectLanguage::C
            && matches!(
                occurrence.syntax_kind.as_str(),
                "c.formal_value.reference" | "c.unproven_formal_value.reference"
            )
        {
            return Ok(ResolutionCandidates {
                symbols: Vec::new(),
                kind: ResolutionKind::Binding,
            });
        }
        if self.analyzer.language == SemanticProjectLanguage::Dart {
            self.admit_resolution_candidates(occurrence, definitions, import_targets)?;
            return Ok(self.resolve_dart_occurrence(occurrence, definitions, import_targets));
        }
        if self.analyzer.language == SemanticProjectLanguage::Rust
            && occurrence.role == OccurrenceRole::CallSite
        {
            if let Some(proof) = self.rust_trait_calls.get(&occurrence.source.span()) {
                self.budget.expand(
                    proof.symbols.len(),
                    self.request.limits(),
                    self.cancellation,
                )?;
                return Ok(ResolutionCandidates {
                    symbols: proof.symbols.clone(),
                    kind: ResolutionKind::DynamicDispatch,
                });
            }
            return Ok(ResolutionCandidates {
                symbols: self
                    .rust_module_calls
                    .get(&occurrence.source.span())
                    .map(|proof| proof.target)
                    .into_iter()
                    .collect(),
                kind: ResolutionKind::Binding,
            });
        }
        if let Some(declaration) = self
            .rust_bindings
            .get(&(occurrence.source.span(), occurrence.role))
        {
            return Ok(ResolutionCandidates {
                symbols: declaration
                    .and_then(|declaration| {
                        self.symbol_by_declaration
                            .get(&(occurrence.file, declaration))
                    })
                    .copied()
                    .into_iter()
                    .collect(),
                kind: ResolutionKind::Binding,
            });
        }
        if matches!(
            occurrence.syntax_kind.as_str(),
            "typescript.import_name.reference" | "javascript.import_name.reference"
        ) {
            let mut symbols = BTreeSet::new();
            if let Some((index, name)) = self.import_reference_names.get(&occurrence.source.span())
                && let Some(import) = self.imports.get(*index)
                && let Some(files) = import_targets.get(&(import.file, import.module.clone()))
            {
                self.budget
                    .expand(files.len(), self.request.limits(), self.cancellation)?;
                for file in files {
                    let targets = self.exports.get(file).and_then(|exports| exports.get(name));
                    self.budget.expand(
                        targets.map_or(0, Vec::len),
                        self.request.limits(),
                        self.cancellation,
                    )?;
                    symbols.extend(
                        targets
                            .into_iter()
                            .flatten()
                            .map(|target| target.entity.symbol),
                    );
                }
            }
            return Ok(ResolutionCandidates {
                symbols: symbols.into_iter().collect(),
                kind: ResolutionKind::Binding,
            });
        }
        if matches!(
            occurrence.syntax_kind.as_str(),
            "typescript.export_name.reference" | "javascript.export_name.reference"
        ) {
            self.budget.expand(
                self.export_reference_names
                    .get(&occurrence.source.span())
                    .and_then(|name| self.exports.get(&occurrence.file)?.get(name))
                    .map_or(0, Vec::len),
                self.request.limits(),
                self.cancellation,
            )?;
            // Export fields identify the public binding independently of a
            // same-spelled local declaration or an intermediate module alias.
            return Ok(ResolutionCandidates {
                symbols: self
                    .export_reference_names
                    .get(&occurrence.source.span())
                    .and_then(|name| self.exports.get(&occurrence.file)?.get(name))
                    .into_iter()
                    .flatten()
                    .map(|target| target.entity.symbol)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
                kind: ResolutionKind::Binding,
            });
        }
        self.admit_resolution_candidates(occurrence, definitions, import_targets)?;
        // TypeScript permits a type and a value with the same written name.
        // Native type identifiers select the type namespace; typeof operands
        // remain ordinary value identifiers. Imports may expose both namespaces.
        let admits_namespace = |entity: &&SemanticEntity| {
            // Lexical Rust bindings require the source-position lookup above.
            // A name-only path cannot recover visibility or callable dispatch.
            if self.rust_local_symbols.contains(&entity.symbol)
                || self.python_local_symbols.contains(&entity.symbol)
            {
                return false;
            }
            if self.analyzer.language == SemanticProjectLanguage::Python
                && occurrence.role == OccurrenceRole::CallSite
                && entity.kind == EntityKind::Variable
            {
                // The lexical slot can own a reference without proving its callable value.
                return false;
            }
            if self.analyzer.language == SemanticProjectLanguage::Rust {
                return match occurrence.role {
                    OccurrenceRole::TypeUse => matches!(
                        entity.kind,
                        EntityKind::Struct
                            | EntityKind::Enum
                            | EntityKind::Union
                            | EntityKind::Trait
                            | EntityKind::TypeAlias
                            | EntityKind::TypeParameter
                    ),
                    OccurrenceRole::CallSite => is_callable_entity_kind(entity.kind),
                    OccurrenceRole::Reference => !matches!(
                        entity.kind,
                        EntityKind::TypeAlias | EntityKind::TypeParameter | EntityKind::Trait
                    ),
                    _ => true,
                };
            }
            if !matches!(
                self.analyzer.language,
                SemanticProjectLanguage::JavaScript | SemanticProjectLanguage::TypeScript
            ) {
                return true;
            }
            match occurrence.role {
                OccurrenceRole::TypeUse => matches!(
                    entity.kind,
                    EntityKind::Class
                        | EntityKind::Enum
                        | EntityKind::Interface
                        | EntityKind::TypeAlias
                        | EntityKind::TypeParameter
                ),
                OccurrenceRole::Reference
                    if matches!(
                        occurrence.syntax_kind.as_str(),
                        "typescript.export_local.reference" | "javascript.export_local.reference"
                    ) =>
                {
                    true
                }
                OccurrenceRole::CallSite
                    if matches!(entity.kind, EntityKind::Export | EntityKind::Struct) =>
                {
                    false
                }
                OccurrenceRole::Reference | OccurrenceRole::CallSite => !matches!(
                    entity.kind,
                    EntityKind::Interface | EntityKind::TypeAlias | EntityKind::TypeParameter
                ),
                _ => true,
            }
        };
        if let Some(resolution) = self.resolve_reviewed_static_call(occurrence, definitions) {
            return Ok(resolution);
        }
        if matches!(
            (occurrence.role, occurrence.syntax_kind.as_str()),
            (OccurrenceRole::Reference, "typescript.identifier.reference")
                | (OccurrenceRole::CallSite, "typescript.call.call")
        ) && let Some(symbols) = self
            .typescript_imported_function_uses
            .get(&(occurrence.source.span(), occurrence.role))
        {
            return Ok(ResolutionCandidates {
                symbols: symbols.clone(),
                kind: ResolutionKind::Binding,
            });
        }
        if self
            .ecmascript_receiver_calls
            .contains(&occurrence.source.span())
        {
            return Ok(dynamic_dispatch_candidates(occurrence, definitions));
        }
        if let Some(targets) = self
            .namespace_occurrence_targets
            .get(&occurrence.source.span())
        {
            return Ok(ResolutionCandidates {
                symbols: targets
                    .iter()
                    .filter(|target| {
                        !target.type_only || ecmascript::references::is_type_position(occurrence)
                    })
                    .filter(|target| {
                        !target.module_namespace || occurrence.role != OccurrenceRole::CallSite
                    })
                    .map(|target| &target.entity)
                    .filter(admits_namespace)
                    .map(|entity| entity.symbol)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
                kind: ResolutionKind::Binding,
            });
        }
        if ecmascript::references::is_member_name(&occurrence.syntax_kind) {
            return Ok(ResolutionCandidates {
                symbols: Vec::new(),
                kind: ResolutionKind::Binding,
            });
        }
        if let Some(qualifier) = occurrence.qualifier.as_deref() {
            let mut namespace_symbols = BTreeSet::new();
            let mut native_namespace = false;
            for import in self
                .imports_for_file(occurrence.file)
                .filter(|import| import.admits(occurrence))
                .filter(|import| {
                    import.bindings.iter().any(|binding| {
                        matches!(
                            binding,
                            ImportBinding::Namespace { local } if local == qualifier
                        )
                    })
                })
            {
                let target_files = import_targets
                    .get(&(import.file, import.module.clone()))
                    .cloned()
                    .unwrap_or_default();
                if matches!(
                    self.analyzer.language,
                    SemanticProjectLanguage::JavaScript | SemanticProjectLanguage::TypeScript
                ) {
                    native_namespace = true;
                    namespace_symbols.extend(
                        target_files
                            .iter()
                            .filter_map(|file| self.exports.get(file)?.get(&occurrence.name))
                            .flatten()
                            .filter(|target| {
                                !target.type_only || occurrence.role == OccurrenceRole::TypeUse
                            })
                            .map(|target| &target.entity)
                            .filter(admits_namespace)
                            .map(|entity| entity.symbol),
                    );
                } else if let Some(candidates) = definitions.get(&occurrence.name) {
                    namespace_symbols.extend(
                        candidates
                            .iter()
                            .filter(admits_namespace)
                            .filter(|entity| target_files.contains(&entity.file))
                            .map(|entity| entity.symbol),
                    );
                }
            }
            if native_namespace || !namespace_symbols.is_empty() {
                return Ok(ResolutionCandidates {
                    symbols: namespace_symbols.into_iter().collect(),
                    kind: ResolutionKind::Binding,
                });
            }

            if self.analyzer.language == SemanticProjectLanguage::Rust
                && occurrence.syntax_kind.ends_with(".scoped_call")
            {
                let qualifier_tail = qualifier.rsplit("::").next().unwrap_or(qualifier);
                let qualifier_is_type =
                    definitions
                        .get(qualifier_tail)
                        .into_iter()
                        .flatten()
                        .any(|entity| {
                            matches!(
                                entity.kind,
                                EntityKind::Class
                                    | EntityKind::Enum
                                    | EntityKind::Interface
                                    | EntityKind::Struct
                                    | EntityKind::Trait
                                    | EntityKind::TypeAlias
                            )
                        });
                if qualifier_is_type {
                    let symbols = definitions
                        .get(&occurrence.name)
                        .into_iter()
                        .flatten()
                        .filter(|entity| {
                            entity.kind == EntityKind::Method
                                && entity.declaring_type.as_deref() == Some(qualifier_tail)
                        })
                        .map(|entity| entity.symbol)
                        .collect::<BTreeSet<_>>();
                    return Ok(ResolutionCandidates {
                        symbols: symbols.into_iter().collect(),
                        kind: ResolutionKind::Binding,
                    });
                } else {
                    let module = qualifier
                        .trim_start_matches("crate::")
                        .trim_start_matches("self::")
                        .trim_start_matches("super::")
                        .replace("::", "/");
                    let current_path = self
                        .path_by_file
                        .get(&occurrence.file)
                        .map(String::as_str)
                        .unwrap_or_default();
                    let target_files = self
                        .path_by_file
                        .iter()
                        .filter_map(|(file, path)| {
                            module_matches(
                                SemanticProjectLanguage::Rust,
                                current_path,
                                &module,
                                path,
                            )
                            .then_some(*file)
                        })
                        .collect::<BTreeSet<_>>();
                    let symbols = definitions
                        .get(&occurrence.name)
                        .into_iter()
                        .flatten()
                        .filter(|entity| target_files.contains(&entity.file))
                        .map(|entity| entity.symbol)
                        .collect::<BTreeSet<_>>();
                    if !symbols.is_empty() {
                        return Ok(ResolutionCandidates {
                            symbols: symbols.into_iter().collect(),
                            kind: ResolutionKind::Binding,
                        });
                    }
                }
            }

            if occurrence.syntax_kind != "python.qualified_call.call" {
                return Ok(dynamic_dispatch_candidates(occurrence, definitions));
            }
        }
        if occurrence.syntax_kind == "python.qualified_call.call" {
            // The import namespace route above supplies the receiver's evidence.
            return Ok(ResolutionCandidates {
                symbols: Vec::new(),
                kind: ResolutionKind::Binding,
            });
        }
        let python_import = self.analyzer.language == SemanticProjectLanguage::Python
            && occurrence.role == OccurrenceRole::ImportUse;
        if python_import && occurrence.syntax_kind != PYTHON_IMPORT_BINDING {
            return Ok(ResolutionCandidates {
                symbols: Vec::new(),
                kind: ResolutionKind::Binding,
            });
        }
        let mut symbols = definitions
            .get(&occurrence.name)
            .filter(|_| !exact_import_binding && !python_import)
            .into_iter()
            .flatten()
            .filter(admits_namespace)
            .filter(|entity| entity.kind != EntityKind::TypeParameter)
            .filter(|entity| entity.file == occurrence.file)
            .map(|entity| entity.symbol)
            .collect::<BTreeSet<_>>();
        let mut native_import = false;
        for import in self
            .imports_for_file(occurrence.file)
            .filter(|import| import.admits(occurrence))
        {
            let lookup_names = import
                .bindings
                .iter()
                .filter_map(|binding| match binding {
                    ImportBinding::Named { local, imported } if local == &occurrence.name => {
                        Some(imported.as_str())
                    }
                    ImportBinding::Wildcard => Some(occurrence.name.as_str()),
                    ImportBinding::Named { .. }
                    | ImportBinding::Namespace { .. }
                    | ImportBinding::SideEffect
                    | ImportBinding::Dart(_) => None,
                })
                .collect::<BTreeSet<_>>();
            let target_files = import_targets
                .get(&(import.file, import.module.clone()))
                .cloned()
                .unwrap_or_default();
            for lookup_name in lookup_names {
                if python_import
                    && let Some(file) =
                        self.python_child_module_file(import, &target_files, lookup_name)?
                    && let Some(child) = self.module_by_file.get(&file).copied()
                {
                    symbols.insert(child);
                    continue;
                }
                if matches!(
                    self.analyzer.language,
                    SemanticProjectLanguage::JavaScript | SemanticProjectLanguage::TypeScript
                ) {
                    native_import = true;
                    symbols.extend(
                        target_files
                            .iter()
                            .filter_map(|file| self.exports.get(file)?.get(lookup_name))
                            .flatten()
                            .filter(|target| {
                                !target.module_namespace
                                    || occurrence.role != OccurrenceRole::CallSite
                            })
                            .filter(|target| {
                                !target.type_only || occurrence.role == OccurrenceRole::TypeUse
                            })
                            .map(|target| &target.entity)
                            .filter(admits_namespace)
                            .map(|entity| entity.symbol),
                    );
                    continue;
                }
                if let Some(candidates) = definitions.get(lookup_name) {
                    symbols.extend(
                        candidates
                            .iter()
                            .filter(admits_namespace)
                            .filter(|entity| target_files.contains(&entity.file))
                            .map(|entity| entity.symbol),
                    );
                }
            }
        }
        if symbols.is_empty()
            && self.analyzer.language == SemanticProjectLanguage::Go
            && let (Some(package), Some(path)) = (
                self.package_by_file.get(&occurrence.file),
                self.path_by_file.get(&occurrence.file),
            )
            && let Some(candidates) = definitions.get(&occurrence.name)
        {
            let directory = project_directory(path);
            symbols.extend(
                candidates
                    .iter()
                    .filter(|entity| {
                        self.package_by_file.get(&entity.file) == Some(package)
                            && self
                                .path_by_file
                                .get(&entity.file)
                                .is_some_and(|candidate| project_directory(candidate) == directory)
                    })
                    .map(|entity| entity.symbol),
            );
        }
        if symbols.is_empty()
            && permit_global_fallback
            && !native_import
            && let Some(candidates) = definitions.get(&occurrence.name)
        {
            symbols.extend(
                candidates
                    .iter()
                    .filter(admits_namespace)
                    .filter(|entity| entity.kind != EntityKind::TypeParameter)
                    .map(|entity| entity.symbol),
            );
        }
        Ok(ResolutionCandidates {
            symbols: symbols.into_iter().collect(),
            kind: ResolutionKind::Binding,
        })
    }

    fn resolve_reviewed_static_call(
        &self,
        occurrence: &OccurrenceDraft,
        definitions: &BTreeMap<String, Vec<SemanticEntity>>,
    ) -> Option<ResolutionCandidates> {
        if occurrence.role != OccurrenceRole::CallSite {
            return None;
        }
        if !matches!(
            self.analyzer.language,
            SemanticProjectLanguage::Java
                | SemanticProjectLanguage::Cpp
                | SemanticProjectLanguage::CSharp
                | SemanticProjectLanguage::Php
                | SemanticProjectLanguage::C
        ) {
            return None;
        }
        let candidates = definitions.get(&occurrence.name)?;
        let caller = occurrence
            .enclosing_declaration
            .and_then(|declaration| {
                self.symbol_by_declaration
                    .get(&(occurrence.file, declaration))
            })
            .and_then(|symbol| self.entities.iter().find(|entity| entity.symbol == *symbol));
        let caller_type = caller.and_then(|entity| entity.declaring_type.as_deref());
        let qualifier = occurrence.qualifier.as_deref();
        let receiver_type = qualifier.and_then(|qualifier| {
            self.input_for_file(occurrence.file).ok().and_then(|input| {
                local_receiver_type(
                    input.source().bytes(),
                    caller.map_or(0, |entity| entity.span.start_byte()),
                    occurrence.source.span().start_byte(),
                    qualifier,
                    definitions,
                )
            })
        });
        let receiver_candidates = candidates
            .iter()
            .filter(|entity| match self.analyzer.language {
                SemanticProjectLanguage::Java => {
                    entity.kind == EntityKind::Method
                        && match qualifier {
                            Some("this") => entity.declaring_type.as_deref() == caller_type,
                            Some(_) => entity.declaring_type.as_deref() == receiver_type.as_deref(),
                            None => entity.declaring_type.as_deref() == caller_type,
                        }
                }
                SemanticProjectLanguage::Cpp => {
                    entity.kind == EntityKind::Method
                        && qualifier.is_some()
                        && entity.declaring_type.as_deref() == receiver_type.as_deref()
                }
                SemanticProjectLanguage::CSharp => {
                    entity.kind == EntityKind::Method
                        && qualifier.is_none()
                        && entity.declaring_type.as_deref() == caller_type
                }
                SemanticProjectLanguage::Php => {
                    entity.kind == EntityKind::Method
                        && qualifier == Some("$this")
                        && entity.declaring_type.as_deref() == caller_type
                }
                SemanticProjectLanguage::C => {
                    qualifier.is_none()
                        && entity.kind == EntityKind::Function
                        && entity.visibility == EntityVisibility::Public
                }
                SemanticProjectLanguage::Rust
                | SemanticProjectLanguage::TypeScript
                | SemanticProjectLanguage::JavaScript
                | SemanticProjectLanguage::Python
                | SemanticProjectLanguage::Go
                | SemanticProjectLanguage::Dart => false,
            })
            .collect::<Vec<_>>();
        let mut symbols = receiver_candidates
            .iter()
            .copied()
            .filter(|entity| call_arity_matches(occurrence.arity, entity.arity))
            .map(|entity| entity.symbol)
            .collect::<BTreeSet<_>>();
        // A missing extracted declaration signature must not erase an otherwise
        // unique receiver-bound call. Concrete arity mismatches still fail closed.
        let receiver_arities = receiver_candidates
            .iter()
            .map(|candidate| candidate.arity)
            .collect::<Vec<_>>();
        if symbols.is_empty()
            && permits_unique_unknown_arity_binding(occurrence.arity, &receiver_arities)
            && let [candidate] = receiver_candidates.as_slice()
        {
            symbols.insert(candidate.symbol);
        }
        Some(ResolutionCandidates {
            symbols: symbols.into_iter().collect(),
            kind: ResolutionKind::Binding,
        })
    }

    /// Connect a native-certified formal read to the project declaration and owner.
    fn materialize_python_formal_read(
        &mut self,
        reference: &OccurrenceRecord,
        owner: SymbolId,
        symbol: SymbolId,
    ) -> Result<(), AdapterError> {
        let mut read = reference.clone();
        read.role = OccurrenceRole::Read;
        read.syntax_kind = "python.parameter_body.read".to_owned();
        read.evidence.derivation.push(FactRef::Fact(reference.id));
        read.id = derive_occurrence_record_id(&read)
            .map_err(|_| provider_failure("project-python-formal-read-identity"))?;
        self.push_python_owned_read_relation(&read, owner, symbol)?;
        let file = read.file;
        self.push_record(IrRecord::Occurrence(read))?;
        self.state_mut_by_file(file)?
            .increment(FactDomain::Occurrences)
    }

    fn push_python_owned_read_relation(
        &mut self,
        read: &OccurrenceRecord,
        owner: SymbolId,
        symbol: SymbolId,
    ) -> Result<(), AdapterError> {
        let mut derivation = vec![
            FactRef::Fact(read.id),
            FactRef::Entity(owner),
            FactRef::Entity(symbol),
        ];
        derivation.sort_unstable();
        derivation.dedup();
        let mut edge = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository: read.repository,
            generation: read.generation,
            subject: RelationEndpoint::Entity(owner),
            predicate: RelationPredicate::Reads,
            object: RelationEndpoint::Entity(symbol),
            confidence: read.confidence,
            evidence_kind: EvidenceKind::Derived,
            provenance: read.provenance,
            evidence: FactEvidence {
                source: Some(read.source.clone()),
                derivation,
            },
        };
        edge.id = derive_relation_record_id(&edge)
            .map_err(|_| provider_failure("project-python-read-relation-identity"))?;
        self.push_record(IrRecord::Relation(edge))?;
        self.state_mut_by_file(read.file)?
            .increment(FactDomain::Relations)
    }

    fn add_occurrence_relations(
        &mut self,
        occurrence: &OccurrenceRecord,
        candidates: &[SymbolId],
    ) -> Result<(), AdapterError> {
        if occurrence.role == OccurrenceRole::Definition {
            return Ok(());
        }
        let scoped_role = rootlight_adapter_sdk::python_scope_binding_role(&occurrence.syntax_kind);
        if (scoped_role == Some(OccurrenceRole::Read)
            || occurrence.syntax_kind == "python.local_value_read.reference")
            && let (Some(owner), OccurrenceTarget::Resolved { symbol }) =
                (occurrence.enclosing, &occurrence.target)
        {
            return self.push_python_owned_read_relation(occurrence, owner, *symbol);
        }
        let predicate = match occurrence.role {
            OccurrenceRole::CallSite
                if matches!(occurrence.target, OccurrenceTarget::Resolved { .. }) =>
            {
                RelationPredicate::Calls
            }
            OccurrenceRole::CallSite => RelationPredicate::DispatchCandidate,
            OccurrenceRole::TypeUse if scoped_role == Some(OccurrenceRole::TypeUse) => {
                RelationPredicate::UsesType
            }
            OccurrenceRole::Write
                if matches!(
                    occurrence.syntax_kind.as_str(),
                    "python.written_store.reference" | PYTHON_FORMAL_WRITE
                ) || scoped_role == Some(OccurrenceRole::Write) =>
            {
                RelationPredicate::Writes
            }
            _ => RelationPredicate::RefersTo,
        };
        for candidate in candidates {
            self.push_relation(
                occurrence.file,
                RelationEndpoint::Occurrence(occurrence.id),
                predicate,
                RelationEndpoint::Entity(*candidate),
                occurrence.confidence.get(),
                EvidenceKind::Derived,
                occurrence.source.clone(),
            )?;
        }
        if predicate == RelationPredicate::Calls
            && let (OccurrenceTarget::Resolved { symbol }, Some(owner)) =
                (&occurrence.target, occurrence.enclosing)
            && self
                .typescript_callback_owners
                .get(&occurrence.source.span())
                == Some(&owner)
        {
            self.push_relation(
                occurrence.file,
                RelationEndpoint::Entity(owner),
                predicate,
                RelationEndpoint::Entity(*symbol),
                occurrence.confidence.get(),
                EvidenceKind::Derived,
                occurrence.source.clone(),
            )?;
        }
        if let (OccurrenceRole::CallSite, OccurrenceTarget::Resolved { symbol: tested }, Some(test)) =
            (occurrence.role, &occurrence.target, occurrence.enclosing)
            && self
                .entities
                .iter()
                .any(|entity| entity.symbol == test && entity.is_test)
        {
            self.push_relation(
                occurrence.file,
                RelationEndpoint::Entity(test),
                RelationPredicate::Tests,
                RelationEndpoint::Entity(*tested),
                occurrence.confidence.get(),
                EvidenceKind::Derived,
                occurrence.source.clone(),
            )?;
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "relation construction mirrors the normalized IR evidence contract"
    )]
    fn push_relation(
        &mut self,
        file: FileId,
        subject: RelationEndpoint,
        predicate: RelationPredicate,
        object: RelationEndpoint,
        confidence_value: u16,
        evidence_kind: EvidenceKind,
        source: SourceRef,
    ) -> Result<(), AdapterError> {
        let mut record = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository: source.repository(),
            generation: source.generation(),
            subject,
            predicate,
            object,
            confidence: confidence(confidence_value)?,
            evidence_kind,
            provenance: self.provenance_for_file(file)?,
            evidence: FactEvidence {
                derivation: self
                    .go_bindings
                    .get(&source.span())
                    .map(|proof| proof.derivation.clone())
                    .or_else(|| {
                        self.php_bindings
                            .get(&source.span())
                            .map(|proof| proof.derivation.clone())
                    })
                    .or_else(|| {
                        self.rust_module_calls
                            .get(&source.span())
                            .map(|proof| proof.derivation.clone())
                    })
                    .or_else(|| {
                        self.rust_trait_calls
                            .get(&source.span())
                            .map(|proof| proof.derivation.clone())
                    })
                    .unwrap_or_default(),
                source: Some(source),
            },
        };
        record.id = derive_relation_record_id(&record)
            .map_err(|_| provider_failure("project-relation-identity"))?;
        self.push_record(IrRecord::Relation(record))?;
        self.state_mut_by_file(file)?
            .increment(FactDomain::Relations)
    }

    fn external_entity(
        &mut self,
        file: FileId,
        name: &str,
        source: SourceRef,
    ) -> Result<SemanticEntity, AdapterError> {
        if let Some(existing) = self
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::ExternalSymbol && entity.name == name)
        {
            return Ok(existing.clone());
        }
        let container = ContainerRef::Repository(source.repository());
        let claim = self.symbol_claim(EntityKind::ExternalSymbol, container, name, name, None);
        let symbol = claim.symbol;
        let provenance = self.provenance_for_file(file)?;
        let entity = SemanticEntity {
            symbol,
            name: name.to_owned(),
            kind: EntityKind::ExternalSymbol,
            visibility: EntityVisibility::Unknown,
            declaring_type: None,
            arity: None,
            is_test: false,
            file,
            span: source.span(),
            source: source.clone(),
        };
        self.push_record(IrRecord::Entity(EntityRecord {
            id: symbol,
            repository: source.repository(),
            generation: source.generation(),
            kind: EntityKind::ExternalSymbol,
            language: self.analyzer.language.as_str().to_owned(),
            tier: STRUCTURAL_TIER,
            canonical_name: name.to_owned(),
            display_name: name.to_owned(),
            qualified_name: name.to_owned(),
            container: Some(container),
            visibility: EntityVisibility::Unknown,
            flags: vec![EntityFlag::External, EntityFlag::Synthetic],
            provenance,
            evidence: direct_evidence(source.clone()),
        }))?;
        self.push_record(IrRecord::Extension(
            new_symbol_identity_claim_envelope(&claim, source.generation(), provenance, source)
                .map_err(|_| provider_failure("project-symbol-identity-claim"))?,
        ))?;
        self.entities.push(entity.clone());
        self.state_mut_by_file(file)?
            .increment(FactDomain::Entities)?;
        self.state_mut_by_file(file)?
            .increment(FactDomain::Extensions)?;
        Ok(entity)
    }

    fn push_diagnostic(
        &mut self,
        input: &ProjectSourceInput<'_>,
        diagnostic: &AdapterDiagnostic,
    ) -> Result<(), AdapterError> {
        let source = diagnostic
            .source()
            .cloned()
            .or_else(|| Some(input.source().source_ref().clone()));
        let message = match diagnostic.code().as_str() {
            "invalid-utf8" => "source is not valid utf-8",
            PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC => {
                "project syntax facts exceeded the bounded semantic limit"
            }
            PROJECT_DIAGNOSTICS_TRUNCATED_CODE => PROJECT_DIAGNOSTICS_TRUNCATED_MESSAGE,
            GO_GIN_ROUTE_INCOMPLETE_CODE => GO_GIN_ROUTE_INCOMPLETE_MESSAGE,
            _ => "parser recovered from malformed or incomplete syntax",
        };
        let mut record = DiagnosticRecord {
            id: FactId::from_bytes([0; 20]),
            repository: input.source().source_ref().repository(),
            generation: input.source().source_ref().generation(),
            code: diagnostic.code().as_str().to_owned(),
            message: message.to_owned(),
            severity: diagnostic.severity(),
            source: source.clone(),
            coverage_effect: diagnostic.coverage_effect(),
            provenance: self.provenance_for(input)?,
            evidence: FactEvidence {
                source,
                derivation: Vec::new(),
            },
        };
        record.id = derive_diagnostic_record_id(&record)
            .map_err(|_| provider_failure("project-diagnostic-identity"))?;
        self.push_record(IrRecord::Diagnostic(record))?;
        self.record_diagnostic_coverage(input, diagnostic)?;
        let state = self.state_mut(input)?;
        state.increment(FactDomain::Diagnostics)
    }

    fn record_diagnostic_coverage(
        &mut self,
        input: &ProjectSourceInput<'_>,
        diagnostic: &AdapterDiagnostic,
    ) -> Result<(), AdapterError> {
        let state = self.state_mut(input)?;
        state.status = merge_status(state.status, diagnostic.coverage_effect());
        Ok(())
    }

    fn push_relation_gap(
        &mut self,
        input: &ProjectSourceInput<'_>,
        span: SourceSpan,
        detail: &str,
    ) -> Result<(), AdapterError> {
        self.push_source_gap(input, span, FactDomain::Relations, detail)
    }

    fn push_source_gap(
        &mut self,
        input: &ProjectSourceInput<'_>,
        span: SourceSpan,
        domain: FactDomain,
        detail: &str,
    ) -> Result<(), AdapterError> {
        let source = source_for_span(input, span);
        let mut record = SkippedRegion {
            id: FactId::from_bytes([0; 20]),
            repository: source.repository(),
            generation: source.generation(),
            source: source.clone(),
            domain,
            reason: SkippedRegionReason::UnsupportedConstruct,
            detail: detail.to_owned(),
            provenance: self.provenance_for(input)?,
            evidence: direct_evidence(source),
        };
        record.id = derive_skipped_region_id(&record)
            .map_err(|_| provider_failure("project-skip-identity"))?;
        self.push_record(IrRecord::SkippedRegion(record))?;
        let state = self.state_mut(input)?;
        state.status = merge_status(state.status, CoverageStatus::Bounded);
        state.skipped_regions = state
            .skipped_regions
            .checked_add(1)
            .ok_or_else(|| provider_failure("project-accounting"))?;
        state.increment(FactDomain::Diagnostics)
    }

    fn push_skipped_region(
        &mut self,
        input: &ProjectSourceInput<'_>,
        span: SourceSpan,
    ) -> Result<(), AdapterError> {
        let source = source_for_span(input, span);
        let mut record = SkippedRegion {
            id: FactId::from_bytes([0; 20]),
            repository: source.repository(),
            generation: source.generation(),
            source: source.clone(),
            domain: FactDomain::Entities,
            reason: SkippedRegionReason::ParseError,
            detail: "parser-recovery-region".to_owned(),
            provenance: self.provenance_for(input)?,
            evidence: direct_evidence(source),
        };
        record.id = derive_skipped_region_id(&record)
            .map_err(|_| provider_failure("project-skip-identity"))?;
        self.push_record(IrRecord::SkippedRegion(record))?;
        let state = self.state_mut(input)?;
        state.status = merge_status(state.status, CoverageStatus::Bounded);
        state.skipped_regions = state
            .skipped_regions
            .checked_add(1)
            .ok_or_else(|| provider_failure("project-accounting"))?;
        state.skipped_bytes = state
            .skipped_bytes
            .checked_add(span_len(span))
            .ok_or_else(|| provider_failure("project-accounting"))?;
        state.increment(FactDomain::Diagnostics)
    }
}

fn source_for_span(input: &ProjectSourceInput<'_>, span: SourceSpan) -> SourceRef {
    let full = input.source().source_ref();
    SourceRef::new(
        full.repository(),
        full.generation(),
        span,
        full.content_hash(),
        None,
    )
}

fn direct_evidence(source: SourceRef) -> FactEvidence {
    FactEvidence {
        source: Some(source),
        derivation: Vec::new(),
    }
}

fn generated_flag(generated: bool) -> Vec<EntityFlag> {
    if generated {
        vec![EntityFlag::Generated]
    } else {
        Vec::new()
    }
}

fn declaration_visibility(
    language: SemanticProjectLanguage,
    source: &[u8],
    span: SourceSpan,
    header: &str,
    name: &str,
) -> EntityVisibility {
    if matches!(
        language,
        SemanticProjectLanguage::TypeScript | SemanticProjectLanguage::JavaScript
    ) && let Ok(start) = usize::try_from(span.start_byte())
        && let Some(prefix) = source.get(..start)
    {
        let line_start = prefix
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |index| index.saturating_add(1));
        if prefix
            .get(line_start..)
            .and_then(|value| std::str::from_utf8(value).ok())
            .is_some_and(|value| value.trim_start().starts_with("export "))
        {
            return EntityVisibility::Public;
        }
    }
    infer_visibility(language, header, name)
}

fn infer_visibility(
    language: SemanticProjectLanguage,
    header: &str,
    name: &str,
) -> EntityVisibility {
    match language {
        SemanticProjectLanguage::Rust => {
            if header.trim_start().starts_with("pub") {
                EntityVisibility::Public
            } else {
                EntityVisibility::Private
            }
        }
        SemanticProjectLanguage::TypeScript | SemanticProjectLanguage::JavaScript => {
            if header.contains("export ") {
                EntityVisibility::Public
            } else {
                EntityVisibility::Unknown
            }
        }
        SemanticProjectLanguage::Python => {
            if name.starts_with('_') {
                EntityVisibility::Private
            } else {
                EntityVisibility::Unknown
            }
        }
        SemanticProjectLanguage::Dart => {
            if name.starts_with('_') {
                EntityVisibility::Private
            } else {
                EntityVisibility::Public
            }
        }
        SemanticProjectLanguage::Go => {
            if name.starts_with(|character: char| character.is_ascii_uppercase()) {
                EntityVisibility::Public
            } else {
                EntityVisibility::Private
            }
        }
        SemanticProjectLanguage::Java | SemanticProjectLanguage::CSharp => {
            if header.contains("public ") {
                EntityVisibility::Public
            } else if header.contains("private ") {
                EntityVisibility::Private
            } else {
                EntityVisibility::Restricted
            }
        }
        SemanticProjectLanguage::Cpp | SemanticProjectLanguage::C => {
            if header.trim_start().starts_with("static ") {
                EntityVisibility::Private
            } else {
                EntityVisibility::Public
            }
        }
        SemanticProjectLanguage::Php => {
            if header.contains("private ") {
                EntityVisibility::Private
            } else if header.contains("protected ") {
                EntityVisibility::Restricted
            } else {
                EntityVisibility::Public
            }
        }
    }
}

fn occurrence_target(name: &str, resolution: &BoundedResolutionCandidates) -> OccurrenceTarget {
    if resolution.total_count == 0 {
        return OccurrenceTarget::Unresolved {
            text_hash: content_hash(name.as_bytes()),
        };
    }
    if let [symbol] = resolution.symbols.as_slice()
        && resolution.total_count == 1
        && resolution.kind == ResolutionKind::Binding
        && resolution.completeness == CoverageStatus::Complete
    {
        return OccurrenceTarget::Resolved { symbol: *symbol };
    }
    OccurrenceTarget::Candidates {
        symbols: resolution.symbols.clone(),
        total_count: resolution.total_count,
        completeness: resolution.completeness,
    }
}

fn bound_resolution_candidates(
    mut resolution: ResolutionCandidates,
    maximum_symbols: usize,
) -> Result<BoundedResolutionCandidates, AdapterError> {
    resolution.symbols.sort_unstable();
    resolution.symbols.dedup();
    let total_count = u64::try_from(resolution.symbols.len())
        .map_err(|_| provider_failure("project-candidate-count"))?;
    let truncated = resolution.symbols.len() > maximum_symbols;
    resolution.symbols.truncate(maximum_symbols);
    Ok(BoundedResolutionCandidates {
        symbols: resolution.symbols,
        total_count,
        completeness: match resolution.kind {
            ResolutionKind::Binding if truncated => CoverageStatus::Bounded,
            ResolutionKind::Binding => CoverageStatus::Complete,
            ResolutionKind::DynamicDispatch => CoverageStatus::Unknown,
        },
        kind: resolution.kind,
    })
}

fn confidence(value: u16) -> Result<Confidence, AdapterError> {
    Confidence::new(value).map_err(|_| provider_failure("project-confidence"))
}

fn contains_span(container: SourceSpan, child: SourceSpan) -> bool {
    container.file() == child.file()
        && container.start_byte() <= child.start_byte()
        && container.end_byte() >= child.end_byte()
}

fn span_len(span: SourceSpan) -> usize {
    usize::try_from(span.end_byte().saturating_sub(span.start_byte())).unwrap_or(usize::MAX)
}

fn source_text(bytes: &[u8], span: SourceSpan) -> Option<&str> {
    let start = usize::try_from(span.start_byte()).ok()?;
    let end = usize::try_from(span.end_byte()).ok()?;
    std::str::from_utf8(bytes.get(start..end)?).ok()
}

fn positive_test_declarations(
    language: SemanticProjectLanguage,
    facts: &[SyntaxFact],
) -> BTreeSet<u64> {
    match language {
        SemanticProjectLanguage::Rust => adjacent_test_declarations(
            facts,
            "rust.test_attribute.test_attribute",
            "rust.function.declaration",
        ),
        SemanticProjectLanguage::Java => enclosing_test_declarations(
            facts,
            "java.test_attribute.test_attribute",
            "java.method.declaration",
        ),
        SemanticProjectLanguage::Cpp => enclosing_test_declarations(
            facts,
            "cpp.test_attribute.test_attribute",
            "cpp.function.declaration",
        ),
        SemanticProjectLanguage::TypeScript
        | SemanticProjectLanguage::JavaScript
        | SemanticProjectLanguage::Python
        | SemanticProjectLanguage::Go
        | SemanticProjectLanguage::CSharp
        | SemanticProjectLanguage::Php
        | SemanticProjectLanguage::C
        | SemanticProjectLanguage::Dart => BTreeSet::new(),
    }
}

fn adjacent_test_declarations(
    facts: &[SyntaxFact],
    attribute_label: &str,
    declaration_label: &str,
) -> BTreeSet<u64> {
    let mut source_order = facts.iter().collect::<Vec<_>>();
    source_order.sort_unstable_by_key(|fact| {
        (
            fact.span().start_byte(),
            fact.span().end_byte(),
            fact.depth(),
            fact.local_id(),
        )
    });
    let mut pending_parents = BTreeSet::new();
    let mut tests = BTreeSet::new();
    for fact in source_order {
        if fact.syntax_kind().as_str() == attribute_label {
            pending_parents.insert(fact.parent());
            continue;
        }
        if fact.kind() == SyntaxFactKind::Declaration
            && pending_parents.remove(&fact.parent())
            && fact.syntax_kind().as_str() == declaration_label
        {
            tests.insert(fact.local_id());
        }
    }
    tests
}

fn enclosing_test_declarations(
    facts: &[SyntaxFact],
    attribute_label: &str,
    declaration_label: &str,
) -> BTreeSet<u64> {
    let facts_by_id = facts
        .iter()
        .map(|fact| (fact.local_id(), fact))
        .collect::<BTreeMap<_, _>>();
    facts
        .iter()
        .filter(|fact| fact.syntax_kind().as_str() == attribute_label)
        .filter_map(|attribute| {
            let mut parent = attribute.parent();
            let mut remaining = facts.len();
            while let Some(parent_id) = parent {
                if remaining == 0 {
                    return None;
                }
                remaining -= 1;
                let candidate = facts_by_id.get(&parent_id).copied()?;
                if candidate.kind() == SyntaxFactKind::Declaration
                    && candidate.syntax_kind().as_str() == declaration_label
                {
                    return Some(candidate.local_id());
                }
                parent = candidate.parent();
            }
            None
        })
        .collect()
}

fn declaration_is_test(language: SemanticProjectLanguage, path: &str, name: &str) -> bool {
    if matches!(
        language,
        SemanticProjectLanguage::Java | SemanticProjectLanguage::Cpp
    ) {
        return false;
    }
    let path = path.replace('\\', "/").to_ascii_lowercase();
    let file_name = path.rsplit('/').next().unwrap_or(path.as_str());
    let test_path = path
        .split('/')
        .any(|component| matches!(component, "test" | "tests" | "__tests__"))
        || file_name.starts_with("test_")
        || file_name.ends_with("_test.py")
        || file_name.ends_with("_test.go")
        || file_name.contains(".test.")
        || file_name.contains(".spec.");
    test_path
        || match language {
            SemanticProjectLanguage::Python => {
                name.starts_with("test_") || name.starts_with("Test")
            }
            SemanticProjectLanguage::Rust
            | SemanticProjectLanguage::TypeScript
            | SemanticProjectLanguage::JavaScript
            | SemanticProjectLanguage::Go
            | SemanticProjectLanguage::Java
            | SemanticProjectLanguage::Cpp
            | SemanticProjectLanguage::CSharp
            | SemanticProjectLanguage::Php
            | SemanticProjectLanguage::C
            | SemanticProjectLanguage::Dart => false,
        }
}

fn project_directory(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(directory, _)| directory)
}

fn rust_impl_self_type_name(self_type: &str) -> Option<&str> {
    let self_type = self_type.trim();
    if self_type.starts_with('<') {
        return None;
    }
    let ungeneric = self_type
        .split_once('<')
        .map_or(self_type, |(prefix, _)| prefix)
        .trim();
    let name = ungeneric.rsplit("::").next()?.trim();
    is_identifier(name).then_some(name)
}

fn enclosing_scope(
    fact: &SyntaxFact,
    facts_by_id: &BTreeMap<u64, &SyntaxFact>,
    scopes: &BTreeMap<u64, SymbolId>,
) -> Option<SymbolId> {
    let mut parent = fact.parent();
    let mut remaining = facts_by_id.len();
    while let Some(parent_id) = parent {
        if remaining == 0 {
            return None;
        }
        remaining -= 1;
        if let Some(symbol) = scopes.get(&parent_id) {
            return Some(*symbol);
        }
        parent = facts_by_id.get(&parent_id).and_then(|fact| fact.parent());
    }
    None
}

fn enclosing_callable_declaration(
    fact: &SyntaxFact,
    facts_by_id: &BTreeMap<u64, &SyntaxFact>,
    declaration_kinds: &BTreeMap<u64, EntityKind>,
) -> Option<u64> {
    enclosing_declaration_matching(
        fact,
        facts_by_id,
        declaration_kinds,
        is_callable_entity_kind,
    )
}

fn enclosing_declaration_matching(
    fact: &SyntaxFact,
    facts_by_id: &BTreeMap<u64, &SyntaxFact>,
    declaration_kinds: &BTreeMap<u64, EntityKind>,
    eligible: impl Fn(EntityKind) -> bool,
) -> Option<u64> {
    let mut parent = fact.parent();
    let mut remaining = facts_by_id.len();
    while let Some(parent_id) = parent {
        if remaining == 0 {
            return None;
        }
        remaining -= 1;
        if declaration_kinds
            .get(&parent_id)
            .copied()
            .is_some_and(&eligible)
        {
            return Some(parent_id);
        }
        parent = facts_by_id.get(&parent_id).and_then(|fact| fact.parent());
    }
    None
}

/// Find the written lambda separating a call from its current declaration owner.
fn call_lambda<'fact>(
    call: &SyntaxFact,
    owner: Option<u64>,
    facts: &BTreeMap<u64, &'fact SyntaxFact>,
    cancellation: &Cancellation,
) -> Result<Option<&'fact SyntaxFact>, AdapterError> {
    let owner_fact = owner.and_then(|owner| facts.get(&owner)).copied();
    let mut enclosed = call;
    for index in 0..facts.len() {
        check_periodically(index, cancellation)?;
        let Some(parent) = enclosed.parent().and_then(|id| facts.get(&id)).copied() else {
            break;
        };
        if Some(parent.local_id()) == owner
            || parent.depth() >= enclosed.depth()
            || !contains_span(parent.span(), enclosed.span())
        {
            break;
        }
        if (TypeScriptLambdaScopes::is_lambda(parent)
            || (parent.kind() == SyntaxFactKind::Scope
                && parent.syntax_kind().as_str() == "javascript.lambda.scope"))
            && owner_fact.is_none_or(|owner| {
                parent.span() != owner.span() && contains_span(owner.span(), parent.span())
            })
        {
            return Ok(Some(parent));
        }
        enclosed = parent;
    }
    Ok(None)
}

fn enclosing_rust_impl_scope_before_declaration<'fact>(
    fact: &SyntaxFact,
    facts_by_id: &BTreeMap<u64, &'fact SyntaxFact>,
) -> Option<&'fact SyntaxFact> {
    let mut parent = fact.parent();
    let mut remaining = facts_by_id.len();
    while let Some(parent_id) = parent {
        if remaining == 0 {
            return None;
        }
        remaining -= 1;
        let candidate = facts_by_id.get(&parent_id).copied()?;
        if candidate.kind() == SyntaxFactKind::Declaration {
            return None;
        }
        if candidate.kind() == SyntaxFactKind::Scope
            && candidate.syntax_kind().as_str() == "rust.impl.scope"
        {
            return Some(candidate);
        }
        parent = candidate.parent();
    }
    None
}

fn is_call_fact(fact: &SyntaxFact) -> bool {
    let label = fact.syntax_kind().as_str();
    label.ends_with(".call") || label.ends_with(".scoped_call")
}

fn is_call_name_fact(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Occurrence && fact.syntax_kind().as_str().ends_with(".call_name")
}

fn terminal_call_names(facts: &[SyntaxFact]) -> BTreeMap<u64, u64> {
    let mut captures = facts
        .iter()
        .filter(|fact| is_call_fact(fact) || is_call_name_fact(fact))
        .collect::<Vec<_>>();
    captures.sort_unstable_by(|left, right| {
        left.span()
            .start_byte()
            .cmp(&right.span().start_byte())
            .then_with(|| right.span().end_byte().cmp(&left.span().end_byte()))
            .then_with(|| is_call_name_fact(left).cmp(&is_call_name_fact(right)))
            .then_with(|| left.local_id().cmp(&right.local_id()))
    });

    let mut active_calls = Vec::<&SyntaxFact>::new();
    let mut names_by_call = BTreeMap::<u64, Option<u64>>::new();
    for capture in captures {
        while active_calls
            .last()
            .is_some_and(|call| !contains_span(call.span(), capture.span()))
        {
            active_calls.pop();
        }
        if is_call_name_fact(capture) {
            if let Some(call) = active_calls.last() {
                names_by_call
                    .entry(call.local_id())
                    .and_modify(|name| *name = None)
                    .or_insert(Some(capture.local_id()));
            }
        } else {
            active_calls.push(capture);
        }
    }
    names_by_call
        .into_iter()
        .filter_map(|(call, name)| name.map(|name| (call, name)))
        .collect()
}

fn is_definition_fact(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Occurrence
        && fact.syntax_kind().as_str().ends_with(".definition")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedOccurrenceName<'a> {
    name: &'a str,
    qualifier: Option<&'a str>,
}

fn occurrence_name(value: &str, call: bool) -> Option<ParsedOccurrenceName<'_>> {
    if is_identifier(value) {
        return Some(ParsedOccurrenceName {
            name: value,
            qualifier: None,
        });
    }
    if !call {
        return None;
    }
    [".", "::"].into_iter().find_map(|separator| {
        let (qualifier, name) = value.rsplit_once(separator)?;
        if !is_identifier(name)
            || qualifier.is_empty()
            || !qualifier.split(separator).all(is_identifier)
        {
            return None;
        }
        Some(ParsedOccurrenceName {
            name,
            qualifier: Some(qualifier),
        })
    })
}

fn call_receiver<'call>(call: &'call str, terminal_name: &str) -> Option<&'call str> {
    let open = call.find('(')?;
    let prefix = call.get(..open)?.trim_end();
    let terminal_start = prefix.rfind(terminal_name)?;
    let before_terminal = prefix.get(..terminal_start)?.trim_end();
    let before_terminal = before_terminal
        .strip_suffix("template")
        .unwrap_or(before_terminal)
        .trim_end();
    let receiver = [".", "::", "->"]
        .into_iter()
        .find_map(|separator| before_terminal.strip_suffix(separator))
        .map(str::trim)?;
    let receiver = receiver
        .rsplit_once(['.', ':', '>', ' '])
        .map_or(receiver, |(_, tail)| tail)
        .trim();
    (is_identifier(receiver) || receiver == "$this").then_some(receiver)
}

const fn gin_http_verb(name: &str) -> Option<&'static str> {
    match name.as_bytes() {
        b"GET" => Some("GET"),
        b"POST" => Some("POST"),
        b"PUT" => Some("PUT"),
        b"PATCH" => Some("PATCH"),
        b"DELETE" => Some("DELETE"),
        b"HEAD" => Some("HEAD"),
        b"OPTIONS" => Some("OPTIONS"),
        _ => None,
    }
}

fn reviewed_gin_receiver(
    bytes: &[u8],
    route: &OccurrenceDraft,
    receiver: &str,
    aliases: &BTreeSet<&str>,
    occurrences: &[OccurrenceDraft],
) -> bool {
    occurrences.iter().any(|initializer| {
        if initializer.file != route.file
            || initializer.role != OccurrenceRole::CallSite
            || initializer.source.span().start_byte() >= route.source.span().start_byte()
            || initializer.enclosing_declaration != route.enclosing_declaration
            || !matches!(initializer.name.as_str(), "Default" | "New")
            || !initializer
                .qualifier
                .as_deref()
                .is_some_and(|qualifier| aliases.contains(qualifier))
        {
            return false;
        }
        let Ok(start) = usize::try_from(initializer.source.span().start_byte()) else {
            return false;
        };
        let Ok(end) = usize::try_from(initializer.source.span().end_byte()) else {
            return false;
        };
        let line_start = bytes
            .get(..start)
            .and_then(|prefix| prefix.iter().rposition(|byte| *byte == b'\n'))
            .map_or(0, |newline| newline + 1);
        let line_end = bytes
            .get(end..)
            .and_then(|suffix| suffix.iter().position(|byte| *byte == b'\n'))
            .and_then(|newline| end.checked_add(newline))
            .unwrap_or(bytes.len());
        let Ok(line) = std::str::from_utf8(bytes.get(line_start..line_end).unwrap_or_default())
        else {
            return false;
        };
        let compact = line
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect::<String>();
        let Some(call) = initializer.call_text.as_deref() else {
            return false;
        };
        let expected = format!("{receiver}:={call}");
        compact == expected || compact == format!("{expected};")
    })
}

fn call_arguments(call: &str) -> Option<Vec<&str>> {
    let open = call.find('(')?;
    let close = call.rfind(')')?;
    if open >= close {
        return None;
    }
    let body = call.get(open + 1..close)?;
    let mut arguments = Vec::new();
    let mut start = 0;
    let mut depth = 0_u8;
    let mut quote = None;
    let mut escaped = false;
    for (offset, character) in body.char_indices() {
        if let Some(active_quote) = quote {
            if escaped {
                escaped = false;
            } else if character == '\\' && active_quote != '`' {
                escaped = true;
            } else if character == active_quote {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' | '`' => quote = Some(character),
            '(' | '[' | '{' => depth = depth.checked_add(1)?,
            ')' | ']' | '}' => depth = depth.checked_sub(1)?,
            ',' if depth == 0 => {
                let argument = body.get(start..offset)?.trim();
                if argument.is_empty() {
                    return None;
                }
                arguments.push(argument);
                if arguments.len() > 64 {
                    return None;
                }
                start = offset + 1;
            }
            _ => {}
        }
    }
    if quote.is_some() || depth != 0 {
        return None;
    }
    let argument = body.get(start..)?.trim();
    if !argument.is_empty() {
        arguments.push(argument);
    }
    (!arguments.is_empty() && arguments.len() <= 64).then_some(arguments)
}

fn literal_route_path(value: &str) -> Option<&str> {
    let value = value.trim();
    let quote = value.chars().next()?;
    if !matches!(quote, '"' | '`') || value.chars().last()? != quote {
        return None;
    }
    let inner = value.get(quote.len_utf8()..value.len().checked_sub(quote.len_utf8())?)?;
    (!inner.is_empty() && inner.starts_with('/') && !inner.contains(['\\', '\r', '\n', '"', '`']))
        .then_some(inner)
}

fn call_arity_matches(call: Option<usize>, declaration: Option<usize>) -> bool {
    matches!((call, declaration), (Some(call), Some(declaration)) if call == declaration)
}

fn permits_unique_unknown_arity_binding(
    call_arity: Option<usize>,
    receiver_arities: &[Option<usize>],
) -> bool {
    call_arity.is_some() && receiver_arities == [None]
}

fn local_receiver_type(
    bytes: &[u8],
    scope_start: u64,
    call_start: u64,
    receiver: &str,
    definitions: &BTreeMap<String, Vec<SemanticEntity>>,
) -> Option<String> {
    if !is_identifier(receiver) || receiver == "$this" {
        return None;
    }
    let scope_start = usize::try_from(scope_start).ok()?;
    let call_start = usize::try_from(call_start).ok()?;
    let prefix = std::str::from_utf8(bytes.get(scope_start..call_start)?).ok()?;
    for statement in prefix.rsplit(';') {
        // Balanced initializer braces do not end a lexical scope. An
        // unmatched closing brace does, so do not bind through it.
        if has_unmatched_closing_brace(statement) {
            return None;
        }
        let (declaration, initializer) = statement.split_once('=').unwrap_or((statement, ""));
        let tokens = tokenize_identifiers(declaration);
        let Some(pair) = tokens
            .windows(2)
            .rev()
            .find(|pair| pair[1] == receiver && is_identifier(&pair[0]))
        else {
            continue;
        };
        if pair[0] != "auto" && is_declared_type(definitions, &pair[0]) {
            return Some(pair[0].clone());
        }
        if pair[0] == "auto" {
            let constructor = initializer.split_once('(')?.0;
            let candidate = tokenize_identifiers(constructor).into_iter().last()?;
            if is_declared_type(definitions, &candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn has_unmatched_closing_brace(value: &str) -> bool {
    let mut depth = 0_u32;
    let mut quote = None;
    let mut escaped = false;
    for character in value.chars() {
        if let Some(active_quote) = quote {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == active_quote {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' | '`' => quote = Some(character),
            '{' => depth = depth.saturating_add(1),
            '}' if depth == 0 => return true,
            '}' => depth -= 1,
            _ => {}
        }
    }
    false
}

fn is_declared_type(definitions: &BTreeMap<String, Vec<SemanticEntity>>, name: &str) -> bool {
    definitions.get(name).is_some_and(|entities| {
        entities.iter().any(|entity| {
            matches!(
                entity.kind,
                EntityKind::Class
                    | EntityKind::Enum
                    | EntityKind::Interface
                    | EntityKind::Struct
                    | EntityKind::Trait
                    | EntityKind::TypeAlias
            )
        })
    })
}

fn parameter_arity(signature: &str) -> Option<usize> {
    delimited_arity(signature, '(', ')')
}

fn call_arity(call: &str) -> Option<usize> {
    delimited_arity(call, '(', ')')
}

fn delimited_arity(value: &str, open: char, close: char) -> Option<usize> {
    let start = value.find(open)?;
    let end = value.rfind(close)?;
    let body = value.get(start + open.len_utf8()..end)?.trim();
    if body.is_empty() {
        return Some(0);
    }
    let mut depth = 0_u32;
    let mut arity = 1_usize;
    for character in body.chars() {
        match character {
            '(' | '[' | '{' | '<' => depth = depth.checked_add(1)?,
            ')' | ']' | '}' | '>' => depth = depth.checked_sub(1)?,
            ',' if depth == 0 => arity = arity.checked_add(1)?,
            _ => {}
        }
    }
    (depth == 0).then_some(arity)
}

fn is_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.chars().next().is_some_and(|character| {
            character == '_' || character == '$' || character.is_alphabetic()
        })
        && value
            .chars()
            .all(|character| character == '_' || character == '$' || character.is_alphanumeric())
}

fn declaration_header(language: SemanticProjectLanguage, declaration: &str) -> String {
    let line_end = declaration.find('\n').unwrap_or(declaration.len());
    match language {
        SemanticProjectLanguage::Python => declaration
            .get(..line_end)
            .unwrap_or(declaration)
            .trim()
            .to_owned(),
        SemanticProjectLanguage::Go
            if declaration
                .get(..line_end)
                .unwrap_or(declaration)
                .contains(" interface") =>
        {
            declaration
                .get(..line_end)
                .unwrap_or(declaration)
                .trim()
                .to_owned()
        }
        _ => {
            let first_line = declaration.get(..line_end).unwrap_or(declaration);
            let brace = match first_line.find('{') {
                Some(first) if first_line[..first].contains('<') => {
                    top_level_declaration_brace(first_line).unwrap_or(line_end)
                }
                Some(first) => first,
                None => line_end,
            };
            declaration
                .get(..brace.min(line_end))
                .unwrap_or(declaration)
                .trim()
                .trim_end_matches(';')
                .trim()
                .to_owned()
        }
    }
}

fn top_level_declaration_brace(declaration: &str) -> Option<usize> {
    let mut angles = 0_usize;
    let mut parentheses = 0_usize;
    let mut brackets = 0_usize;
    let mut previous = None;
    for (offset, character) in declaration.char_indices() {
        match character {
            '<' => angles = angles.saturating_add(1),
            '>' if angles > 0 && previous != Some('=') => angles -= 1,
            '(' => parentheses = parentheses.saturating_add(1),
            ')' if parentheses > 0 => parentheses -= 1,
            '[' => brackets = brackets.saturating_add(1),
            ']' if brackets > 0 => brackets -= 1,
            // Object-shaped generic bounds are not the declaration body.
            '{' if angles == 0 && parentheses == 0 && brackets == 0 => return Some(offset),
            _ => {}
        }
        previous = Some(character);
    }
    None
}

fn quoted_interface_definition_is_direct(
    field: &SyntaxFact,
    definition: &SyntaxFact,
    interface: &SyntaxFact,
    interface_name: &SyntaxFact,
) -> bool {
    field.kind() == SyntaxFactKind::Declaration
        && field.syntax_kind().as_str() == "typescript.field.declaration"
        && definition.kind() == SyntaxFactKind::Occurrence
        && definition.parent() == Some(field.local_id())
        && definition.span().start_byte() < definition.span().end_byte()
        && contains_span(field.span(), definition.span())
        && interface.kind() == SyntaxFactKind::Declaration
        && interface.syntax_kind().as_str() == "typescript.interface.declaration"
        && contains_span(interface.span(), field.span())
        && interface.span() != field.span()
        && interface_name.kind() == SyntaxFactKind::Occurrence
        && interface_name.syntax_kind().as_str() == "typescript.type_identifier.definition"
        && interface_name.parent() == Some(interface.local_id())
        && contains_span(interface.span(), interface_name.span())
        && interface_name.span().end_byte() <= field.span().start_byte()
}

fn select_unique_syntax_fact<'a>(facts: &[&'a SyntaxFact]) -> Option<&'a SyntaxFact> {
    let selected = facts.first().copied()?;
    facts
        .iter()
        .copied()
        .all(|candidate| {
            candidate.span() == selected.span()
                && candidate.syntax_kind().as_str() == selected.syntax_kind().as_str()
        })
        .then_some(selected)
}

fn python_written_effect_role(label: &str) -> Option<OccurrenceRole> {
    match label {
        "python.written_store.reference" | PYTHON_FORMAL_WRITE => Some(OccurrenceRole::Write),
        PYTHON_AUGMENTED_TARGET_LOAD
        | "python.written_expression_load.reference"
        | PYTHON_WRITTEN_NAME_LOAD
        | "python.local_value_read.reference" => Some(OccurrenceRole::Read),
        _ => rootlight_adapter_sdk::python_scope_binding_role(label)
            .filter(|role| matches!(role, OccurrenceRole::Read | OccurrenceRole::Write)),
    }
}

fn python_module_target_unavailable(label: &str) -> bool {
    python_written_effect_role(label).is_some()
        || matches!(
            label,
            "python.module_binding_unavailable.reference"
                | "python.attribute_name.reference"
                | "python.keyword_argument_name.reference"
                | "python.module_call_unavailable.call"
                | "python.local_binding_unavailable.reference"
                | "python.local_call_unavailable.call"
                | "python.parameter_callee.call"
                | "python.doctest_callee.call"
        )
}

fn formal_binding_context_metadata(
    fact: &SyntaxFact,
) -> Option<(SemanticProjectLanguage, &'static str)> {
    if fact.kind() != SyntaxFactKind::Signature {
        return None;
    }
    match fact.syntax_kind().as_str() {
        "c.formal_binding_context.signature" => Some((
            SemanticProjectLanguage::C,
            "c-formal-proof-is-limited-to-direct-arguments-in-a-single-clean-call-statement",
        )),
        "python.assignment_binding_unavailable.signature" => Some((
            SemanticProjectLanguage::Python,
            "python-written-assignment-general-binding-nonmodule-and-complex-target-identity-unavailable",
        )),
        "python.module_assignment_unavailable.signature" => Some((
            SemanticProjectLanguage::Python,
            "python-written-module-assignment-name-uniqueness-syntax-or-complete-native-proof-unavailable",
        )),
        "python.parameter_binding_context.signature" => Some((
            SemanticProjectLanguage::Python,
            "python-function-binding-proof-is-limited-to-the-ordinary-formal-read-subset",
        )),
        "cpp.const_formal_context.signature" => Some((
            SemanticProjectLanguage::Cpp,
            "cpp-const-reference-formal-proof-is-limited-to-subscript-receivers-in-a-clean-function-body",
        )),
        "csharp.formal_context.signature" => Some((
            SemanticProjectLanguage::CSharp,
            "csharp-formal-proof-is-limited-to-ordinary-member-and-element-receivers-in-a-clean-method-body",
        )),
        "java.local_receiver_context.signature" => Some((
            SemanticProjectLanguage::Java,
            "java-local-receiver-proof-does-not-evaluate-types-initializers-or-method-dispatch",
        )),
        "java.setter_binding_context.signature" => Some((
            SemanticProjectLanguage::Java,
            "java-formal-binding-proof-is-limited-to-single-assignment-setters",
        )),
        "php.ordinary_clean_file.signature"
        | "php.ordinary_function_context.signature"
        | "php.ordinary_formal_target.signature"
        | "php.ordinary_call_target.signature"
        | "php.ordinary_call_context.signature" => Some((
            SemanticProjectLanguage::Php,
            "php-ordinary-source-proof-requires-current-physical-file-and-native-owner-joins",
        )),
        "php.this_class_context.signature" | "php.this_method_context.signature" => Some((
            SemanticProjectLanguage::Php,
            "php-written-method-proof-does-not-select-a-runtime-implementation",
        )),
        "go.call_formal_context.signature" => Some((
            SemanticProjectLanguage::Go,
            "go-call-argument-proof-requires-clean-free-function-and-no-formal-rebinding-or-inner-function",
        )),
        "go.composite_formal_context.signature" => Some((
            SemanticProjectLanguage::Go,
            "go-formal-proof-is-limited-to-ascii-free-functions-and-direct-single-return-literal-values",
        )),
        _ => None,
    }
}

fn is_ocaml_written_binding_metadata(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && matches!(
            fact.syntax_kind().as_str(),
            "ocaml.written_bindings_file.signature"
                | "ocaml.match_formal_target.signature"
                | "ocaml.direct_file_target.signature"
        )
}

// Native admission certifies the direct Interface Field function-type return.
// The raw lambda Scope must bridge to that exact accepted written Field.
fn typescript_interface_function_return_owner(
    field: &SyntaxFact,
    facts: &BTreeMap<u64, &SyntaxFact>,
    definitions: &BTreeMap<u64, Vec<&SyntaxFact>>,
    file_span: SourceSpan,
    cancellation: &Cancellation,
) -> Result<Option<u64>, AdapterError> {
    cancellation.check()?;
    let Some([definition]) = definitions.get(&field.local_id()).map(Vec::as_slice) else {
        return Ok(None);
    };
    let Some(scope) = field.parent().and_then(|id| facts.get(&id)).copied() else {
        return Ok(None);
    };
    let Some(outer) = scope.parent().and_then(|id| facts.get(&id)).copied() else {
        return Ok(None);
    };
    let Some(interface) = outer.parent().and_then(|id| facts.get(&id)).copied() else {
        return Ok(None);
    };
    let Some([outer_definition]) = definitions.get(&outer.local_id()).map(Vec::as_slice) else {
        return Ok(None);
    };
    let Some([interface_definition]) = definitions.get(&interface.local_id()).map(Vec::as_slice)
    else {
        return Ok(None);
    };
    if field.kind() != SyntaxFactKind::Declaration
        || field.syntax_kind().as_str() != "typescript.field.declaration"
        || definition.kind() != SyntaxFactKind::Occurrence
        || definition.parent() != Some(field.local_id())
        || definition.syntax_kind().as_str()
            != "typescript.interface_field.property_identifier.definition"
        || !contains_span(field.span(), definition.span())
        || definition.span().start_byte() == definition.span().end_byte()
        || scope.kind() != SyntaxFactKind::Scope
        || scope.syntax_kind().as_str() != "typescript.lambda.scope"
        || outer.kind() != SyntaxFactKind::Declaration
        || outer.syntax_kind().as_str() != "typescript.field.declaration"
        || outer_definition.kind() != SyntaxFactKind::Occurrence
        || outer_definition.parent() != Some(outer.local_id())
        || outer_definition.syntax_kind().as_str() != "typescript.property_identifier.definition"
        || !contains_span(outer.span(), outer_definition.span())
        || outer_definition.span().start_byte() < outer.span().start_byte()
        || outer_definition.span().start_byte() == outer_definition.span().end_byte()
        || outer_definition.span().end_byte() >= scope.span().start_byte()
        || interface.kind() != SyntaxFactKind::Declaration
        || interface.syntax_kind().as_str() != "typescript.interface.declaration"
        || interface_definition.kind() != SyntaxFactKind::Occurrence
        || interface_definition.parent() != Some(interface.local_id())
        || interface_definition.syntax_kind().as_str() != "typescript.type_identifier.definition"
        || !contains_span(interface.span(), interface_definition.span())
        || interface.span().start_byte() >= interface_definition.span().start_byte()
        || interface_definition.span().start_byte() == interface_definition.span().end_byte()
        || interface_definition.span().end_byte() >= outer.span().start_byte()
        || !contains_span(file_span, interface.span())
        || !contains_span(interface.span(), outer.span())
        || !contains_span(outer.span(), scope.span())
        || !contains_span(scope.span(), field.span())
        || scope.span().end_byte() != outer.span().end_byte()
        || scope.span().start_byte() >= field.span().start_byte()
        || field.span().end_byte() >= scope.span().end_byte()
    {
        return Ok(None);
    }
    let mut parent = interface.parent().and_then(|id| facts.get(&id)).copied();
    if let Some(scope) = parent.filter(|fact| {
        (fact.kind() == SyntaxFactKind::Scope && fact.span() == interface.span())
            || fact.syntax_kind().as_str() == "typescript.interface.scope"
    }) {
        if scope.kind() != SyntaxFactKind::Scope
            || scope.syntax_kind().as_str() != "typescript.interface.scope"
            || scope.span() != interface.span()
        {
            return Ok(None);
        }
        parent = scope.parent().and_then(|id| facts.get(&id)).copied();
    }
    let mut enclosed = interface.span();
    for index in 0..facts.len() {
        check_periodically(index, cancellation)?;
        let Some(fact) = parent else {
            return Ok(None);
        };
        if !contains_span(fact.span(), enclosed) || !contains_span(file_span, fact.span()) {
            return Ok(None);
        }
        if fact.kind() == SyntaxFactKind::Module {
            let rooted = fact
                .parent()
                .and_then(|id| facts.get(&id))
                .is_some_and(|root| {
                    root.kind() == SyntaxFactKind::Root
                        && root.span() == file_span
                        && root.parent().is_none()
                });
            return Ok((fact.span() == file_span && rooted).then_some(outer.local_id()));
        }
        if !matches!(
            fact.kind(),
            SyntaxFactKind::Scope | SyntaxFactKind::Declaration
        ) {
            return Ok(None);
        }
        parent = fact.parent().and_then(|id| facts.get(&id)).copied();
        enclosed = fact.span();
    }
    Ok(None)
}

// The native certificate proves Alias.value/function_type.return_type/object_type.
// The project bridge must retain that exact written Alias across its lambda Scope.
fn typescript_function_type_return_owner(
    field: &SyntaxFact,
    facts: &BTreeMap<u64, &SyntaxFact>,
    definitions: &BTreeMap<u64, Vec<&SyntaxFact>>,
    file_span: SourceSpan,
    cancellation: &Cancellation,
) -> Result<Option<u64>, AdapterError> {
    cancellation.check()?;
    let Some([definition]) = definitions.get(&field.local_id()).map(Vec::as_slice) else {
        return Ok(None);
    };
    if field.kind() != SyntaxFactKind::Declaration
        || field.syntax_kind().as_str() != "typescript.field.declaration"
        || definition.kind() != SyntaxFactKind::Occurrence
        || definition.parent() != Some(field.local_id())
        || definition.syntax_kind().as_str()
            != "typescript.type_alias.property_identifier.definition"
        || !contains_span(field.span(), definition.span())
        || definition.span().start_byte() == definition.span().end_byte()
    {
        return Ok(None);
    }
    let Some(scope) = field.parent().and_then(|id| facts.get(&id)).copied() else {
        return Ok(None);
    };
    let Some(owner) = scope.parent().and_then(|id| facts.get(&id)).copied() else {
        return Ok(None);
    };
    let Some([owner_definition]) = definitions.get(&owner.local_id()).map(Vec::as_slice) else {
        return Ok(None);
    };
    if scope.kind() != SyntaxFactKind::Scope
        || scope.syntax_kind().as_str() != "typescript.lambda.scope"
        || owner.kind() != SyntaxFactKind::Declaration
        || owner.syntax_kind().as_str() != "typescript.type_alias.declaration"
        || owner_definition.kind() != SyntaxFactKind::Occurrence
        || owner_definition.parent() != Some(owner.local_id())
        || owner_definition.syntax_kind().as_str() != "typescript.type_identifier.definition"
        || !contains_span(file_span, owner.span())
        || !contains_span(owner.span(), scope.span())
        || !contains_span(scope.span(), field.span())
        || !contains_span(owner.span(), owner_definition.span())
        || owner.span().start_byte() >= owner_definition.span().start_byte()
        || owner_definition.span().start_byte() == owner_definition.span().end_byte()
        || owner_definition.span().end_byte() >= scope.span().start_byte()
        || scope.span().start_byte() >= field.span().start_byte()
        || field.span().end_byte() >= scope.span().end_byte()
    {
        return Ok(None);
    }
    let mut parent = owner.parent().and_then(|id| facts.get(&id)).copied();
    if let Some(scope) = parent.filter(|scope| scope.kind() == SyntaxFactKind::Scope) {
        if scope.syntax_kind().as_str() != "typescript.type_alias.scope"
            || scope.span() != owner.span()
        {
            return Ok(None);
        }
        parent = scope.parent().and_then(|id| facts.get(&id)).copied();
    }
    let Some(module) = parent.filter(|fact| fact.kind() == SyntaxFactKind::Module) else {
        return Ok(None);
    };
    let Some(root) = module.parent().and_then(|id| facts.get(&id)).copied() else {
        return Ok(None);
    };
    Ok((module.span() == file_span
        && root.kind() == SyntaxFactKind::Root
        && root.span() == file_span
        && root.parent().is_none())
    .then_some(owner.local_id()))
}

fn is_parameter_property_marker(label: &str) -> bool {
    matches!(
        label,
        PARAMETER_PROPERTY_SIGNATURE
            | PARAMETER_PROPERTY_DECLARATION
            | PARAMETER_PROPERTY_DEFINITION
    )
}

fn enclosing_typescript_property_declaration<'a>(
    fact: &SyntaxFact,
    facts: &BTreeMap<u64, &'a SyntaxFact>,
) -> Option<&'a SyntaxFact> {
    let mut parent = fact.parent();
    let mut depth = fact.depth();
    let span = fact.span();
    while let Some(current) = parent.and_then(|id| facts.get(&id).copied()) {
        if current.depth() >= depth || !contains_span(current.span(), span) {
            return None;
        }
        match current.kind() {
            SyntaxFactKind::Declaration => return Some(current),
            SyntaxFactKind::Scope => {
                parent = current.parent();
                depth = current.depth();
            }
            _ => return None,
        }
    }
    None
}

#[derive(Default)]
struct TypeScriptParameterPropertyProjections {
    owners: BTreeMap<u64, (u64, u64)>,
    static_fields: BTreeSet<u64>,
}

fn project_typescript_parameter_properties(
    facts: &mut Vec<SyntaxFact>,
    bytes: &[u8],
    cancellation: &Cancellation,
) -> Result<TypeScriptParameterPropertyProjections, AdapterError> {
    let by_id = facts
        .iter()
        .map(|fact| (fact.local_id(), fact))
        .collect::<BTreeMap<_, _>>();
    let mut definitions = BTreeMap::<u64, Vec<&SyntaxFact>>::new();
    let mut formals = BTreeMap::<u64, Vec<&SyntaxFact>>::new();
    for (index, fact) in facts.iter().enumerate() {
        check_periodically(index, cancellation)?;
        let Some(parent) = fact.parent() else {
            continue;
        };
        if is_definition_fact(fact) && fact.syntax_kind().as_str() != PARAMETER_PROPERTY_DEFINITION
        {
            definitions.entry(parent).or_default().push(fact);
        } else if fact.kind() == SyntaxFactKind::Signature
            && fact.syntax_kind().as_str() == "typescript.parameters.signature"
        {
            formals.entry(parent).or_default().push(fact);
        }
    }

    let mut result = TypeScriptParameterPropertyProjections::default();
    let mut field_names = BTreeMap::new();
    for (index, definition) in facts.iter().enumerate() {
        check_periodically(index, cancellation)?;
        if definition.kind() == SyntaxFactKind::Signature
            && definition.syntax_kind().as_str() == STATIC_CLASS_FIELD_SIGNATURE
        {
            if let Some(field) = enclosing_typescript_property_declaration(definition, &by_id)
                && field.syntax_kind().as_str() == "typescript.field.declaration"
                && let Some([name]) = definitions.get(&field.local_id()).map(Vec::as_slice)
                && name.syntax_kind().as_str() == "typescript.property_identifier.definition"
                && contains_span(field.span(), name.span())
                && definition.span().end_byte() <= name.span().start_byte()
                && source_text(bytes, definition.span()) == Some("static")
            {
                result.static_fields.insert(field.local_id());
            }
            continue;
        }
        if definition.kind() != SyntaxFactKind::Occurrence
            || definition.syntax_kind().as_str() != PARAMETER_PROPERTY_DEFINITION
        {
            continue;
        }
        let Some(parameter) = definition
            .parent()
            .and_then(|parent| by_id.get(&parent).copied())
        else {
            continue;
        };
        let Some([name]) = definitions.get(&parameter.local_id()).map(Vec::as_slice) else {
            continue;
        };
        if parameter.kind() != SyntaxFactKind::Declaration
            || parameter.syntax_kind().as_str() != "typescript.parameter.declaration"
            || name.syntax_kind().as_str() != "typescript.identifier.definition"
            || name.span() != parameter.span()
            || definition.span() != name.span()
            || definition.span().start_byte() >= definition.span().end_byte()
            || definition.depth() <= parameter.depth()
        {
            continue;
        }
        let Some(constructor) = enclosing_typescript_property_declaration(parameter, &by_id) else {
            continue;
        };
        field_names
            .entry((constructor.local_id(), definition.span().start_byte()))
            .and_modify(|entry| *entry = None)
            .or_insert(Some((definition, parameter)));
    }

    let mut projections = BTreeMap::new();
    for (index, signature) in facts.iter().enumerate() {
        check_periodically(index, cancellation)?;
        if signature.kind() != SyntaxFactKind::Signature
            || signature.syntax_kind().as_str() != PARAMETER_PROPERTY_SIGNATURE
            || source_text(bytes, signature.span()).is_none()
        {
            continue;
        }
        let Some(constructor) = enclosing_typescript_property_declaration(signature, &by_id) else {
            continue;
        };
        let constructor_id = constructor.local_id();
        let Some([name]) = definitions.get(&constructor_id).map(Vec::as_slice) else {
            continue;
        };
        let Some([parameters]) = formals.get(&constructor_id).map(Vec::as_slice) else {
            continue;
        };
        if constructor.syntax_kind().as_str() != "typescript.method.declaration"
            || name.syntax_kind().as_str() != "typescript.property_identifier.definition"
            || source_text(bytes, name.span()) != Some("constructor")
            || !contains_span(constructor.span(), name.span())
            || !contains_span(constructor.span(), parameters.span())
            || !contains_span(parameters.span(), signature.span())
            || name.span().end_byte() > parameters.span().start_byte()
            || parameters.span().end_byte() >= constructor.span().end_byte()
        {
            continue;
        }
        let Some(class) = enclosing_typescript_property_declaration(constructor, &by_id) else {
            continue;
        };
        if !matches!(
            class.syntax_kind().as_str(),
            "typescript.class.declaration"
                | "typescript.abstract_class.declaration"
                | "typescript.class_expression.declaration"
        ) {
            continue;
        }

        let mut names = field_names.range(
            (constructor_id, signature.span().start_byte())
                ..(constructor_id, signature.span().end_byte()),
        );
        let Some((_, Some((definition, parameter)))) = names.next() else {
            continue;
        };
        if names.next().is_some()
            || !contains_span(signature.span(), definition.span())
            || signature.span().start_byte() == definition.span().start_byte()
        {
            continue;
        }
        projections
            .entry(definition.local_id())
            .and_modify(|entry| *entry = None)
            .or_insert(Some((
                signature,
                *definition,
                *parameter,
                constructor_id,
                class.local_id(),
            )));
    }

    let declaration_label = SyntaxKindLabel::new(PARAMETER_PROPERTY_DECLARATION)
        .map_err(|_| provider_failure("project-parameter-property-syntax-label"))?;
    let mut replacements = BTreeMap::new();
    for (signature, definition, parameter, constructor, class) in
        projections.into_values().flatten()
    {
        // Materialize after the existing Parameter while taking the Class as the Field owner.
        let depth = parameter
            .depth()
            .checked_add(1)
            .ok_or(SinkError::AccountingOverflow)?;
        let definition_depth = depth.checked_add(1).ok_or(SinkError::AccountingOverflow)?;
        let declaration = signature.local_id();
        result
            .owners
            .insert(declaration, (constructor, parameter.local_id()));
        replacements.insert(
            declaration,
            SyntaxFact::new(
                declaration,
                Some(class),
                SyntaxFactKind::Declaration,
                signature.span(),
                depth,
                declaration_label.clone(),
            ),
        );
        replacements.insert(
            definition.local_id(),
            SyntaxFact::new(
                definition.local_id(),
                Some(declaration),
                SyntaxFactKind::Occurrence,
                definition.span(),
                definition_depth,
                definition.syntax_kind().clone(),
            ),
        );
    }
    facts.retain_mut(|fact| {
        if let Some(replacement) = replacements.remove(&fact.local_id()) {
            *fact = replacement;
            true
        } else {
            !is_parameter_property_marker(fact.syntax_kind().as_str())
        }
    });
    Ok(result)
}

fn duplicate_typescript_parameter_properties(
    declarations: &[DeclarationDraft],
    projections: &TypeScriptParameterPropertyProjections,
    cancellation: &Cancellation,
) -> Result<BTreeSet<u64>, AdapterError> {
    if projections.owners.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut class_fields = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    for (index, draft) in declarations.iter().enumerate() {
        check_periodically(index, cancellation)?;
        if draft.typescript_class_member
            && draft.kind == EntityKind::Field
            && !projections.static_fields.contains(&draft.local_id)
        {
            let name = (draft.parent_declaration, draft.name.as_str());
            if !class_fields.insert(name) {
                duplicates.insert(name);
            }
        }
    }
    let mut refused = BTreeSet::new();
    for (index, draft) in declarations.iter().enumerate() {
        check_periodically(index, cancellation)?;
        if projections.owners.contains_key(&draft.local_id)
            && duplicates.contains(&(draft.parent_declaration, draft.name.as_str()))
        {
            refused.insert(draft.local_id);
        }
    }
    Ok(refused)
}

fn is_typescript_parameter_field_owner_metadata(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && fact.syntax_kind().as_str() == "typescript.parameter_field_owner.signature"
}

enum TypeScriptMethodParameterOwner<'a> {
    Legacy,
    Unavailable,
    Method {
        parameter: &'a DeclarationDraft,
        method: &'a DeclarationDraft,
    },
}

struct TypeScriptOwnerSource<'a> {
    symbol: SymbolId,
    source: &'a SourceRef,
}

fn typescript_method_parameter_drafts<'a>(
    field: &DeclarationDraft,
    declarations: &'a [DeclarationDraft],
    facts: &[SyntaxFact],
    cancellation: &Cancellation,
) -> Result<TypeScriptMethodParameterOwner<'a>, AdapterError> {
    if !field.typescript_parameter_field {
        return Ok(TypeScriptMethodParameterOwner::Legacy);
    }
    let mut raw_field = None;
    let mut raw_method = None;
    for (index, fact) in facts.iter().enumerate() {
        check_periodically(index, cancellation)?;
        if fact.local_id() == field.local_id {
            raw_field = Some(fact);
            break;
        }
    }
    let Some(raw_field) = raw_field else {
        return Ok(TypeScriptMethodParameterOwner::Unavailable);
    };
    if raw_field.kind() != SyntaxFactKind::Declaration
        || raw_field.syntax_kind().as_str() != "typescript.field.declaration"
        || raw_field.span() != field.span
    {
        return Ok(TypeScriptMethodParameterOwner::Unavailable);
    }
    for (index, fact) in facts.iter().enumerate() {
        check_periodically(index, cancellation)?;
        if Some(fact.local_id()) == raw_field.parent() {
            raw_method = Some(fact);
            break;
        }
    }
    let Some(raw_method) = raw_method else {
        return Ok(TypeScriptMethodParameterOwner::Unavailable);
    };
    if raw_method.syntax_kind().as_str() != "typescript.method.declaration" {
        return Ok(TypeScriptMethodParameterOwner::Legacy);
    }
    if raw_method.kind() != SyntaxFactKind::Declaration {
        return Ok(TypeScriptMethodParameterOwner::Unavailable);
    }
    let mut parameter = None;
    let mut method = None;
    for (index, draft) in declarations.iter().enumerate() {
        check_periodically(index, cancellation)?;
        if draft.file != field.file {
            continue;
        }
        if Some(draft.local_id) == field.parent_declaration {
            parameter = Some(draft);
        }
        if draft.local_id == raw_method.local_id() {
            method = Some(draft);
        }
    }
    let (Some(parameter), Some(method)) = (parameter, method) else {
        return Ok(TypeScriptMethodParameterOwner::Unavailable);
    };
    if parameter.kind != EntityKind::Parameter
        || parameter.parent_declaration != Some(method.local_id)
        || method.kind != EntityKind::Method
        || method.span != raw_method.span()
    {
        return Ok(TypeScriptMethodParameterOwner::Unavailable);
    }
    for (index, fact) in facts.iter().enumerate() {
        check_periodically(index, cancellation)?;
        if fact.local_id() == parameter.local_id {
            return Ok(
                if fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == "typescript.parameter.declaration"
                    && fact.parent() == Some(method.local_id)
                    && fact.span() == parameter.span
                {
                    TypeScriptMethodParameterOwner::Method { parameter, method }
                } else {
                    TypeScriptMethodParameterOwner::Unavailable
                },
            );
        }
    }
    Ok(TypeScriptMethodParameterOwner::Unavailable)
}

fn typescript_method_parameter_materialized(
    records: &[IrRecord],
    parameter: TypeScriptOwnerSource<'_>,
    method: TypeScriptOwnerSource<'_>,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let mut actual_parameter = None;
    let mut actual_method = None;
    for (index, record) in records.iter().enumerate() {
        check_periodically(index, cancellation)?;
        let IrRecord::Entity(entity) = record else {
            continue;
        };
        if entity.id == parameter.symbol && actual_parameter.replace(entity).is_some() {
            return Ok(false);
        }
        if entity.id == method.symbol && actual_method.replace(entity).is_some() {
            return Ok(false);
        }
    }
    Ok(actual_parameter.is_some_and(|entity| {
        entity.kind == EntityKind::Parameter
            && entity.language == "typescript"
            && entity.evidence.source.as_ref() == Some(parameter.source)
            && entity.container == Some(ContainerRef::Entity(method.symbol))
    }) && actual_method.is_some_and(|entity| {
        entity.kind == EntityKind::Method
            && entity.language == "typescript"
            && entity.evidence.source.as_ref() == Some(method.source)
    }))
}

fn typescript_parameter_method_header<'source>(
    method: &SyntaxFact,
    metadata: &SyntaxFact,
    facts: &BTreeMap<u64, &SyntaxFact>,
    definitions: &BTreeMap<u64, Vec<&SyntaxFact>>,
    text_for: &impl Fn(SourceSpan) -> Option<&'source str>,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let Some([name]) = definitions.get(&method.local_id()).map(Vec::as_slice) else {
        return Ok(false);
    };
    if structural_entity_kind(method) != Some(EntityKind::Method)
        || name.kind() != SyntaxFactKind::Occurrence
        || name.parent() != Some(method.local_id())
        || name.syntax_kind().as_str() != "typescript.property_identifier.definition"
        || name.span().start_byte() != method.span().start_byte()
        || name.span().start_byte() >= name.span().end_byte()
        || !contains_span(method.span(), name.span())
        || name.span().end_byte() >= metadata.span().start_byte()
    {
        return Ok(false);
    }
    let Some(written_name) = text_for(name.span()) else {
        return Ok(false);
    };
    if written_name == "constructor"
        || written_name.contains('\\')
        || canonical_ecmascript_identifier(written_name, written_name.len())
            .is_none_or(|canonical| canonical.as_ref() != written_name)
    {
        return Ok(false);
    }
    let mut parameters = None;
    for (index, fact) in facts.values().enumerate() {
        check_periodically(index, cancellation)?;
        if fact.kind() == SyntaxFactKind::Signature
            && fact.syntax_kind().as_str() == "typescript.parameters.signature"
            && fact.parent() == Some(method.local_id())
            && parameters.replace(*fact).is_some()
        {
            return Ok(false);
        }
    }
    let Some(parameters) = parameters else {
        return Ok(false);
    };
    if !contains_span(method.span(), parameters.span())
        || !contains_span(parameters.span(), metadata.span())
        || name.span().end_byte() > parameters.span().start_byte()
        || parameters.span().end_byte() >= method.span().end_byte()
    {
        return Ok(false);
    }
    let gap = if name.span().end_byte() == parameters.span().start_byte() {
        Some("")
    } else {
        SourceSpan::new(
            method.span().file(),
            name.span().end_byte(),
            parameters.span().start_byte(),
        )
        .ok()
        .and_then(text_for)
    };
    let Some(formals) = text_for(parameters.span()) else {
        return Ok(false);
    };
    let Some(written_method) = text_for(method.span()) else {
        return Ok(false);
    };
    Ok(gap.is_some_and(|gap| gap.trim().is_empty())
        && formals.starts_with('(')
        && formals.ends_with(')')
        && written_method.starts_with(written_name)
        && written_method.trim_end().ends_with('}'))
}

fn typescript_parameter_field_owner<'source>(
    field: &SyntaxFact,
    facts: &BTreeMap<u64, &SyntaxFact>,
    definitions: &BTreeMap<u64, Vec<&SyntaxFact>>,
    text_for: &impl Fn(SourceSpan) -> Option<&'source str>,
    file_span: SourceSpan,
    cancellation: &Cancellation,
) -> Result<Option<u64>, AdapterError> {
    if field.kind() != SyntaxFactKind::Declaration
        || field.syntax_kind().as_str() != "typescript.field.declaration"
    {
        return Ok(None);
    }
    let mut metadata = None;
    for (index, fact) in facts.values().enumerate() {
        check_periodically(index, cancellation)?;
        if is_typescript_parameter_field_owner_metadata(fact)
            && fact.parent() == field.parent()
            && contains_span(fact.span(), field.span())
            && metadata.replace(*fact).is_some()
        {
            return Ok(None);
        }
    }
    let Some(metadata) = metadata else {
        return Ok(None);
    };
    let mut owner = None;
    for (index, fact) in facts.values().enumerate() {
        check_periodically(index, cancellation)?;
        if fact.kind() == SyntaxFactKind::Declaration
            && fact.parent() == metadata.parent()
            && fact.span().start_byte() == metadata.span().start_byte()
            && fact.syntax_kind().as_str() == "typescript.parameter.declaration"
            && owner.replace(*fact).is_some()
        {
            return Ok(None);
        }
    }
    let Some(owner) = owner else {
        return Ok(None);
    };
    let Some([definition]) = definitions.get(&owner.local_id()).map(Vec::as_slice) else {
        return Ok(None);
    };
    if structural_entity_kind(owner) != Some(EntityKind::Parameter)
        || definition.kind() != SyntaxFactKind::Occurrence
        || definition.parent() != Some(owner.local_id())
        || definition.syntax_kind().as_str() != "typescript.identifier.definition"
        || definition.span() != owner.span()
        || !contains_span(metadata.span(), owner.span())
        || owner.span().end_byte() >= field.span().start_byte()
    {
        return Ok(None);
    }
    let Some(name) = text_for(owner.span()) else {
        return Ok(None);
    };
    if name.contains('\\')
        || canonical_ecmascript_identifier(name, name.len())
            .is_none_or(|canonical| canonical.as_ref() != name)
    {
        return Ok(None);
    }
    let Some(parameter) = text_for(metadata.span()) else {
        return Ok(None);
    };
    let Some(suffix) = parameter.strip_prefix(name) else {
        return Ok(None);
    };
    let suffix = suffix.trim_start();
    let suffix = suffix.strip_prefix('?').unwrap_or(suffix).trim_start();
    let Some(annotation) = suffix.strip_prefix(':') else {
        return Ok(None);
    };
    let annotation_offset = parameter.len() - annotation.trim_start().len();
    let prefix = |end| {
        SourceSpan::new(metadata.span().file(), metadata.span().start_byte(), end)
            .ok()
            .and_then(text_for)
    };
    let Some(field_start) = prefix(field.span().start_byte())
        .and_then(|prefix| prefix.len().checked_sub(annotation_offset))
    else {
        return Ok(None);
    };
    let Some(field_end) = prefix(field.span().end_byte())
        .and_then(|prefix| prefix.len().checked_sub(annotation_offset))
    else {
        return Ok(None);
    };
    let annotation = annotation.trim();
    let Some(intersection) = typescript_parameter_intersection_annotation(
        annotation,
        (field_start, field_end),
        cancellation,
    )?
    else {
        return Ok(None);
    };
    let named_scope = if intersection {
        let Some(callable) = metadata
            .parent()
            .and_then(|parent| facts.get(&parent))
            .copied()
        else {
            return Ok(None);
        };
        let scope = match (callable.kind(), callable.syntax_kind().as_str()) {
            (SyntaxFactKind::Declaration, "typescript.function.declaration") => {
                "typescript.function.scope"
            }
            (SyntaxFactKind::Declaration, "typescript.function_signature.declaration") => {
                "typescript.function_signature.scope"
            }
            (SyntaxFactKind::Declaration, "typescript.method.declaration") => {
                if !typescript_parameter_method_header(
                    callable,
                    metadata,
                    facts,
                    definitions,
                    text_for,
                    cancellation,
                )? {
                    return Ok(None);
                }
                "typescript.method.scope"
            }
            _ => return Ok(None),
        };
        Some((scope, callable.span()))
    } else {
        if !annotation.starts_with('{') || !annotation.ends_with('}') {
            return Ok(None);
        }
        None
    };
    let mut current = metadata.parent();
    let mut enclosed = metadata.span();
    let mut callable_scope = false;
    for index in 0..facts.len() {
        check_periodically(index, cancellation)?;
        let Some(id) = current else {
            return Ok(None);
        };
        let Some(fact) = facts.get(&id).copied() else {
            return Ok(None);
        };
        if !contains_span(fact.span(), enclosed) {
            return Ok(None);
        }
        if !callable_scope && fact.kind() == SyntaxFactKind::Scope {
            if !(matches!(
                fact.syntax_kind().as_str(),
                "typescript.lambda.scope"
                    | "typescript.function.scope"
                    | "typescript.function_signature.scope"
            ) || fact.syntax_kind().as_str() == "typescript.method.scope"
                && named_scope.is_some())
            {
                return Ok(None);
            }
            if named_scope.is_some_and(|(label, span)| {
                fact.syntax_kind().as_str() != label || fact.span() != span
            }) {
                return Ok(None);
            }
            callable_scope = true;
        }
        if fact.kind() == SyntaxFactKind::Module {
            let rooted = fact
                .parent()
                .and_then(|id| facts.get(&id))
                .is_some_and(|root| {
                    root.kind() == SyntaxFactKind::Root
                        && root.span() == file_span
                        && root.parent().is_none()
                });
            return Ok(
                (callable_scope && fact.span() == file_span && rooted).then_some(owner.local_id())
            );
        }
        current = fact.parent();
        enclosed = fact.span();
    }
    Ok(None)
}

// Native certificates prove clean CST links. This additional source fence must select
// a direct object operand without donating fields from an opaque peer's internals.
fn typescript_parameter_intersection_annotation(
    annotation: &str,
    field: (usize, usize),
    cancellation: &Cancellation,
) -> Result<Option<bool>, AdapterError> {
    let bytes = annotation.as_bytes();
    let mut delimiters = Vec::new();
    let mut quote = None;
    let mut line_comment = false;
    let mut block_comment = false;
    let mut index = 0;
    let mut scanned = 0;
    let mut first = None;
    let mut last = 0;
    let mut intersections = 0;
    let mut invalid = false;
    let mut direct_field = false;
    let mut object_operand = false;
    let selects = |first: Option<usize>, last: usize| {
        first.is_some_and(|first| {
            first < field.0
                && field.0 < field.1
                && field.1 < last
                && bytes.get(first) == Some(&b'{')
                && last.checked_sub(1).and_then(|end| bytes.get(end)) == Some(&b'}')
        })
    };
    while index < bytes.len() {
        check_periodically(scanned, cancellation)?;
        scanned += 1;
        let byte = bytes[index];
        if line_comment {
            line_comment = !matches!(byte, b'\r' | b'\n');
            index += 1;
            continue;
        }
        if block_comment {
            if byte == b'*' && bytes.get(index + 1) == Some(&b'/') {
                block_comment = false;
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        if let Some(delimiter) = quote {
            if byte == b'\\' {
                index += 2;
            } else {
                if byte == delimiter {
                    quote = None;
                }
                index += 1;
            }
            last = index.min(bytes.len());
            continue;
        }
        if byte == b'/' && bytes.get(index + 1) == Some(&b'/') {
            line_comment = true;
            index += 2;
            continue;
        }
        if byte == b'/' && bytes.get(index + 1) == Some(&b'*') {
            block_comment = true;
            index += 2;
            continue;
        }
        if byte.is_ascii_whitespace() {
            index += 1;
            continue;
        }
        let top = delimiters.is_empty();
        if top && byte == b'&' {
            invalid |= first.is_none() && intersections != 0;
            object_operand |= selects(first, last);
            first = None;
            last = 0;
            intersections += 1;
            index += 1;
            continue;
        }
        invalid |= top && matches!(byte, b'|' | b'?' | b':' | b'=' | b',' | b';');
        if index == field.0 {
            direct_field = delimiters.as_slice() == b"{";
        }
        first.get_or_insert(index);
        last = index + 1;
        match byte {
            b'\'' | b'"' | b'`' => quote = Some(byte),
            b'{' | b'(' | b'[' | b'<' => delimiters.push(byte),
            b'}' | b')' | b']' => {
                let opener = match byte {
                    b'}' => b'{',
                    b')' => b'(',
                    _ => b'[',
                };
                invalid |= delimiters.pop() != Some(opener);
            }
            b'>' if index == 0 || bytes[index - 1] != b'=' => {
                invalid |= delimiters.pop() != Some(b'<');
            }
            _ => {}
        }
        index += 1;
    }
    if intersections == 0 {
        return Ok(Some(false));
    }
    object_operand |= selects(first, last);
    Ok((!invalid
        && first.is_some()
        && quote.is_none()
        && !block_comment
        && delimiters.is_empty()
        && direct_field
        && object_operand)
        .then_some(true))
}

fn is_ecmascript_callable_metadata(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && matches!(
            fact.syntax_kind().as_str(),
            "ecmascript.immediate_callee_operand.signature"
                | "ecmascript.argument_callback.signature"
                | "typescript.runtime_callback.signature"
                | "typescript.const_callable_owner.signature"
                | "typescript.returned_callable_owner.signature"
                | "typescript.assigned_callable_owner.signature"
                | "typescript.array_callable_owner.signature"
                | "typescript.argument_callable_owner.signature"
        )
}

fn is_symbol_signature_fact(fact: &SyntaxFact) -> bool {
    if is_ecmascript_callable_metadata(fact)
        || matches!(
            fact.syntax_kind().as_str(),
            "typescript.computed_method_body.signature"
                | "typescript.computed_method_evaluation.signature"
                | "typescript.value_consumption.signature"
                | "javascript.value_consumption.signature"
                | "typescript.dynamic_with.signature"
                | "javascript.dynamic_with.signature"
                | PARAMETER_PROPERTY_SIGNATURE
                | STATIC_CLASS_FIELD_SIGNATURE
        )
    {
        return false;
    }
    if fact.syntax_kind().as_str().starts_with("lean.") {
        return fact.kind() == SyntaxFactKind::Signature
            && fact.syntax_kind().as_str() == "lean.header.signature";
    }
    if fact.syntax_kind().as_str().starts_with("wolfram.") {
        return fact.kind() == SyntaxFactKind::Signature
            && fact.syntax_kind().as_str() == "wolfram.header.signature";
    }
    if fact.syntax_kind().as_str().starts_with("meson.") {
        return false;
    }
    if fact.syntax_kind().as_str() == "scala.formal_context.signature" {
        return false;
    }
    fact.kind() == SyntaxFactKind::Signature
        && fact.syntax_kind().as_str().ends_with(".signature")
        && !structural_signature_is_preprocessor_context(fact)
        && formal_binding_context_metadata(fact).is_none()
        && !is_ocaml_written_binding_metadata(fact)
        && !is_typescript_parameter_field_owner_metadata(fact)
        && TypeScriptHeritageBase::from_fact(fact).is_none()
        && !ecmascript::source_shapes::is_metadata(fact)
        && !go::metadata(fact)
        && !matches!(
            fact.syntax_kind().as_str(),
            "cpp.file.signature"
                | "cpp.cuda_owned_function.signature"
                | "glsl.formal_target.signature"
                | "glsl.call_target.signature"
                | "scss.mixin_target.signature"
                | "scss.parameter_list_unavailable.signature"
                | "prolog.goal_context.signature"
                | "prolog.goal_target.signature"
        )
        && !ecmascript::is_export_metadata(fact)
        && !ecmascript::lexical::is_binding_metadata(fact)
        && !rust_binding_metadata_fact(fact)
        && !matches!(
            fact.syntax_kind().as_str(),
            "typescript.conditional_right.signature"
                | "typescript.conditional_consequence.signature"
        )
}

const fn supports_symbol_signature(kind: EntityKind) -> bool {
    matches!(
        kind,
        EntityKind::Function
            | EntityKind::Method
            | EntityKind::Constructor
            | EntityKind::Class
            | EntityKind::Struct
            | EntityKind::Enum
            | EntityKind::Trait
            | EntityKind::Interface
    )
}

const fn is_callable_entity_kind(kind: EntityKind) -> bool {
    matches!(
        kind,
        EntityKind::Function | EntityKind::Method | EntityKind::Constructor | EntityKind::Closure
    )
}

const fn uses_explicit_file_module(language: SemanticProjectLanguage) -> bool {
    matches!(
        language,
        SemanticProjectLanguage::TypeScript
            | SemanticProjectLanguage::JavaScript
            | SemanticProjectLanguage::Python
            | SemanticProjectLanguage::Dart
    )
}

fn parse_import(
    language: SemanticProjectLanguage,
    text: &str,
) -> Vec<(String, Vec<ImportBinding>)> {
    match language {
        SemanticProjectLanguage::Rust => parse_rust_imports(text),
        SemanticProjectLanguage::TypeScript | SemanticProjectLanguage::JavaScript => {
            parse_ecmascript_import(text).into_iter().collect()
        }
        SemanticProjectLanguage::Python => parse_python_imports(text),
        SemanticProjectLanguage::Go => parse_go_imports(text),
        SemanticProjectLanguage::Dart => dart::parse_import(text)
            .map(|(uri, namespace)| (uri, vec![ImportBinding::Dart(namespace)]))
            .into_iter()
            .collect(),
        SemanticProjectLanguage::Java
        | SemanticProjectLanguage::Cpp
        | SemanticProjectLanguage::CSharp
        | SemanticProjectLanguage::Php
        | SemanticProjectLanguage::C => Vec::new(),
    }
}

fn parse_rust_imports(text: &str) -> Vec<(String, Vec<ImportBinding>)> {
    let Some(body) = text.trim().strip_prefix("use ") else {
        return Vec::new();
    };
    let normalized = trim_rust_path_root(body.trim_end_matches(';').trim());
    let mut imports = Vec::new();
    parse_rust_use_tree("", normalized, &mut imports);
    imports
}

fn parse_rust_use_tree(prefix: &str, tree: &str, imports: &mut Vec<(String, Vec<ImportBinding>)>) {
    let tree = tree.trim();
    if let Some((group_prefix, items)) = rust_use_group(tree) {
        let prefix = join_rust_path(prefix, group_prefix);
        for item in split_top_level_commas(items) {
            parse_rust_use_tree(&prefix, item, imports);
        }
        return;
    }

    let (path, alias) = tree
        .split_once(" as ")
        .map_or((tree, None), |(path, alias)| {
            (path.trim(), Some(alias.trim()))
        });
    let full_path = join_rust_path(prefix, path);
    let mut components = full_path
        .split("::")
        .filter(|component| !component.is_empty())
        .collect::<Vec<_>>();
    let Some(imported) = components.pop() else {
        return;
    };

    if imported == "*" {
        push_import_binding(imports, &components.join("/"), ImportBinding::Wildcard);
        return;
    }

    if imported == "self" {
        let module = components.join("/");
        let local = alias.unwrap_or_else(|| components.last().copied().unwrap_or_default());
        push_namespace_or_side_effect(imports, &module, local);
        return;
    }

    if components.is_empty() {
        let local = alias.unwrap_or(imported);
        push_namespace_or_side_effect(imports, imported, local);
        return;
    }

    let binding = match alias.unwrap_or(imported) {
        "_" => ImportBinding::SideEffect,
        local if is_identifier(local) && is_identifier(imported) => ImportBinding::Named {
            local: local.to_owned(),
            imported: imported.to_owned(),
        },
        _ => return,
    };
    push_import_binding(imports, &components.join("/"), binding);
}

fn trim_rust_path_root(mut path: &str) -> &str {
    while let Some(remainder) = ["crate::", "self::", "super::"]
        .into_iter()
        .find_map(|root| path.strip_prefix(root))
    {
        path = remainder;
    }
    path
}

fn rust_use_group(tree: &str) -> Option<(&str, &str)> {
    let tree = tree.strip_suffix('}')?;
    if let Some(items) = tree.strip_prefix('{') {
        return Some(("", items));
    }
    tree.split_once("::{")
}

fn split_top_level_commas(value: &str) -> Vec<&str> {
    let mut depth = 0_u32;
    let mut start = 0;
    let mut parts = Vec::new();
    for (offset, character) in value.char_indices() {
        match character {
            '{' => depth = depth.saturating_add(1),
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if let Some(part) = value.get(start..offset).map(str::trim)
                    && !part.is_empty()
                {
                    parts.push(part);
                }
                start = offset + character.len_utf8();
            }
            _ => {}
        }
    }
    if let Some(part) = value.get(start..).map(str::trim)
        && !part.is_empty()
    {
        parts.push(part);
    }
    parts
}

fn join_rust_path(prefix: &str, suffix: &str) -> String {
    if prefix.is_empty() {
        suffix.trim().to_owned()
    } else if suffix.trim().is_empty() {
        prefix.to_owned()
    } else {
        format!("{prefix}::{}", suffix.trim())
    }
}

fn push_namespace_or_side_effect(
    imports: &mut Vec<(String, Vec<ImportBinding>)>,
    module: &str,
    local: &str,
) {
    let binding = match local {
        "_" => ImportBinding::SideEffect,
        local if is_identifier(local) => ImportBinding::Namespace {
            local: local.to_owned(),
        },
        _ => return,
    };
    push_import_binding(imports, module, binding);
}

fn push_import_binding(
    imports: &mut Vec<(String, Vec<ImportBinding>)>,
    module: &str,
    binding: ImportBinding,
) {
    if module.is_empty() {
        return;
    }
    if let Some((_, bindings)) = imports
        .iter_mut()
        .find(|(existing_module, _)| existing_module == module)
    {
        bindings.push(binding);
    } else {
        imports.push((module.to_owned(), vec![binding]));
    }
}

fn parse_ecmascript_import(text: &str) -> Option<(String, Vec<ImportBinding>)> {
    let module = first_quoted(text)?;
    let mut bindings = Vec::new();
    if let Some((head, _)) = text.rsplit_once(" from ") {
        let body = head.trim().strip_prefix("import ")?.trim();
        let remainder = if !body.starts_with('{')
            && !body.starts_with('*')
            && let Some((default, remainder)) = body.split_once(',')
        {
            let default = default.trim();
            if is_identifier(default) {
                bindings.push(ImportBinding::Named {
                    local: default.to_owned(),
                    imported: "default".to_owned(),
                });
            }
            remainder.trim()
        } else {
            body
        };
        if let Some(named) = remainder.strip_prefix('{') {
            for item in named.trim_end_matches('}').split(',') {
                push_alias_binding(&mut bindings, item.trim(), " as ");
            }
        } else if let Some(alias) = remainder.strip_prefix("* as ") {
            if is_identifier(alias.trim()) {
                bindings.push(ImportBinding::Namespace {
                    local: alias.trim().to_owned(),
                });
            }
        } else if !body.contains(',') && is_identifier(remainder) {
            bindings.push(ImportBinding::Named {
                local: remainder.to_owned(),
                imported: "default".to_owned(),
            });
        }
    } else {
        bindings.push(ImportBinding::SideEffect);
    }
    Some((module, bindings))
}

fn parse_python_imports(text: &str) -> Vec<(String, Vec<ImportBinding>)> {
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix("from ") {
        let Some((module, items)) = rest.split_once(" import ") else {
            return Vec::new();
        };
        let bindings = items
            .trim_matches(['(', ')'])
            .split(',')
            .filter_map(|item| {
                let item = item.trim();
                (item == "*")
                    .then_some(ImportBinding::Wildcard)
                    .or_else(|| alias_binding(item, " as "))
            })
            .collect();
        vec![(module.trim().to_owned(), bindings)]
    } else {
        let Some(rest) = trimmed.strip_prefix("import ") else {
            return Vec::new();
        };
        rest.split(',')
            .filter_map(|item| {
                let item = item.trim();
                let (module, local) = item.split_once(" as ").map_or_else(
                    || (item, item.split('.').next().unwrap_or(item)),
                    |(module, local)| (module.trim(), local.trim()),
                );
                is_identifier(local).then(|| {
                    (
                        module.to_owned(),
                        vec![ImportBinding::Namespace {
                            local: local.to_owned(),
                        }],
                    )
                })
            })
            .collect()
    }
}

fn parse_go_imports(text: &str) -> Vec<(String, Vec<ImportBinding>)> {
    let Some(body) = text.trim().strip_prefix("import") else {
        return Vec::new();
    };
    if body.trim_start().starts_with('(') {
        body.trim()
            .trim_start_matches('(')
            .trim_end_matches(')')
            .lines()
            .filter_map(parse_go_import_spec)
            .collect()
    } else {
        parse_go_import_spec(body).into_iter().collect()
    }
}

fn parse_go_import_spec(text: &str) -> Option<(String, Vec<ImportBinding>)> {
    let text = text.trim().trim_end_matches(';').trim();
    let module = first_quoted(text)?;
    let before_quote = text
        .split(['"', '`'])
        .next()
        .unwrap_or_default()
        .trim()
        .trim();
    let local = if before_quote.is_empty() {
        module.rsplit('/').next().unwrap_or(&module).to_owned()
    } else {
        before_quote
            .split_whitespace()
            .last()
            .unwrap_or_default()
            .to_owned()
    };
    let binding = match local.as_str() {
        "_" => ImportBinding::SideEffect,
        "." => ImportBinding::Wildcard,
        _ => ImportBinding::Namespace { local },
    };
    Some((module, vec![binding]))
}

fn push_alias_binding(bindings: &mut Vec<ImportBinding>, value: &str, separator: &str) {
    if value == "*" {
        bindings.push(ImportBinding::Wildcard);
    } else if let Some(binding) = alias_binding(value, separator) {
        bindings.push(binding);
    }
}

fn alias_binding(value: &str, separator: &str) -> Option<ImportBinding> {
    if value.is_empty() {
        return None;
    }
    let (imported, local) = value
        .split_once(separator)
        .map_or((value, value), |(imported, local)| {
            (imported.trim(), local.trim())
        });
    is_identifier(local).then(|| ImportBinding::Named {
        local: local.to_owned(),
        imported: imported.to_owned(),
    })
}

fn first_quoted(value: &str) -> Option<String> {
    let (start, quote) = value
        .char_indices()
        .find(|(_, character)| matches!(character, '\'' | '"' | '`'))?;
    let tail = value.get(start + quote.len_utf8()..)?;
    let end = tail.find(quote)?;
    Some(tail.get(..end)?.to_owned())
}

fn python_child_specifier(package: &str, imported: &str) -> String {
    let separator = if package.ends_with('.') { "" } else { "." };
    format!("{package}{separator}{imported}")
}

/// Exact source-root path alternatives for one written Python module request.
pub struct PythonImportRoute {
    /// The package initializer, preferred when that path is present.
    pub initializer: String,
    /// The module file, if the directive can name a non-package module.
    pub module: Option<String>,
    /// Child alternatives for named bindings in a package with an empty initializer.
    pub children: Vec<(String, Option<String>)>,
}

/// Reuse project module routing for a bounded, parser-validated Python directive.
#[must_use]
pub fn python_import_routes(current_path: &str, statement: &str) -> Vec<PythonImportRoute> {
    parse_python_imports(statement)
        .into_iter()
        .filter_map(|(specifier, bindings)| {
            let (initializer, module) = python_module_paths(current_path, &specifier)?;
            let children = bindings
                .into_iter()
                .filter_map(|binding| {
                    let ImportBinding::Named { imported, .. } = binding else {
                        return None;
                    };
                    python_module_paths(
                        current_path,
                        &python_child_specifier(&specifier, &imported),
                    )
                })
                .collect();
            Some(PythonImportRoute {
                initializer,
                module,
                children,
            })
        })
        .collect()
}

/// Return an exact package initializer and optional module file under the source root.
fn python_module_paths(current_path: &str, requested: &str) -> Option<(String, Option<String>)> {
    let tail = requested.trim_start_matches('.');
    let level = requested.len() - tail.len();
    if (level == 0 && tail.is_empty())
        || (!tail.is_empty()
            && tail
                .split('.')
                .any(|part| !is_identifier(part) || part.contains('$')))
    {
        return None;
    }
    let suffix = tail.replace('.', "/");
    let stem = if level == 0 {
        suffix
    } else {
        let mut package = current_path.rsplit_once('/')?.0;
        for _ in 1..level {
            package = package.rsplit_once('/')?.0;
        }
        if package.is_empty() {
            return None;
        }
        if tail.is_empty() {
            package.to_owned()
        } else {
            format!("{package}/{suffix}")
        }
    };
    Some((
        format!("{stem}/__init__.py"),
        (!tail.is_empty()).then(|| format!("{stem}.py")),
    ))
}

fn module_matches(
    language: SemanticProjectLanguage,
    current_path: &str,
    module: &str,
    candidate_path: &str,
) -> bool {
    let candidate_no_extension = strip_extension(candidate_path);
    match language {
        SemanticProjectLanguage::Dart => dart::relative_uri(current_path, module)
            .is_some_and(|resolved| resolved == candidate_path),
        SemanticProjectLanguage::JavaScript => javascript_module_path_matches(
            &resolve_relative_module(current_path, module),
            candidate_path,
        ),
        SemanticProjectLanguage::TypeScript => {
            let resolved = resolve_relative_module(current_path, module);
            candidate_no_extension == resolved
                || candidate_no_extension == format!("{resolved}/index")
        }
        SemanticProjectLanguage::Rust => {
            candidate_no_extension.ends_with(module)
                || candidate_no_extension.ends_with(&format!("{module}/mod"))
                || candidate_no_extension.ends_with(&format!("src/{module}"))
        }
        SemanticProjectLanguage::Go => {
            let parent = candidate_path
                .rsplit_once('/')
                .map_or("", |(parent, _)| parent);
            parent.ends_with(module)
                || parent.ends_with(module.rsplit('/').next().unwrap_or(module))
        }
        SemanticProjectLanguage::Java
        | SemanticProjectLanguage::Cpp
        | SemanticProjectLanguage::CSharp
        | SemanticProjectLanguage::Php
        | SemanticProjectLanguage::Python
        | SemanticProjectLanguage::C => false,
    }
}

fn module_path_matches(resolved: &str, candidate_path: &str) -> bool {
    let candidate_no_extension = strip_extension(candidate_path);
    candidate_no_extension == resolved || candidate_no_extension == format!("{resolved}/index")
}

fn javascript_module_path_matches(resolved: &str, candidate_path: &str) -> bool {
    let filename = resolved.rsplit('/').next().unwrap_or(resolved);
    if filename
        .rsplit_once('.')
        .is_some_and(|(_, extension)| matches!(extension, "js" | "mjs" | "cjs" | "jsx"))
    {
        candidate_path == resolved
    } else {
        module_path_matches(resolved, candidate_path)
    }
}

fn repository_relative_dynamic_specifier(current_path: &str, module: &str) -> bool {
    if !(module.starts_with("./") || module.starts_with("../"))
        || module.contains(['\\', ':', '?', '#', '\0'])
    {
        return false;
    }
    let mut depth = current_path.bytes().filter(|byte| *byte == b'/').count();
    for part in module.split('/') {
        match part {
            ".." if depth == 0 => return false,
            ".." => depth -= 1,
            "." | "" => {}
            _ => depth += 1,
        }
    }
    true
}

fn resolve_relative_module(current_path: &str, module: &str) -> String {
    if !module.starts_with('.') {
        return module.trim_start_matches('/').to_owned();
    }
    let mut components = current_path
        .rsplit_once('/')
        .map_or(Vec::new(), |(parent, _)| {
            parent.split('/').map(str::to_owned).collect()
        });
    for component in module.split('/') {
        match component {
            "." | "" => {}
            ".." => {
                components.pop();
            }
            value => components.push(value.to_owned()),
        }
    }
    components.join("/")
}

fn strip_extension(path: &str) -> String {
    path.rsplit_once('.')
        .map_or(path, |(prefix, _)| prefix)
        .to_owned()
}

fn inheritance_names(
    language: SemanticProjectLanguage,
    kind: EntityKind,
    header: &str,
) -> Vec<(RelationPredicate, String)> {
    let eligible = match language {
        SemanticProjectLanguage::TypeScript | SemanticProjectLanguage::JavaScript => {
            matches!(kind, EntityKind::Class | EntityKind::Interface)
        }
        SemanticProjectLanguage::Go => kind == EntityKind::Interface,
        SemanticProjectLanguage::Java
        | SemanticProjectLanguage::Cpp
        | SemanticProjectLanguage::CSharp
        | SemanticProjectLanguage::Php => matches!(
            kind,
            EntityKind::Class
                | EntityKind::Interface
                | EntityKind::Struct
                | EntityKind::Enum
                | EntityKind::Trait
                | EntityKind::Protocol
        ),
        SemanticProjectLanguage::Rust
        | SemanticProjectLanguage::C
        | SemanticProjectLanguage::Python
        | SemanticProjectLanguage::Dart => false,
    };
    if !eligible {
        return Vec::new();
    }
    match language {
        SemanticProjectLanguage::TypeScript | SemanticProjectLanguage::JavaScript => {
            keyword_targets(header, "extends", RelationPredicate::Extends)
                .into_iter()
                .chain(keyword_targets(
                    header,
                    "implements",
                    RelationPredicate::Implements,
                ))
                .collect()
        }
        SemanticProjectLanguage::Go => {
            if !header.contains(" interface") {
                return Vec::new();
            }
            tokenize_identifiers(header)
                .into_iter()
                .skip(2)
                .filter(|name| name != "interface")
                .map(|name| (RelationPredicate::Embeds, name))
                .collect()
        }
        SemanticProjectLanguage::Java
        | SemanticProjectLanguage::Cpp
        | SemanticProjectLanguage::CSharp
        | SemanticProjectLanguage::Php => {
            keyword_targets(header, "extends", RelationPredicate::Extends)
                .into_iter()
                .chain(keyword_targets(
                    header,
                    "implements",
                    RelationPredicate::Implements,
                ))
                .collect()
        }
        SemanticProjectLanguage::Rust
        | SemanticProjectLanguage::C
        | SemanticProjectLanguage::Python
        | SemanticProjectLanguage::Dart => Vec::new(),
    }
}

fn keyword_targets(
    header: &str,
    keyword: &str,
    predicate: RelationPredicate,
) -> Vec<(RelationPredicate, String)> {
    let outer = outer_type_header(header);
    let Some(start) = inheritance_keyword_start(&outer, keyword) else {
        return Vec::new();
    };
    let tail = &outer[start + keyword.len()..];
    let end = ["extends", "implements"]
        .into_iter()
        .filter_map(|next| inheritance_keyword_start(tail, next))
        .min()
        .unwrap_or(tail.len());
    tail[..end]
        .split(',')
        .filter_map(|base| {
            let name = base.split_whitespace().next()?;
            name.split('.').all(is_identifier).then(|| name.to_owned())
        })
        .map(|name| (predicate, name))
        .collect()
}

fn inheritance_target_kind(kind: EntityKind) -> bool {
    matches!(
        kind,
        EntityKind::Class
            | EntityKind::Interface
            | EntityKind::Struct
            | EntityKind::Trait
            | EntityKind::Protocol
            | EntityKind::TypeAlias
    )
}

fn inheritance_keyword_start(header: &str, keyword: &str) -> Option<usize> {
    header.match_indices(keyword).find_map(|(start, _)| {
        let before = header[..start].chars().next_back();
        let after = header[start + keyword.len()..].chars().next();
        let is_word =
            |character: char| character == '_' || character == '$' || character.is_alphanumeric();
        (before.is_none_or(|character| !is_word(character))
            && after.is_none_or(|character| !is_word(character)))
        .then_some(start)
    })
}

fn outer_type_header(header: &str) -> String {
    let mut visible = String::with_capacity(header.len());
    let mut angles = 0_usize;
    let mut parentheses = 0_usize;
    let mut brackets = 0_usize;
    let mut previous = None;
    for character in header.chars() {
        match character {
            '<' => {
                angles = angles.saturating_add(1);
                visible.push(' ');
            }
            // A function-type arrow inside a generic bound does not close it.
            '>' if angles > 0 && previous != Some('=') => {
                angles -= 1;
                visible.push(' ');
            }
            '(' => {
                parentheses = parentheses.saturating_add(1);
                visible.push(' ');
            }
            ')' if parentheses > 0 => {
                parentheses -= 1;
                visible.push(' ');
            }
            '[' => {
                brackets = brackets.saturating_add(1);
                visible.push(' ');
            }
            ']' if brackets > 0 => {
                brackets -= 1;
                visible.push(' ');
            }
            _ if angles == 0 && parentheses == 0 && brackets == 0 => visible.push(character),
            _ => visible.push(' '),
        }
        previous = Some(character);
    }
    visible
}

fn rust_impl_pairs(source: &str) -> Vec<(String, String)> {
    source
        .lines()
        .filter_map(|line| {
            let tokens = tokenize_identifiers(line.trim_start());
            let impl_index = tokens.iter().position(|token| token == "impl")?;
            let for_index = tokens.iter().position(|token| token == "for")?;
            if for_index <= impl_index + 1 {
                return None;
            }
            let trait_name = tokens.get(for_index.checked_sub(1)?)?.clone();
            let type_name = tokens.get(for_index + 1)?.clone();
            Some((type_name, trait_name))
        })
        .collect()
}

fn tokenize_identifiers(value: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for character in value.chars() {
        if character == '_' || character == '$' || character.is_alphanumeric() {
            current.push(character);
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn generated_mapping_coverage(input: &ProjectSourceInput<'_>) -> CoverageStatus {
    if !input.is_generated() {
        return CoverageStatus::Complete;
    }
    let full = input.source().source_ref().span();
    let mut next_byte = full.start_byte();
    for mapping in input.origins() {
        let generated = mapping.generated();
        if generated.file() != full.file() || generated.start_byte() != next_byte {
            return CoverageStatus::Unknown;
        }
        next_byte = generated.end_byte();
    }
    if next_byte == full.end_byte() {
        CoverageStatus::Complete
    } else {
        CoverageStatus::Unknown
    }
}

fn merge_status(left: CoverageStatus, right: CoverageStatus) -> CoverageStatus {
    if left == CoverageStatus::Unknown || right == CoverageStatus::Unknown {
        CoverageStatus::Unknown
    } else if left == CoverageStatus::Sampled || right == CoverageStatus::Sampled {
        CoverageStatus::Sampled
    } else if left == CoverageStatus::Bounded || right == CoverageStatus::Bounded {
        CoverageStatus::Bounded
    } else {
        CoverageStatus::Complete
    }
}

fn emit_records(
    records: Vec<IrRecord>,
    limits: &rootlight_ir::IrLimits,
    sink: &mut dyn IrBatchSink,
    cancellation: &Cancellation,
) -> Result<(), AdapterError> {
    let mut batch = Vec::new();
    let mut usage = empty_batch_usage();
    for (index, record) in records.into_iter().enumerate() {
        check_periodically(index, cancellation)?;
        let item_usage = IrBatch::new(sink.next_sequence(), vec![record.clone()]).usage(limits)?;
        let candidate = combine_batch_usage(usage, item_usage)?;
        if !batch.is_empty() && !usage_fits(candidate, sink.remaining_budget()) {
            cancellation.check()?;
            sink.push(IrBatch::new(
                sink.next_sequence(),
                std::mem::take(&mut batch),
            ))?;
            usage = empty_batch_usage();
        }
        usage = combine_batch_usage(usage, item_usage)?;
        batch.push(record);
    }
    if !batch.is_empty() {
        cancellation.check()?;
        sink.push(IrBatch::new(sink.next_sequence(), batch))?;
    }
    Ok(())
}

const fn empty_batch_usage() -> StreamUsage {
    StreamUsage::new(1, 0, 0, 0, 0, 0)
}

fn combine_batch_usage(current: StreamUsage, item: StreamUsage) -> Result<StreamUsage, SinkError> {
    Ok(StreamUsage::new(
        1,
        current
            .records()
            .checked_add(item.records())
            .ok_or(SinkError::AccountingOverflow)?,
        current
            .output_bytes()
            .checked_add(item.output_bytes())
            .ok_or(SinkError::AccountingOverflow)?,
        current
            .diagnostics()
            .checked_add(item.diagnostics())
            .ok_or(SinkError::AccountingOverflow)?,
        current
            .diagnostic_bytes()
            .checked_add(item.diagnostic_bytes())
            .ok_or(SinkError::AccountingOverflow)?,
        current
            .string_bytes()
            .checked_add(item.string_bytes())
            .ok_or(SinkError::AccountingOverflow)?,
    ))
}

fn usage_fits(usage: StreamUsage, budget: RemainingBudget) -> bool {
    let batch = budget.batch();
    let remaining = budget.remaining();
    usage.batches() <= remaining.batches()
        && usage.records() <= batch.max_records().min(remaining.records())
        && usage.output_bytes() <= batch.max_output_bytes().min(remaining.output_bytes())
        && usage.diagnostics() <= batch.max_diagnostics().min(remaining.diagnostics())
        && usage.diagnostic_bytes()
            <= batch
                .max_diagnostic_bytes()
                .min(remaining.diagnostic_bytes())
        && usage.string_bytes() <= remaining.string_bytes()
}

type TypeScriptLambdaOwner = (Option<u64>, Option<[u8; 32]>, &'static str);

#[derive(Default)]
struct TypeScriptLambdaScopes {
    declaration_ends: Vec<(u64, u64)>,
    positions: HashMap<TypeScriptLambdaOwner, u64>,
    memory_limit: usize,
}

impl TypeScriptLambdaScopes {
    fn new(
        facts: &[SyntaxFact],
        memory_limit: usize,
        cancellation: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let mut declarations = 0usize;
        let mut lambdas = 0usize;
        for (index, fact) in facts.iter().enumerate() {
            check_periodically(index, cancellation)?;
            if fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() != "typescript.computed_source_field.declaration"
            {
                declarations = declarations
                    .checked_add(1)
                    .ok_or(SinkError::AccountingOverflow)?;
            }
            if Self::is_lambda(fact) || Self::is_object(fact) {
                lambdas = lambdas
                    .checked_add(1)
                    .ok_or(SinkError::AccountingOverflow)?;
            }
        }
        if declarations == 0 || lambdas == 0 {
            return Ok(Self::default());
        }
        let mut scopes = Self {
            memory_limit,
            ..Self::default()
        };
        let range_bytes = declarations
            .checked_mul(std::mem::size_of::<(u64, u64)>())
            .ok_or(SinkError::AccountingOverflow)?;
        scopes.check_workspace(
            range_bytes
                .checked_mul(2)
                .ok_or(SinkError::AccountingOverflow)?,
        )?;
        let mut ordered = BinaryHeap::new();
        ordered
            .try_reserve_exact(declarations)
            .map_err(|_| SinkError::AllocationFailed)?;
        let heap_bytes = ordered
            .capacity()
            .checked_mul(std::mem::size_of::<Reverse<(u64, u64)>>())
            .ok_or(SinkError::AccountingOverflow)?;
        scopes.check_workspace(
            heap_bytes
                .checked_add(range_bytes)
                .ok_or(SinkError::AccountingOverflow)?,
        )?;
        scopes
            .declaration_ends
            .try_reserve_exact(declarations)
            .map_err(|_| SinkError::AllocationFailed)?;
        scopes.check_workspace(heap_bytes)?;
        for (index, fact) in facts.iter().enumerate() {
            check_periodically(index, cancellation)?;
            if fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() != "typescript.computed_source_field.declaration"
            {
                ordered.push(Reverse((fact.span().start_byte(), fact.span().end_byte())));
            }
        }
        while let Some(Reverse(range)) = ordered.pop() {
            check_periodically(scopes.declaration_ends.len(), cancellation)?;
            scopes.declaration_ends.push(range);
        }
        drop(ordered);
        let mut minimum_end = u64::MAX;
        for (index, (_, end)) in scopes.declaration_ends.iter_mut().rev().enumerate() {
            check_periodically(index, cancellation)?;
            minimum_end = minimum_end.min(*end);
            *end = minimum_end;
        }
        let mut mandatory = 0usize;
        for (index, fact) in facts.iter().enumerate() {
            check_periodically(index, cancellation)?;
            if (Self::is_lambda(fact) || Self::is_object(fact))
                && scopes.contains_declaration(fact.span())
            {
                mandatory = mandatory
                    .checked_add(1)
                    .ok_or(SinkError::AccountingOverflow)?;
            }
        }
        if mandatory != 0 {
            let slots = mandatory
                .checked_next_power_of_two()
                .and_then(|count| count.checked_mul(2))
                .map(|count| count.max(4))
                .ok_or(SinkError::AccountingOverflow)?;
            scopes.check_workspace(Self::position_bytes(slots)?)?;
            scopes
                .positions
                .try_reserve(mandatory)
                .map_err(|_| SinkError::AllocationFailed)?;
            if scopes.positions.capacity() > slots {
                return Err(provider_failure("project-typescript-lambda-scope-capacity"));
            }
            scopes.check_workspace(0)?;
        }
        cancellation.check()?;
        Ok(scopes)
    }

    fn is_lambda(fact: &SyntaxFact) -> bool {
        fact.kind() == SyntaxFactKind::Scope
            && fact.syntax_kind().as_str() == "typescript.lambda.scope"
    }

    fn is_object(fact: &SyntaxFact) -> bool {
        fact.kind() == SyntaxFactKind::Scope
            && fact.syntax_kind().as_str() == "typescript.object.scope"
    }

    fn contains_declaration(&self, span: SourceSpan) -> bool {
        let first = self
            .declaration_ends
            .partition_point(|(start, _)| *start < span.start_byte());
        self.declaration_ends
            .get(first)
            .is_some_and(|(_, minimum_end)| *minimum_end <= span.end_byte())
    }

    fn next_position(
        &mut self,
        owner: Option<u64>,
        inherited: Option<[u8; 32]>,
        cancellation: &Cancellation,
    ) -> Result<u64, AdapterError> {
        self.next_position_for_kind(owner, inherited, "typescript.lambda.scope", cancellation)
    }

    fn next_position_for_kind(
        &mut self,
        owner: Option<u64>,
        inherited: Option<[u8; 32]>,
        kind: &'static str,
        cancellation: &Cancellation,
    ) -> Result<u64, AdapterError> {
        cancellation.check()?;
        let next = self.positions.entry((owner, inherited, kind)).or_default();
        let position = *next;
        *next = next.checked_add(1).ok_or(SinkError::AccountingOverflow)?;
        Ok(position)
    }

    fn position_bytes(capacity: usize) -> Result<usize, AdapterError> {
        capacity
            .checked_mul(std::mem::size_of::<(TypeScriptLambdaOwner, u64)>() + 128)
            .ok_or_else(|| SinkError::AccountingOverflow.into())
    }

    fn check_workspace(&self, temporary: usize) -> Result<usize, AdapterError> {
        let ranges = self
            .declaration_ends
            .capacity()
            .checked_mul(std::mem::size_of::<(u64, u64)>())
            .ok_or(SinkError::AccountingOverflow)?;
        let bytes = ranges
            .checked_add(Self::position_bytes(self.positions.capacity())?)
            .and_then(|bytes| bytes.checked_add(temporary))
            .ok_or(SinkError::AccountingOverflow)?;
        if bytes > self.memory_limit {
            return Err(AdapterError::Sink(SinkError::StreamLimit {
                resource: ResourceKind::ReportedMemoryBytes,
                observed: bytes,
                limit: self.memory_limit,
            }));
        }
        Ok(bytes)
    }
}

fn check_periodically(index: usize, cancellation: &Cancellation) -> Result<(), AdapterError> {
    if index.is_multiple_of(CANCELLATION_CHECK_INTERVAL) {
        cancellation.check()?;
    }
    Ok(())
}

fn provider_failure(code: &'static str) -> AdapterError {
    AdapterError::ProviderFailed {
        code: DiagnosticCode::new(code).expect("built-in project failure code is valid"),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use rootlight_adapter_sdk::{SyntaxFact, SyntaxFactKind, SyntaxKindLabel};
    use rootlight_ids::{FileId, SymbolId};
    use rootlight_ir::{
        CoverageStatus, EntityKind, EntityVisibility, OccurrenceTarget, SourceSpan,
    };

    use super::{
        ImportBinding, ParsedOccurrenceName, ResolutionCandidates, ResolutionKind,
        SemanticProjectLanguage, TypeScriptLambdaScopes, bound_resolution_candidates,
        enclosing_callable_declaration, infer_visibility, occurrence_name, occurrence_target,
        parse_import, permits_unique_unknown_arity_binding,
    };

    #[test]
    fn typescript_lambda_scope_positions_keep_context_and_workspace_bounds() {
        let file = FileId::from_bytes([3; 20]);
        let fact = |id, kind, start, end, label| {
            SyntaxFact::new(
                id,
                None,
                kind,
                SourceSpan::new(file, start, end).unwrap(),
                0,
                SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let mut facts = vec![fact(
            1,
            SyntaxFactKind::Scope,
            0,
            9,
            "typescript.lambda.scope",
        )];
        for index in 0..3 {
            let start = 20 + index * 20;
            facts.push(fact(
                2 + index * 2,
                SyntaxFactKind::Scope,
                start,
                start + 15,
                "typescript.lambda.scope",
            ));
            facts.push(fact(
                3 + index * 2,
                SyntaxFactKind::Declaration,
                start + 2,
                start + 3,
                "native.unknown.declaration",
            ));
        }
        let cancellation = rootlight_cancel::Cancellation::new();
        let mut scopes = TypeScriptLambdaScopes::new(&facts, 1_000_000, &cancellation).unwrap();
        assert!(!scopes.contains_declaration(facts[0].span()));
        assert_eq!(
            scopes.next_position(Some(1), None, &cancellation).unwrap(),
            0
        );
        assert_eq!(
            scopes.next_position(Some(1), None, &cancellation).unwrap(),
            1
        );
        assert_eq!(
            scopes.next_position(Some(2), None, &cancellation).unwrap(),
            0
        );
        assert_eq!(
            scopes
                .next_position(Some(1), Some([1; 32]), &cancellation)
                .unwrap(),
            0
        );
        let exact = scopes.declaration_ends.capacity() * std::mem::size_of::<(u64, u64)>()
            + TypeScriptLambdaScopes::position_bytes(8).unwrap();
        TypeScriptLambdaScopes::new(&facts, exact, &cancellation).unwrap();
        assert!(matches!(
            TypeScriptLambdaScopes::new(&facts, exact - 1, &cancellation),
            Err(rootlight_adapter_sdk::AdapterError::Sink(
                rootlight_adapter_sdk::SinkError::StreamLimit {
                    resource: rootlight_adapter_sdk::ResourceKind::ReportedMemoryBytes,
                    ..
                }
            ))
        ));
        let cancelled = rootlight_cancel::Cancellation::new();
        cancelled.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        assert!(matches!(
            scopes.next_position(Some(1), None, &cancelled),
            Err(rootlight_adapter_sdk::AdapterError::Cancelled {
                reason: rootlight_cancel::CancellationReason::ClientRequest
            })
        ));
    }

    #[test]
    fn negotiated_optional_allowance_retains_all_facts_or_complete_identity_closures() {
        let file = FileId::from_bytes([9; 20]);
        let fact = |id, parent, kind, start, end, depth, label| {
            SyntaxFact::new(
                id,
                parent,
                kind,
                SourceSpan::new(file, start, end).unwrap(),
                depth,
                rootlight_adapter_sdk::SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let mut facts = vec![
            fact(
                1,
                None,
                SyntaxFactKind::Root,
                0,
                500,
                0,
                "typescript.program.root",
            ),
            fact(
                2,
                Some(1),
                SyntaxFactKind::Declaration,
                0,
                500,
                1,
                "typescript.function.declaration",
            ),
            fact(
                3,
                Some(2),
                SyntaxFactKind::Signature,
                1,
                3,
                2,
                "typescript.parameters.signature",
            ),
        ];
        for index in 0..300 {
            facts.push(fact(
                index + 4,
                Some(2),
                SyntaxFactKind::Occurrence,
                index + 4,
                index + 5,
                2,
                "typescript.identifier.reference",
            ));
        }
        let source = vec![b'x'; 500];
        let mut complete = facts.clone();
        super::retain_project_syntax_facts(
            SemanticProjectLanguage::TypeScript,
            &mut complete,
            &source,
            300,
            &BTreeMap::new(),
            None,
        );
        assert_eq!(
            complete, facts,
            "negotiated capacity above 256 retains every fact"
        );
        let mut bounded = facts.clone();
        super::retain_project_syntax_facts(
            SemanticProjectLanguage::TypeScript,
            &mut bounded,
            &source,
            7,
            &BTreeMap::new(),
            None,
        );
        assert_eq!(bounded.len(), 10);
        assert_eq!(
            &bounded[..3],
            &facts[..3],
            "the complete identity closure is mandatory"
        );
    }

    #[test]
    fn unknown_arity_binds_only_one_receiver_candidate() {
        assert!(permits_unique_unknown_arity_binding(Some(2), &[None]));
        assert!(!permits_unique_unknown_arity_binding(None, &[None]));
        assert!(!permits_unique_unknown_arity_binding(Some(2), &[Some(3)]));
        assert!(!permits_unique_unknown_arity_binding(
            Some(2),
            &[None, None]
        ));
    }

    #[test]
    fn callable_ancestry_skips_materialized_local_declarations() {
        let file = FileId::from_bytes([1; 20]);
        let function = SyntaxFact::new(
            1,
            None,
            SyntaxFactKind::Declaration,
            SourceSpan::new(file, 0, 64).expect("function span is valid"),
            0,
            SyntaxKindLabel::new("javascript.function.declaration").expect("label is valid"),
        );
        let local = SyntaxFact::new(
            2,
            Some(function.local_id()),
            SyntaxFactKind::Declaration,
            SourceSpan::new(file, 16, 48).expect("local span is valid"),
            1,
            SyntaxKindLabel::new("javascript.variable.declaration").expect("label is valid"),
        );
        let call = SyntaxFact::new(
            3,
            Some(local.local_id()),
            SyntaxFactKind::Occurrence,
            SourceSpan::new(file, 24, 32).expect("call span is valid"),
            2,
            SyntaxKindLabel::new("javascript.call").expect("label is valid"),
        );
        let facts_by_id = BTreeMap::from([
            (function.local_id(), &function),
            (local.local_id(), &local),
            (call.local_id(), &call),
        ]);
        let declaration_kinds = BTreeMap::from([
            (function.local_id(), EntityKind::Function),
            (local.local_id(), EntityKind::Variable),
        ]);

        assert_eq!(
            enclosing_callable_declaration(&call, &facts_by_id, &declaration_kinds),
            Some(function.local_id())
        );
    }

    #[test]
    fn qualified_call_names_retain_the_receiver_and_terminal_identifier() {
        assert_eq!(
            occurrence_name("package.Run", true),
            Some(ParsedOccurrenceName {
                name: "Run",
                qualifier: Some("package"),
            })
        );
        assert_eq!(
            occurrence_name("crate::module::run", true),
            Some(ParsedOccurrenceName {
                name: "run",
                qualifier: Some("crate::module"),
            })
        );
        assert_eq!(
            occurrence_name("plain", true),
            Some(ParsedOccurrenceName {
                name: "plain",
                qualifier: None,
            })
        );
        assert_eq!(occurrence_name("package.Run", false), None);
        assert_eq!(occurrence_name("package..Run", true), None);
        assert_eq!(occurrence_name("package.Run()", true), None);
    }

    #[test]
    fn language_imports_preserve_explicit_binding_kinds() {
        assert_eq!(
            parse_import(SemanticProjectLanguage::Rust, "use crate::module as local;"),
            [(
                "module".to_owned(),
                vec![ImportBinding::Namespace {
                    local: "local".to_owned(),
                }]
            )]
        );
        assert_eq!(
            parse_import(
                SemanticProjectLanguage::TypeScript,
                "import primary, { named as local } from \"./dep\";"
            )[0]
            .1,
            [
                ImportBinding::Named {
                    local: "primary".to_owned(),
                    imported: "default".to_owned(),
                },
                ImportBinding::Named {
                    local: "local".to_owned(),
                    imported: "named".to_owned(),
                },
            ]
        );
        assert_eq!(
            parse_import(
                SemanticProjectLanguage::TypeScript,
                "import { first, second as local } from \"./dep\";"
            )[0]
            .1,
            [
                ImportBinding::Named {
                    local: "first".to_owned(),
                    imported: "first".to_owned(),
                },
                ImportBinding::Named {
                    local: "local".to_owned(),
                    imported: "second".to_owned(),
                },
            ]
        );
        assert_eq!(
            parse_import(SemanticProjectLanguage::Python, "import package as local")[0].1,
            [ImportBinding::Namespace {
                local: "local".to_owned(),
            }]
        );
        assert_eq!(
            parse_import(
                SemanticProjectLanguage::Go,
                "import (\n\"example/one\"\n_ \"example/two\"\n. \"example/three\"\n)"
            ),
            [
                (
                    "example/one".to_owned(),
                    vec![ImportBinding::Namespace {
                        local: "one".to_owned(),
                    }]
                ),
                ("example/two".to_owned(), vec![ImportBinding::SideEffect]),
                ("example/three".to_owned(), vec![ImportBinding::Wildcard]),
            ]
        );
    }

    #[test]
    fn rust_grouped_imports_preserve_each_module_boundary() {
        assert_eq!(
            parse_import(
                SemanticProjectLanguage::Rust,
                "use crate::{alpha, beta as local_beta};"
            ),
            [
                (
                    "alpha".to_owned(),
                    vec![ImportBinding::Namespace {
                        local: "alpha".to_owned(),
                    }]
                ),
                (
                    "beta".to_owned(),
                    vec![ImportBinding::Namespace {
                        local: "local_beta".to_owned(),
                    }]
                ),
            ]
        );
        assert_eq!(
            parse_import(
                SemanticProjectLanguage::Rust,
                "use crate::{alpha::{first, second as local_second}, beta::third};"
            ),
            [
                (
                    "alpha".to_owned(),
                    vec![
                        ImportBinding::Named {
                            local: "first".to_owned(),
                            imported: "first".to_owned(),
                        },
                        ImportBinding::Named {
                            local: "local_second".to_owned(),
                            imported: "second".to_owned(),
                        },
                    ]
                ),
                (
                    "beta".to_owned(),
                    vec![ImportBinding::Named {
                        local: "third".to_owned(),
                        imported: "third".to_owned(),
                    }]
                ),
            ]
        );
        assert!(
            parse_import(SemanticProjectLanguage::Rust, "use crate::{alpha, beta};")
                .into_iter()
                .flat_map(|(_, bindings)| bindings)
                .all(|binding| matches!(binding, ImportBinding::Namespace { .. }))
        );
    }

    #[test]
    fn python_multi_imports_create_only_declared_namespaces() {
        assert_eq!(
            parse_import(
                SemanticProjectLanguage::Python,
                "import alpha, package.beta, gamma.delta as local_gamma"
            ),
            [
                (
                    "alpha".to_owned(),
                    vec![ImportBinding::Namespace {
                        local: "alpha".to_owned(),
                    }]
                ),
                (
                    "package.beta".to_owned(),
                    vec![ImportBinding::Namespace {
                        local: "package".to_owned(),
                    }]
                ),
                (
                    "gamma.delta".to_owned(),
                    vec![ImportBinding::Namespace {
                        local: "local_gamma".to_owned(),
                    }]
                ),
            ]
        );
    }

    #[test]
    fn ecmascript_default_and_namespace_imports_retain_both_bindings() {
        assert_eq!(
            parse_import(
                SemanticProjectLanguage::TypeScript,
                "import primary, * as dependency from \"./dep\";"
            ),
            [(
                "./dep".to_owned(),
                vec![
                    ImportBinding::Named {
                        local: "primary".to_owned(),
                        imported: "default".to_owned(),
                    },
                    ImportBinding::Namespace {
                        local: "dependency".to_owned(),
                    },
                ]
            )]
        );
        assert!(
            parse_import(
                SemanticProjectLanguage::JavaScript,
                "import primary, * as dependency from \"./dep\";"
            )[0]
            .1
            .iter()
            .all(|binding| !matches!(binding, ImportBinding::Wildcard))
        );
    }

    #[test]
    fn dynamic_dispatch_never_promotes_a_single_candidate_to_exact() {
        let symbol = SymbolId::from_bytes([7; 20]);
        let dynamic = ResolutionCandidates {
            symbols: vec![symbol],
            kind: ResolutionKind::DynamicDispatch,
        };
        let dynamic =
            bound_resolution_candidates(dynamic, 8).expect("dynamic candidates are bounded");
        assert_eq!(
            occurrence_target("run", &dynamic),
            OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Unknown,
            }
        );

        let binding = ResolutionCandidates {
            symbols: vec![symbol],
            kind: ResolutionKind::Binding,
        };
        let binding =
            bound_resolution_candidates(binding, 8).expect("binding candidates are bounded");
        assert_eq!(
            occurrence_target("run", &binding),
            OccurrenceTarget::Resolved { symbol }
        );
    }

    #[test]
    fn occurrence_candidates_are_canonical_before_identity_derivation() {
        let first = SymbolId::from_bytes([1; 20]);
        let last = SymbolId::from_bytes([9; 20]);
        let resolution = ResolutionCandidates {
            symbols: vec![last, first, last],
            kind: ResolutionKind::Binding,
        };
        let resolution =
            bound_resolution_candidates(resolution, 8).expect("candidates are bounded");

        assert_eq!(
            occurrence_target("duplicate", &resolution),
            OccurrenceTarget::Candidates {
                symbols: vec![first, last],
                total_count: 2,
                completeness: CoverageStatus::Complete,
            }
        );
    }

    #[test]
    fn occurrence_candidates_retain_total_count_when_the_sample_is_bounded() {
        let first = SymbolId::from_bytes([1; 20]);
        let middle = SymbolId::from_bytes([5; 20]);
        let last = SymbolId::from_bytes([9; 20]);
        let resolution = ResolutionCandidates {
            symbols: vec![last, middle, first, last],
            kind: ResolutionKind::Binding,
        };
        let resolution =
            bound_resolution_candidates(resolution, 2).expect("candidates are bounded");

        assert_eq!(
            occurrence_target("duplicate", &resolution),
            OccurrenceTarget::Candidates {
                symbols: vec![first, middle],
                total_count: 3,
                completeness: CoverageStatus::Bounded,
            }
        );
    }

    #[test]
    fn go_and_python_visibility_uses_the_declared_identifier() {
        assert_eq!(
            infer_visibility(
                SemanticProjectLanguage::Go,
                "ExportedType struct{}",
                "ExportedType"
            ),
            EntityVisibility::Public
        );
        assert_eq!(
            infer_visibility(SemanticProjectLanguage::Go, "holdoutA struct{}", "holdoutA"),
            EntityVisibility::Private
        );
        assert_eq!(
            infer_visibility(SemanticProjectLanguage::Python, "def _hidden():", "_hidden"),
            EntityVisibility::Private
        );
    }
}

#[cfg(test)]
mod typescript_computed_method_identity_tests {
    use super::*;

    #[test]
    fn computed_method_witnesses_are_mandatory_without_signature_pollution() {
        let source = SourceSpan::new(FileId::from_bytes([3; 20]), 0, 1).unwrap();
        let fact = |id, label| {
            SyntaxFact::new(
                id,
                None,
                SyntaxFactKind::Signature,
                source,
                0,
                rootlight_adapter_sdk::SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let mut facts = vec![
            fact(1, "typescript.computed_method_body.signature"),
            fact(2, "typescript.computed_method_evaluation.signature"),
        ];
        for witness in &facts {
            assert!(is_identity_capture_fact(witness));
            assert!(!is_symbol_signature_fact(witness));
        }
        retain_project_syntax_facts(
            SemanticProjectLanguage::TypeScript,
            &mut facts,
            b"x",
            0,
            &BTreeMap::new(),
            None,
        );
        assert_eq!(
            facts.iter().map(SyntaxFact::local_id).collect::<Vec<_>>(),
            [1, 2]
        );
        for label in [
            "typescript.computed_method_body_extra.signature",
            "typescript.computed_method_evaluation_extra.signature",
            "javascript.computed_method_body.signature",
        ] {
            let other = fact(3, label);
            assert!(!is_identity_capture_fact(&other));
            assert!(is_symbol_signature_fact(&other));
        }
    }
}

#[cfg(test)]
mod python_parameter_metadata_tests {
    use super::*;

    #[test]
    fn function_binding_context_is_not_a_project_identity_signature() {
        let source = SourceSpan::new(rootlight_ids::FileId::from_bytes([3; 20]), 0, 1).unwrap();
        let fact = |label| {
            SyntaxFact::new(
                1,
                None,
                SyntaxFactKind::Signature,
                source,
                0,
                rootlight_adapter_sdk::SyntaxKindLabel::new(label).unwrap(),
            )
        };
        assert!(!is_symbol_signature_fact(&fact(
            "python.parameter_binding_context.signature"
        )));
        assert!(is_symbol_signature_fact(&fact(
            "python.parameters.signature"
        )));
        assert!(
            is_symbol_signature_fact(&fact("python.parameter_binding_context_extra.signature")),
            "only the exact metadata label is excluded"
        );
    }
}

#[cfg(test)]
mod python_required_context_qualification_tests {
    use super::*;
    use rootlight_adapter_sdk::SyntaxKindLabel;

    #[test]
    fn bounded_python_doctest_keeps_the_written_scope_boundaries() {
        let file = FileId::from_bytes([9; 20]);
        let boundary = |id, parent, kind, low, high, label| {
            SyntaxFact::new(
                id,
                parent,
                kind,
                SourceSpan::new(file, low, high).unwrap(),
                usize::try_from(id).unwrap(),
                SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let facts = [
            boundary(
                1,
                None,
                SyntaxFactKind::Declaration,
                0,
                100,
                "python.class.declaration",
            ),
            boundary(
                2,
                Some(1),
                SyntaxFactKind::Signature,
                16,
                100,
                "python.class_body.scope_type",
            ),
            boundary(
                3,
                Some(1),
                SyntaxFactKind::Declaration,
                20,
                100,
                "python.function.declaration",
            ),
            boundary(
                4,
                Some(3),
                SyntaxFactKind::Signature,
                40,
                100,
                "python.function_body.scope_type",
            ),
            boundary(
                5,
                Some(3),
                SyntaxFactKind::Declaration,
                40,
                100,
                "python.doctest_namespace.declaration",
            ),
            boundary(
                6,
                Some(5),
                SyntaxFactKind::Signature,
                54,
                100,
                "python.doctest_body.scope_type",
            ),
            boundary(
                7,
                Some(5),
                SyntaxFactKind::Declaration,
                54,
                60,
                "python.doctest_variable.declaration",
            ),
            boundary(
                8,
                Some(7),
                SyntaxFactKind::Occurrence,
                54,
                60,
                "python.doctest_binding_name.definition",
            ),
            boundary(
                9,
                Some(5),
                SyntaxFactKind::Occurrence,
                70,
                76,
                "python.doctest_value_read.reference",
            ),
            boundary(
                10,
                Some(5),
                SyntaxFactKind::Signature,
                54,
                76,
                "python.scope_target_before.signature",
            ),
        ];
        let mandatory = mandatory_project_syntax_fact_ids(&facts);
        assert_eq!(mandatory, BTreeSet::from_iter(1..=10));
        assert!(
            facts
                .iter()
                .filter(|fact| matches!(fact.local_id(), 2 | 4 | 6))
                .all(|fact| !is_symbol_signature_fact(fact))
        );
    }

    #[test]
    fn zero_optional_allowance_keeps_python_context_without_identity_signature_pollution() {
        let source = b"def owned(value: int):\n    return value\n";
        let file = FileId::from_bytes([9; 20]);
        let fact = |id, parent, kind, start, end, label| {
            SyntaxFact::new(
                id,
                parent,
                kind,
                SourceSpan::new(file, start, end).unwrap(),
                usize::try_from(id).expect("fixture depth fits memory indexing"),
                SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let mut facts = vec![
            fact(
                1,
                None,
                SyntaxFactKind::Declaration,
                0,
                source.len() as u64 - 1,
                "python.function.declaration",
            ),
            fact(
                2,
                Some(1),
                SyntaxFactKind::Occurrence,
                4,
                9,
                "python.identifier.definition",
            ),
            fact(
                3,
                Some(1),
                SyntaxFactKind::Signature,
                9,
                21,
                "python.parameters.signature",
            ),
            fact(
                4,
                Some(1),
                SyntaxFactKind::Declaration,
                10,
                20,
                "python.parameter.declaration",
            ),
            fact(
                5,
                Some(4),
                SyntaxFactKind::Occurrence,
                10,
                15,
                "python.parameter.definition",
            ),
            fact(
                6,
                Some(1),
                SyntaxFactKind::Signature,
                0,
                source.len() as u64 - 1,
                "python.parameter_binding_context.signature",
            ),
            fact(
                7,
                Some(1),
                SyntaxFactKind::Occurrence,
                source.len() as u64 - 6,
                source.len() as u64 - 1,
                "python.parameter_body.reference",
            ),
            fact(
                8,
                Some(1),
                SyntaxFactKind::Occurrence,
                source.len() as u64 - 6,
                source.len() as u64 - 1,
                "python.local_read.reference",
            ),
        ];
        let context = facts[5].clone();
        let signature = facts[2].clone();
        let signature_start = usize::try_from(signature.span().start_byte()).unwrap();
        let signature_end = usize::try_from(signature.span().end_byte()).unwrap();
        assert_eq!(
            std::str::from_utf8(&source[signature_start..signature_end]).unwrap(),
            "(value: int)"
        );
        retain_project_syntax_facts(
            SemanticProjectLanguage::Python,
            &mut facts,
            source,
            0,
            &BTreeMap::new(),
            None,
        );
        assert!(
            facts.iter().any(|fact| fact == &context),
            "required full-function limitation metadata cannot be spent as optional syntax"
        );
        assert!(
            facts.iter().any(|fact| fact == &signature),
            "ordinary written parameter signature remains required"
        );
        assert!(facts.iter().any(|fact| fact.local_id() == 4));
        assert!(
            facts.iter().all(|fact| fact.local_id() != 7),
            "zero optional allowance genuinely removes the optional body read"
        );
        assert!(
            facts.iter().any(|fact| fact.local_id() == 8),
            "native local-read proof remains required when optional syntax allowance is zero"
        );
        let signatures: Vec<_> = facts
            .iter()
            .filter(|fact| is_symbol_signature_fact(fact))
            .collect();
        assert_eq!(signatures, [&signature]);
        let written = std::str::from_utf8(&source[signature_start..signature_end]).unwrap();
        assert_eq!(
            canonical_symbol_signature(written, 4096).unwrap(),
            "(value:int)"
        );
    }
}

#[cfg(test)]
mod formal_context_tests;

#[cfg(test)]
mod rust_inherent_owner_tests;

#[cfg(test)]
mod scala_formal_metadata_tests {
    use super::*;

    #[test]
    fn exact_formal_context_does_not_become_a_symbol_signature() {
        let span = SourceSpan::new(FileId::from_bytes([3; 20]), 0, 1).unwrap();
        let fact = |label| {
            SyntaxFact::new(
                1,
                None,
                SyntaxFactKind::Signature,
                span,
                0,
                rootlight_adapter_sdk::SyntaxKindLabel::new(label).unwrap(),
            )
        };
        assert!(!is_symbol_signature_fact(&fact(
            "scala.formal_context.signature"
        )));
        assert!(is_symbol_signature_fact(&fact("scala.function.signature")));
        assert!(is_symbol_signature_fact(&fact(
            "scala.formal_context_extra.signature"
        )));
    }
}

#[cfg(test)]
mod ocaml_written_binding_metadata_tests {
    use super::*;
    use rootlight_adapter_sdk::SyntaxKindLabel;

    #[test]
    fn required_ocaml_certificate_metadata_is_not_a_written_symbol_signature() {
        let source = include_bytes!(
            "../../rootlight-adapter-treesitter/tests/fixtures/ocaml_written/caml_bytestring.ml"
        );
        assert_eq!(source.len(), 899);
        let file = FileId::from_bytes([8; 20]);
        let fact = |id, start, end, label| {
            SyntaxFact::new(
                id,
                None,
                SyntaxFactKind::Signature,
                SourceSpan::new(file, start, end).unwrap(),
                0,
                SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let metadata = [
            fact(1, 0, 899, "ocaml.written_bindings_file.signature"),
            fact(2, 64, 82, "ocaml.match_formal_target.signature"),
            fact(3, 37, 270, "ocaml.direct_file_target.signature"),
        ];
        let mut facts = metadata.to_vec();
        facts.push(fact(4, 37, 71, "ocaml.function.signature"));
        let required = mandatory_project_syntax_fact_ids(&facts);
        for witness in metadata {
            assert!(required.contains(&witness.local_id()));
            assert!(!is_symbol_signature_fact(&witness));
        }
        assert!(required.contains(&4));
        assert!(is_symbol_signature_fact(&facts[3]));
        assert_eq!(&source[37..71], b"caml_bytestring_length_aux s acc =");
    }
}

#[cfg(test)]
mod csharp_formal_metadata_tests {
    use super::*;

    #[test]
    fn exact_formal_context_does_not_become_a_method_signature() {
        let span = SourceSpan::new(rootlight_ids::FileId::from_bytes([3; 20]), 0, 1).unwrap();
        let fact = |label| {
            SyntaxFact::new(
                1,
                None,
                SyntaxFactKind::Signature,
                span,
                0,
                rootlight_adapter_sdk::SyntaxKindLabel::new(label).unwrap(),
            )
        };
        assert!(!is_symbol_signature_fact(&fact(
            "csharp.formal_context.signature"
        )));
        assert_eq!(
            formal_binding_context_metadata(&fact("csharp.formal_context.signature"))
                .unwrap()
                .0,
            SemanticProjectLanguage::CSharp
        );
        assert!(is_symbol_signature_fact(&fact(
            "csharp.parameters.signature"
        )));
        assert!(is_symbol_signature_fact(&fact(
            "csharp.formal_context_extra.signature"
        )));
    }
}

#[cfg(test)]
mod cpp_formal_metadata_tests {
    use super::*;

    #[test]
    fn exact_formal_context_does_not_become_a_function_signature() {
        let span = SourceSpan::new(rootlight_ids::FileId::from_bytes([3; 20]), 0, 1).unwrap();
        let fact = |label| {
            SyntaxFact::new(
                1,
                None,
                SyntaxFactKind::Signature,
                span,
                0,
                rootlight_adapter_sdk::SyntaxKindLabel::new(label).unwrap(),
            )
        };
        assert!(!is_symbol_signature_fact(&fact(
            "cpp.const_formal_context.signature"
        )));
        assert_eq!(
            formal_binding_context_metadata(&fact("cpp.const_formal_context.signature"))
                .unwrap()
                .0,
            SemanticProjectLanguage::Cpp
        );
        assert!(is_symbol_signature_fact(&fact("cpp.parameters.signature")));
        assert!(is_symbol_signature_fact(&fact(
            "cpp.const_formal_context_extra.signature"
        )));
    }
}

#[cfg(test)]
mod php_written_method_metadata_tests {
    use super::*;

    #[test]
    fn complete_owner_context_does_not_enter_project_symbol_identity() {
        let span = SourceSpan::new(rootlight_ids::FileId::from_bytes([3; 20]), 0, 1).unwrap();
        let fact = |label| {
            SyntaxFact::new(
                1,
                None,
                SyntaxFactKind::Signature,
                span,
                0,
                rootlight_adapter_sdk::SyntaxKindLabel::new(label).unwrap(),
            )
        };
        for label in [
            "php.this_class_context.signature",
            "php.this_method_context.signature",
        ] {
            let context = fact(label);
            assert!(!is_symbol_signature_fact(&context));
            assert_eq!(
                formal_binding_context_metadata(&context).unwrap().0,
                SemanticProjectLanguage::Php
            );
            assert!(mandatory_project_syntax_fact_ids(&[context]).contains(&1));
        }
        assert!(is_symbol_signature_fact(&fact("php.parameters.signature")));
        assert!(formal_binding_context_metadata(&fact("php.this_method_context.extra")).is_none());
    }
}

#[cfg(test)]
mod python_module_assignment_metadata_tests {
    use super::*;

    #[test]
    fn module_assignment_limits_are_required_context_and_never_symbol_headers() {
        let file = FileId::from_bytes([3; 20]);
        let source = b"value = 1\n";
        let facts: Vec<_> = [
            "python.assignment_binding_unavailable.signature",
            "python.module_assignment_unavailable.signature",
        ]
        .into_iter()
        .enumerate()
        .map(|(index, label)| {
            SyntaxFact::new(
                u64::try_from(index).unwrap() + 1,
                None,
                SyntaxFactKind::Signature,
                SourceSpan::new(file, 0, u64::try_from(source.len()).unwrap()).unwrap(),
                0,
                rootlight_adapter_sdk::SyntaxKindLabel::new(label).unwrap(),
            )
        })
        .collect();
        let required = mandatory_project_syntax_fact_ids(&facts);
        for fact in &facts {
            assert!(required.contains(&fact.local_id()));
            assert!(!is_symbol_signature_fact(fact));
            assert_eq!(
                formal_binding_context_metadata(fact).unwrap().0,
                SemanticProjectLanguage::Python
            );
        }
        let mut retained = facts.clone();
        retain_project_syntax_facts(
            SemanticProjectLanguage::Python,
            &mut retained,
            source,
            0,
            &BTreeMap::new(),
            None,
        );
        assert_eq!(retained, facts);
        assert!(python_module_target_unavailable(
            "python.module_binding_unavailable.reference"
        ));
        assert!(python_module_target_unavailable(
            "python.module_call_unavailable.call"
        ));
        assert!(python_module_target_unavailable(
            "python.local_binding_unavailable.reference"
        ));
        assert!(python_module_target_unavailable(
            "python.local_call_unavailable.call"
        ));
        assert!(!python_module_target_unavailable(
            "python.identifier.reference"
        ));
        assert!(!python_module_target_unavailable(
            "python.parameter_body.reference"
        ));
    }
}

// Project adapters preserve native-only PHP proof boundaries and ordinary headers.
// These controls do not execute PHP or infer a runtime environment.

#[cfg(test)]
mod php_ordinary_scope_contract_tests {
    use super::*;

    fn raw(local: u64, parent: Option<u64>, kind: SyntaxFactKind, label: &str) -> SyntaxFact {
        SyntaxFact::new(
            local,
            parent,
            kind,
            SourceSpan::new(rootlight_ids::FileId::from_bytes([1; 20]), 0, 4).unwrap(),
            0,
            rootlight_adapter_sdk::SyntaxKindLabel::new(label).unwrap(),
        )
    }

    #[test]
    fn native_only_formal_definitions_are_opaque_to_project_callable_scheduling() {
        let function = raw(
            1,
            None,
            SyntaxFactKind::Declaration,
            "php.function.declaration",
        );
        let parameter = raw(
            2,
            Some(1),
            SyntaxFactKind::Declaration,
            "php.ordinary_parameter.declaration",
        );
        let formal_name = raw(
            3,
            Some(2),
            SyntaxFactKind::Occurrence,
            "php.variable_name.definition",
        );
        let function_name = raw(
            4,
            Some(1),
            SyntaxFactKind::Occurrence,
            "php.name.definition",
        );
        let facts = BTreeMap::from([
            (1, &function),
            (2, &parameter),
            (3, &formal_name),
            (4, &function_name),
        ]);
        assert_eq!(definition_owner(&formal_name, &facts), None);
        assert_eq!(
            definition_owner(&function_name, &facts),
            Some((1, EntityKind::Function))
        );
        for label in [
            "php.ordinary_clean_file.signature",
            "php.ordinary_function_context.signature",
            "php.ordinary_formal_target.signature",
            "php.ordinary_call_target.signature",
            "php.ordinary_call_context.signature",
        ] {
            let marker = raw(5, Some(1), SyntaxFactKind::Signature, label);
            assert!(!is_symbol_signature_fact(&marker));
            assert_eq!(
                formal_binding_context_metadata(&marker).unwrap().0,
                SemanticProjectLanguage::Php
            );
        }
        let header = raw(
            6,
            Some(1),
            SyntaxFactKind::Signature,
            "php.parameters.signature",
        );
        assert!(is_symbol_signature_fact(&header));
        assert!(
            formal_binding_context_metadata(&raw(
                7,
                Some(1),
                SyntaxFactKind::Signature,
                "php.ordinary_function_context.extra"
            ))
            .is_none()
        );
    }
}

#[cfg(test)]
mod typescript_parameter_field_metadata_tests {
    use super::*;

    #[test]
    fn owner_metadata_survives_the_required_syntax_floor_without_becoming_a_header() {
        let source = b"function f(arg: { child: string }) { return arg; }";
        let file = FileId::from_bytes([7; 20]);
        let fact = |id, parent, kind, start, end, depth, label| {
            SyntaxFact::new(
                id,
                parent,
                kind,
                SourceSpan::new(file, start, end).unwrap(),
                depth,
                rootlight_adapter_sdk::SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let end = u64::try_from(source.len()).unwrap();
        let mut facts = vec![
            fact(
                1,
                None,
                SyntaxFactKind::Root,
                0,
                end,
                0,
                "typescript.program.root",
            ),
            fact(
                2,
                Some(1),
                SyntaxFactKind::Module,
                0,
                end,
                1,
                "typescript.file.module",
            ),
            fact(
                3,
                Some(2),
                SyntaxFactKind::Scope,
                0,
                end,
                2,
                "typescript.function.scope",
            ),
            fact(
                4,
                Some(3),
                SyntaxFactKind::Declaration,
                11,
                14,
                3,
                "typescript.parameter.declaration",
            ),
            fact(
                5,
                Some(4),
                SyntaxFactKind::Occurrence,
                11,
                14,
                4,
                "typescript.identifier.definition",
            ),
            fact(
                6,
                Some(3),
                SyntaxFactKind::Signature,
                11,
                33,
                3,
                "typescript.parameter_field_owner.signature",
            ),
            fact(
                7,
                Some(3),
                SyntaxFactKind::Declaration,
                18,
                31,
                3,
                "typescript.field.declaration",
            ),
            fact(
                8,
                Some(7),
                SyntaxFactKind::Occurrence,
                18,
                23,
                4,
                "typescript.parameter_field.property_identifier.definition",
            ),
            fact(
                9,
                Some(3),
                SyntaxFactKind::Occurrence,
                44,
                47,
                3,
                "typescript.identifier.reference",
            ),
        ];
        assert!(!is_symbol_signature_fact(&facts[5]));
        assert_eq!(
            mandatory_project_syntax_fact_ids(&facts),
            (1..=8).collect::<BTreeSet<_>>()
        );
        retain_project_syntax_facts(
            SemanticProjectLanguage::TypeScript,
            &mut facts,
            source,
            0,
            &BTreeMap::new(),
            None,
        );
        assert_eq!(
            facts
                .iter()
                .map(SyntaxFact::local_id)
                .collect::<BTreeSet<_>>(),
            (1..=8).collect::<BTreeSet<_>>()
        );
        let near_match = fact(
            10,
            Some(3),
            SyntaxFactKind::Signature,
            11,
            33,
            3,
            "typescript.parameter_field_owner_extra.signature",
        );
        assert!(is_symbol_signature_fact(&near_match));
        assert!(!is_typescript_parameter_field_owner_metadata(&near_match));
    }
}

#[cfg(test)]
mod typescript_method_parameter_owner_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};

    #[test]
    fn method_parameter_fields_require_materialized_method_evidence() {
        let file = FileId::from_bytes([7; 20]);
        let source = |start, end| {
            SourceRef::new(
                RepositoryId::from_bytes([1; 16]),
                GenerationId::from_bytes([2; 20]),
                SourceSpan::new(file, start, end).unwrap(),
                content_hash(&[b'x'; 200]),
                None,
            )
        };
        let method_source = source(0, 80);
        let parameter_source = source(10, 14);
        let field_source = source(30, 40);
        let healthy_method_source = source(100, 180);
        let healthy_parameter_source = source(110, 115);
        let method_id = SymbolId::from_bytes([3; 20]);
        let parameter_id = SymbolId::from_bytes([4; 20]);
        let healthy_method_id = SymbolId::from_bytes([5; 20]);
        let healthy_parameter_id = SymbolId::from_bytes([6; 20]);
        let declaration =
            |local_id, kind, parent_declaration, source: &SourceRef| DeclarationDraft {
                local_id,
                file,
                span: source.span(),
                name: "owner".to_owned(),
                header: String::new(),
                typescript_bases: vec![],
                python_bases: vec![],
                python_plain_class: false,
                signature: String::new(),
                identity_discriminator: None,
                kind,
                visibility: EntityVisibility::Unknown,
                parent_declaration,
                formal_owner: None,
                scope_identity: None,
                jsx_written_site: false,
                declaring_type: None,
                arity: None,
                is_test: false,
                synthetic: false,
                computed_method: None,
                quoted_interface_name: None,
                rust_local: false,
                python_local: false,
                typescript_class_member: false,
                typescript_ambient_function: false,
                named_type_method_definition: None,
                typescript_type_alias_field: false,
                typescript_function_type_return_field: false,
                typescript_interface_field: false,
                typescript_class_field: false,
                typescript_alias_field: false,
                typescript_variable_field: false,
                typescript_function_return_field: false,
                typescript_parameter_field: kind == EntityKind::Field,
                typescript_lexical_type_alias: false,
                typescript_class_expression: false,
                source: source.clone(),
            };
        let method = declaration(10, EntityKind::Method, None, &method_source);
        let parameter = declaration(20, EntityKind::Parameter, Some(10), &parameter_source);
        let field = declaration(30, EntityKind::Field, Some(20), &field_source);
        let fact = |id, parent, kind, range: SourceSpan, depth, label| {
            SyntaxFact::new(
                id,
                parent,
                kind,
                range,
                depth,
                rootlight_adapter_sdk::SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let facts = vec![
            fact(
                10,
                None,
                SyntaxFactKind::Declaration,
                method_source.span(),
                0,
                "typescript.method.declaration",
            ),
            fact(
                11,
                Some(10),
                SyntaxFactKind::Occurrence,
                source(0, 6).span(),
                1,
                "typescript.property_identifier.definition",
            ),
            fact(
                20,
                Some(10),
                SyntaxFactKind::Declaration,
                parameter_source.span(),
                1,
                "typescript.parameter.declaration",
            ),
            fact(
                21,
                Some(20),
                SyntaxFactKind::Occurrence,
                parameter_source.span(),
                2,
                "typescript.identifier.definition",
            ),
            fact(
                22,
                Some(10),
                SyntaxFactKind::Signature,
                source(10, 50).span(),
                1,
                "typescript.parameter_field_owner.signature",
            ),
            fact(
                30,
                Some(10),
                SyntaxFactKind::Declaration,
                field_source.span(),
                1,
                "typescript.field.declaration",
            ),
        ];
        let cancellation = Cancellation::new();
        assert!(matches!(
            typescript_method_parameter_drafts(
                &field,
                &[method.clone(), parameter.clone()],
                &facts,
                &cancellation
            )
            .unwrap(),
            TypeScriptMethodParameterOwner::Method { .. }
        ));
        #[derive(Clone, Copy, Debug)]
        enum DraftFailure {
            MissingParameter,
            MissingMethod,
            WrongParameterKind,
            WrongParameterParent,
            WrongMethodKind,
            WrongMethodFull,
        }
        for mode in [
            DraftFailure::MissingParameter,
            DraftFailure::MissingMethod,
            DraftFailure::WrongParameterKind,
            DraftFailure::WrongParameterParent,
            DraftFailure::WrongMethodKind,
            DraftFailure::WrongMethodFull,
        ] {
            let mut declarations = vec![method.clone(), parameter.clone()];
            match mode {
                DraftFailure::MissingParameter => {
                    declarations.remove(1);
                }
                DraftFailure::MissingMethod => {
                    declarations.remove(0);
                }
                DraftFailure::WrongParameterKind => declarations[1].kind = EntityKind::Variable,
                DraftFailure::WrongParameterParent => declarations[1].parent_declaration = None,
                DraftFailure::WrongMethodKind => declarations[0].kind = EntityKind::Function,
                DraftFailure::WrongMethodFull => declarations[0].span = source(0, 79).span(),
            }
            assert!(
                matches!(
                    typescript_method_parameter_drafts(
                        &field,
                        &declarations,
                        &facts,
                        &cancellation
                    )
                    .unwrap(),
                    TypeScriptMethodParameterOwner::Unavailable
                ),
                "{mode:?}: a raw Method dependency cannot become a legacy Function route"
            );
            assert!(matches!(
                typescript_method_parameter_drafts(
                    &field,
                    &[method.clone(), parameter.clone()],
                    &facts,
                    &cancellation
                )
                .unwrap(),
                TypeScriptMethodParameterOwner::Method { .. }
            ));
        }
        let mut function_facts = facts.clone();
        function_facts[0] = fact(
            10,
            None,
            SyntaxFactKind::Declaration,
            method_source.span(),
            0,
            "typescript.function.declaration",
        );
        assert!(matches!(
            typescript_method_parameter_drafts(
                &field,
                &[method.clone(), parameter.clone()],
                &function_facts,
                &cancellation
            )
            .unwrap(),
            TypeScriptMethodParameterOwner::Legacy
        ));
        let record = |id, kind, container, source: &SourceRef| {
            IrRecord::Entity(EntityRecord {
                id,
                repository: source.repository(),
                generation: source.generation(),
                kind,
                language: "typescript".to_owned(),
                tier: STRUCTURAL_TIER,
                canonical_name: "owner".to_owned(),
                display_name: "owner".to_owned(),
                qualified_name: "fixture::owner".to_owned(),
                container: Some(container),
                visibility: EntityVisibility::Unknown,
                flags: Vec::new(),
                provenance: FactId::from_bytes([8; 20]),
                evidence: direct_evidence(source.clone()),
            })
        };
        let original = vec![
            record(
                method_id,
                EntityKind::Method,
                ContainerRef::File(file),
                &method_source,
            ),
            record(
                parameter_id,
                EntityKind::Parameter,
                ContainerRef::Entity(method_id),
                &parameter_source,
            ),
            record(
                healthy_method_id,
                EntityKind::Method,
                ContainerRef::File(file),
                &healthy_method_source,
            ),
            record(
                healthy_parameter_id,
                EntityKind::Parameter,
                ContainerRef::Entity(healthy_method_id),
                &healthy_parameter_source,
            ),
        ];
        let broken = |records: &[IrRecord]| {
            typescript_method_parameter_materialized(
                records,
                TypeScriptOwnerSource {
                    symbol: parameter_id,
                    source: &parameter_source,
                },
                TypeScriptOwnerSource {
                    symbol: method_id,
                    source: &method_source,
                },
                &cancellation,
            )
            .unwrap()
        };
        let healthy = |records: &[IrRecord]| {
            typescript_method_parameter_materialized(
                records,
                TypeScriptOwnerSource {
                    symbol: healthy_parameter_id,
                    source: &healthy_parameter_source,
                },
                TypeScriptOwnerSource {
                    symbol: healthy_method_id,
                    source: &healthy_method_source,
                },
                &cancellation,
            )
            .unwrap()
        };
        assert!(broken(&original));
        assert!(healthy(&original));
        #[derive(Clone, Copy, Debug)]
        enum RecordFailure {
            MissingMethod,
            WrongMethodKind,
            WrongMethodFull,
            WrongParameterKind,
            WrongParameterContainer,
            DuplicateMethod,
        }
        for mode in [
            RecordFailure::MissingMethod,
            RecordFailure::WrongMethodKind,
            RecordFailure::WrongMethodFull,
            RecordFailure::WrongParameterKind,
            RecordFailure::WrongParameterContainer,
            RecordFailure::DuplicateMethod,
        ] {
            let mut records = original.clone();
            match mode {
                RecordFailure::MissingMethod => {
                    records.remove(0);
                }
                RecordFailure::DuplicateMethod => records.push(original[0].clone()),
                _ => {
                    if let IrRecord::Entity(method) = &mut records[0] {
                        match mode {
                            RecordFailure::WrongMethodKind => method.kind = EntityKind::Field,
                            RecordFailure::WrongMethodFull => {
                                method.evidence = direct_evidence(source(0, 79))
                            }
                            _ => {}
                        }
                    }
                    if let IrRecord::Entity(parameter) = &mut records[1] {
                        match mode {
                            RecordFailure::WrongParameterKind => {
                                parameter.kind = EntityKind::Variable
                            }
                            RecordFailure::WrongParameterContainer => {
                                parameter.container = Some(ContainerRef::Entity(healthy_method_id))
                            }
                            _ => {}
                        }
                    }
                }
            }
            assert!(
                !broken(&records),
                "{mode:?}: actual Method ownership is mandatory"
            );
            assert!(
                healthy(&records),
                "{mode:?}: the independent healthy chain survives"
            );
        }
    }
}
