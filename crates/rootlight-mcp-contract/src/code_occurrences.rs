//! Exact physical-field occurrence evidence, independent of name lookup.
//! Complete enumeration preserves every retained target and producer identity;
//! candidate uncertainty and language coverage remain separate public facts.

use crate::TrustClassification;
use crate::completeness::{CompletenessState, ContinuationAvailability, ResultCompleteness};
use crate::source_entity::EntityToolResponse;
use crate::vertical::{ContinuationCursor, RequiredNullable, ResponseBudget, UsageSummary};
use rootlight_ids::{ContentHash, FactId, FileId, GenerationId, RepositoryId, SymbolId};
use rootlight_ir::{AnalysisTier, CoverageStatus, SourceRef};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Initial exact-source retained occurrence contract.
pub const CODE_OCCURRENCES_VERSION: &str = "1.0";

/// Exact response revision for complete retained occurrence evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum CodeOccurrencesVersion {
    /// Occurrence query contract 1.0.
    #[serde(rename = "1.0")]
    V1_0,
}

/// Exact immutable field selection with a presence-aware closed role union.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CodeOccurrencesInput {
    /// Exact repository, generation, file, content hash and half-open byte geometry.
    pub source: SourceRef,
    /// Omitted selects every role; an empty union selects none after source validation.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 16))]
    pub roles: Option<Vec<OccurrenceRole>>,
    /// Existing response and duration controls, including explicit 16000 output tokens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget: Option<ResponseBudget>,
}

impl CodeOccurrencesInput {
    /// Rejects duplicate role labels; role spelling and SourceRef shape are closed typed inputs.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.roles.as_ref().is_none_or(|roles| {
            roles.len() <= 16 && roles.iter().copied().collect::<BTreeSet<_>>().len() == roles.len()
        })
    }
}

/// Closed normalized roles accepted by exact-source occurrence queries.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OccurrenceRole {
    /// Defining occurrence.
    Definition,
    /// Non-defining declaration.
    Declaration,
    /// General reference.
    Reference,
    /// Call site.
    CallSite,
    /// Type use.
    TypeUse,
    /// Import use.
    ImportUse,
    /// Write.
    Write,
    /// Read.
    Read,
    /// Inheritance use.
    InheritanceUse,
    /// Implementation use.
    ImplementationUse,
    /// Decorator or annotation use.
    DecoratorUse,
    /// Macro use.
    MacroUse,
    /// Route use.
    RouteUse,
    /// Test use.
    TestUse,
    /// Documentation evidence.
    Documentation,
    /// String-literal evidence.
    StringEvidence,
}

/// Unmodified retained target evidence; complete enumeration does not strengthen ambiguity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OccurrenceTarget {
    /// One retained resolved symbol.
    Resolved {
        /// Original retained symbol identity, without re-resolution.
        symbol: SymbolId,
    },
    /// Every materialized retained candidate with its original pre-bound count.
    Candidates {
        /// Every materialized candidate in its retained order.
        symbols: Vec<SymbolId>,
        /// Original pre-bound pool size, independent of the materialized vector.
        total_count: u64,
        /// Retained target coverage, independent of query enumeration completeness.
        completeness: CoverageStatus,
    },
    /// Original unresolved spelling hash.
    Unresolved {
        /// Original spelling digest when no target is retained.
        text_hash: ContentHash,
    },
}

/// A retained typed derivation parent identity, without graph expansion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "kind",
    content = "id",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum OccurrenceFactRef {
    /// File fact identity.
    File(FileId),
    /// Entity identity.
    Entity(SymbolId),
    /// Non-entity fact identity.
    Fact(FactId),
}

/// Original occurrence evidence, without reinterpretation or recursive expansion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OccurrenceEvidence {
    /// Direct retained source evidence, when present.
    pub source: Option<SourceRef>,
    /// Ordered typed retained parent identities.
    pub derivation: Vec<OccurrenceFactRef>,
}

/// One exact-source retained normalized occurrence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceOccurrence {
    /// Original occurrence fact identity.
    pub id: FactId,
    /// Owning repository.
    pub repository: RepositoryId,
    /// Owning immutable generation.
    pub generation: GenerationId,
    /// Physical file identity.
    pub file: FileId,
    /// Exact retained source, including any advisory line hint.
    pub source: SourceRef,
    /// Retained role.
    pub role: OccurrenceRole,
    /// Retained enclosing owner, when present.
    pub enclosing: Option<SymbolId>,
    /// Unmodified retained target variant.
    pub target: OccurrenceTarget,
    /// Original spelling hash.
    pub syntactic_text_hash: ContentHash,
    /// Producer-defined syntax label, treated as untrusted data.
    pub syntax_kind: String,
    /// Actual provenance fact identity in the response table.
    pub provenance: FactId,
    /// Original calibrated confidence, from zero through one thousand.
    pub confidence: u16,
    /// Direct source or typed parent evidence.
    pub evidence: OccurrenceEvidence,
}

/// Compact actual producer custody, keyed by the original provenance fact identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OccurrenceProducer {
    /// Original provenance identity.
    pub id: FactId,
    /// Owning repository.
    pub repository: RepositoryId,
    /// Owning immutable generation.
    pub generation: GenerationId,
    /// Closed producer-kind label.
    pub producer_kind: String,
    /// Retained source-free producer name.
    pub producer_name: String,
    /// Retained producer version.
    pub producer_version: String,
    /// Retained configuration identity.
    pub configuration_hash: ContentHash,
    /// Actual producing artifact identity.
    pub binary_digest: ContentHash,
    /// Retained optional frontend version.
    pub frontend_version: Option<String>,
    /// Retained language label.
    pub language: String,
    /// Original analysis tier.
    pub tier: AnalysisTier,
    /// Original interpretation context digest.
    pub build_context_digest: ContentHash,
    /// Original optional rule label.
    pub rule: Option<String>,
}

/// Producer-accounted read work, independent of the final public JSON envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceOccurrencesUsage {
    /// File, occurrence, producer and candidate entries inspected.
    pub rows: u64,
    /// Complete returned occurrence count.
    pub results: u64,
    /// Zero: no source text is returned or fetched.
    pub source_bytes: u64,
    /// Conservative read and response workspace accounting.
    pub memory_upper_bytes: u64,
    /// Exact serialized backend DTO bytes.
    pub json_bytes: u64,
    /// Conservative backend token accounting.
    pub estimated_tokens: u64,
    /// Measured backend execution time.
    pub elapsed_micros: u64,
}

/// Complete retained matching rows and their deduplicated actual producer custody.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CodeOccurrencesData {
    /// Authenticated exact physical field.
    pub source: SourceRef,
    /// Every retained matching occurrence; candidate vectors are indivisible.
    pub occurrences: Vec<SourceOccurrence>,
    /// Strictly ordered actual producers used by the returned occurrence records.
    pub provenance: Vec<OccurrenceProducer>,
    /// Backend inspection work, separate from the final public response accounting.
    pub read_usage: SourceOccurrencesUsage,
    /// Conservative backend and complete daemon wire-projection capacity.
    pub total_response_memory_bytes: u64,
}

/// Complete or checked domain error; public paging is not supported in this revision.
pub type CodeOccurrencesOutput =
    EntityToolResponse<CodeOccurrencesEnvelope, CodeOccurrencesVersion>;
/// Exact-source proof envelope without a generation-wide language-coverage claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CodeOccurrencesEnvelope {
    /// Exact tool contract revision.
    pub schema_version: CodeOccurrencesVersion,
    /// Repository owning the selected immutable field.
    pub repository: RepositoryId,
    /// Immutable generation owning all returned facts.
    pub generation: GenerationId,
    /// Always false on a successful complete-or-error response.
    pub truncated: bool,
    /// Always null: v1 does not expose public paging.
    pub next_cursor: RequiredNullable<ContinuationCursor>,
    /// Retained occurrence enumeration completeness, separate from target ambiguity.
    pub completeness: ResultCompleteness,
    /// Final public envelope accounting.
    pub usage: UsageSummary,
    /// Exact retained records and compact actual producer custody.
    pub data: CodeOccurrencesData,
    /// All repository-defined syntax and labels remain untrusted data.
    pub trust: TrustClassification,
}

impl CodeOccurrencesEnvelope {
    /// Checks atomic completion and exact SourceRef ownership at the public boundary.
    #[must_use]
    pub fn is_valid_for(&self, input: &CodeOccurrencesInput) -> bool {
        self.repository == input.source.repository()
            && self.generation == input.source.generation()
            && !self.truncated
            && self.next_cursor.0.is_none()
            && self.completeness.state == CompletenessState::Complete
            && self.completeness.limiting_resources.is_empty()
            && self.completeness.continuation == ContinuationAvailability::NotApplicable
            && self.completeness.guidance.is_empty()
            && self.usage.source_bytes == 0
            && self.usage.edges == 0
            && self.usage.rows == self.data.read_usage.rows
            && self.trust == TrustClassification::UntrustedRepositoryData
            && self.data.is_valid_for(input)
    }
}

/// Compares authoritative byte geometry while preserving presentation-only line hints.
#[must_use]
pub fn same_geometry(left: &SourceRef, right: &SourceRef) -> bool {
    left.repository() == right.repository()
        && left.generation() == right.generation()
        && left.span().file() == right.span().file()
        && left.content_hash() == right.content_hash()
        && left.span().start_byte() == right.span().start_byte()
        && left.span().end_byte() == right.span().end_byte()
}

impl CodeOccurrencesData {
    /// Checks exact request correlation, retained target invariants and compact producer closure.
    #[must_use]
    pub fn is_valid_for(&self, input: &CodeOccurrencesInput) -> bool {
        if !input.is_valid()
            || !same_geometry(&self.source, &input.source)
            || !self
                .occurrences
                .windows(2)
                .all(|pair| pair[0].id < pair[1].id)
            || !self
                .provenance
                .windows(2)
                .all(|pair| pair[0].id < pair[1].id)
            || self.read_usage.results != self.occurrences.len() as u64
            || self.read_usage.source_bytes != 0
            || self.read_usage.rows < self.read_usage.results
            || self.read_usage.rows == 0
            || self.read_usage.json_bytes == 0
            || self.read_usage.estimated_tokens != self.read_usage.json_bytes
            || self.read_usage.memory_upper_bytes == 0
            || self.total_response_memory_bytes < self.read_usage.memory_upper_bytes
        {
            return false;
        }
        let needed = self
            .occurrences
            .iter()
            .map(|row| row.provenance)
            .collect::<BTreeSet<_>>();
        let producers = self
            .provenance
            .iter()
            .map(|row| row.id)
            .collect::<BTreeSet<_>>();
        if needed != producers {
            return false;
        }
        self.occurrences.iter().all(|row| {
            same_geometry(&row.source, &input.source)
                && row.repository == input.source.repository()
                && row.generation == input.source.generation()
                && row.file == input.source.span().file()
                && row.confidence <= 1000
                && !row.syntax_kind.is_empty()
                && input
                    .roles
                    .as_ref()
                    .is_none_or(|roles| roles.contains(&row.role))
                && match &row.target {
                    OccurrenceTarget::Resolved { .. } | OccurrenceTarget::Unresolved { .. } => true,
                    OccurrenceTarget::Candidates {
                        symbols,
                        total_count,
                        completeness,
                    } => {
                        symbols.windows(2).all(|pair| pair[0] < pair[1])
                            && *total_count >= symbols.len() as u64
                            && (*completeness != CoverageStatus::Complete
                                || *total_count == symbols.len() as u64)
                    }
                }
                && row.evidence.source.as_ref().is_none_or(|source| {
                    source.repository() == input.source.repository()
                        && source.generation() == input.source.generation()
                })
        }) && self.provenance.iter().all(|row| {
            row.repository == input.source.repository()
                && row.generation == input.source.generation()
                && !row.producer_name.is_empty()
                && !row.producer_version.is_empty()
                && !row.language.is_empty()
                && matches!(
                    row.producer_kind.as_str(),
                    "parser"
                        | "compiler"
                        | "scip"
                        | "build_manifest"
                        | "git"
                        | "runtime_trace"
                        | "rule"
                        | "heuristic"
                        | "user_configuration"
                        | "derivation"
                )
        })
    }
}
