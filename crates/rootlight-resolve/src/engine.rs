//! Bounded name index, scope scoring, and ambiguity-preserving decisions.
//!
//! Exact bindings require a unique candidate at or above the documented strong
//! threshold; tied or weaker evidence remains an explicit candidate set.

mod markdown;
mod python_imports;

use std::{
    cmp::{Ordering, Reverse},
    collections::{BTreeMap, BTreeSet, BinaryHeap},
};

use rootlight_cancel::Cancellation;
use rootlight_ids::{ContentHash, FactId, FileId, SymbolId, content_hash};
use rootlight_ir::{
    AnalysisTier, Confidence, ContainerRef, CoverageStatus, EntityFlag, EntityKind, EntityRecord,
    ExtensionSupport, FileRecord, IrLimits, NormalizedIrDocument, OccurrenceRecord, OccurrenceRole,
    OccurrenceTarget, ProducerKind, ProvenanceRecord, validate_ir_document,
};

use crate::model::{
    CandidateExplanation, CompletenessAssumption, RESOLVER_PROVIDER_NAME,
    RESOLVER_PROVIDER_VERSION, RejectedCandidate, RejectionReason, ResolutionBatch,
    ResolutionDecision, ResolutionError, ResolutionExplanation, ResolutionLimits,
    ResolutionOutcome, ResolutionPenalty, ResolutionPolicy, ResolutionRule, ResolutionSignal,
    ResolutionWorkEstimate, UnresolvedReason,
};

const EXACT_BINDING_THRESHOLD: u16 = 900;
const NAME_AND_LANGUAGE_SCORE: u16 = 600;
const SAME_SCOPE_BONUS: u16 = 350;
const SAME_FILE_BONUS: u16 = 300;
const IMPORTABLE_BONUS: u16 = 300;
const ANCESTOR_SCOPE_BASE_BONUS: u16 = 340;
const ANCESTOR_SCOPE_STEP_PENALTY: u16 = 20;
const UNIQUE_SCOPED_CALL_BONUS: u16 = 400;
const CROSS_FILE_PENALTY: u16 = 100;
const REPOSITORY_SCOPE_PENALTY: u16 = 50;
pub(crate) const MAX_SCOPE_DEPTH: usize = 64;

/// Language-neutral semantic candidate resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionEngine {
    pub(crate) limits: ResolutionLimits,
    pub(crate) policy: ResolutionPolicy,
}

impl ResolutionEngine {
    /// Creates a resolver with checked limits.
    #[must_use]
    pub fn new(limits: ResolutionLimits) -> Self {
        Self::with_policy(limits, ResolutionPolicy::default())
    }

    /// Creates a resolver with checked limits and an explicit promotion policy.
    #[must_use]
    pub const fn with_policy(limits: ResolutionLimits, policy: ResolutionPolicy) -> Self {
        Self { limits, policy }
    }

    /// Resolves unresolved and candidate occurrences in one normalized document.
    ///
    /// Exact results require a unique candidate with strong structural evidence.
    /// Ties, weaker matches, and truncated sets remain explicit candidates.
    ///
    /// # Errors
    ///
    /// Returns [`ResolutionError::InvalidDocument`] for invalid normalized
    /// facts, [`ResolutionError::Cancelled`] at a cooperative checkpoint, or a
    /// bounded internal-contract error when a score or count cannot be represented.
    pub fn resolve(
        &self,
        document: &NormalizedIrDocument,
        cancellation: &Cancellation,
    ) -> Result<ResolutionBatch, ResolutionError> {
        self.resolve_with_budget(
            document,
            cancellation,
            ResolutionWorkBudget::new(self.limits.work_limit()),
        )
        .map(|(batch, _)| batch)
    }

    pub(crate) fn resolve_with_budget(
        &self,
        document: &NormalizedIrDocument,
        cancellation: &Cancellation,
        work: ResolutionWorkBudget,
    ) -> Result<(ResolutionBatch, ResolutionWorkBudget), ResolutionError> {
        self.resolve_with_budget_and_source_occurrences(
            document,
            cancellation,
            work,
            None,
            &BTreeSet::new(),
        )
    }

    pub(crate) fn resolve_with_budget_and_source_occurrences(
        &self,
        document: &NormalizedIrDocument,
        cancellation: &Cancellation,
        mut work: ResolutionWorkBudget,
        source_occurrences: Option<&crate::typescript::Preparation>,
        reserved: &BTreeSet<FactId>,
    ) -> Result<(ResolutionBatch, ResolutionWorkBudget), ResolutionError> {
        cancellation.check()?;
        validate_ir_document(document, &IrLimits::default(), &ExtensionSupport::default())
            .map_err(ResolutionError::InvalidDocument)?;

        let index = CandidateIndex::build_with_source_occurrences(
            &document.files,
            &document.entities,
            &document.provenance,
            &document.extensions,
            &document.coverage_records,
            (
                &document.occurrences,
                &document.relations,
                source_occurrences,
            ),
            cancellation,
        )?;
        work.consume_many(
            index
                .fsharp
                .preparation_work()
                .checked_add(index.typescript.preparation_work())
                .ok_or(ResolutionError::CountOverflow)?,
        )?;
        let mut memo = ResolutionMemo::new(&document.occurrences, &index, cancellation)?;
        let mut decisions = Vec::new();
        for occurrence in &document.occurrences {
            cancellation.check()?;
            if reserved.contains(&occurrence.id)
                || index
                    .occurrence_work(occurrence, ResolutionWorkMode::Report)?
                    .is_none()
            {
                continue;
            }
            decisions.push(memo.resolve(self, occurrence, &index, &mut work, cancellation)?);
        }
        decisions.sort_unstable_by_key(|decision| decision.occurrence);

        Ok((
            ResolutionBatch {
                repository: document.repository,
                generation: document.generation,
                decisions,
            },
            work,
        ))
    }

    /// Estimates the exact occurrence and same-name candidate inspections
    /// required by a complete resolution pass.
    ///
    /// # Errors
    ///
    /// Returns [`ResolutionError::InvalidDocument`] for invalid normalized
    /// facts, [`ResolutionError::Cancelled`] at a cooperative checkpoint, or
    /// [`ResolutionError::CountOverflow`] when the required work is not
    /// representable.
    pub fn estimate_work(
        &self,
        document: &NormalizedIrDocument,
        cancellation: &Cancellation,
    ) -> Result<ResolutionWorkEstimate, ResolutionError> {
        cancellation.check()?;
        validate_ir_document(document, &IrLimits::default(), &ExtensionSupport::default())
            .map_err(ResolutionError::InvalidDocument)?;

        let preparation = crate::typescript::Preparation::build(
            &document.extensions,
            &document.occurrences,
            cancellation,
        )?;
        let index = CandidateIndex::build_with_source_occurrences(
            &document.files,
            &document.entities,
            &document.provenance,
            &document.extensions,
            &document.coverage_records,
            (
                &document.occurrences,
                &document.relations,
                Some(&preparation),
            ),
            cancellation,
        )?;
        let mut memo = ResolutionMemo::new(&document.occurrences, &index, cancellation)?;
        let mut required = index
            .fsharp
            .preparation_work()
            .checked_add(index.typescript.preparation_work())
            .and_then(|work| work.checked_add(preparation.preparation_work().ok()?))
            .ok_or(ResolutionError::CountOverflow)?;
        let mut binding_sites = crate::typescript::BindingSites::default();
        for occurrence in &document.occurrences {
            cancellation.check()?;
            binding_sites.observe(occurrence);
            let site_work = index
                .occurrence_work(occurrence, ResolutionWorkMode::Report)?
                .unwrap_or(0);
            required = required
                .checked_add(memo.estimated_work(occurrence, &index, site_work))
                .ok_or(ResolutionError::CountOverflow)?;
        }
        let binding_sites = preparation.admit_bindings(binding_sites);
        required = required
            .checked_add(crate::typescript::selected_work(
                document,
                &preparation.extensions,
                binding_sites,
            )?)
            .ok_or(ResolutionError::CountOverflow)?;
        required = required
            .checked_add(crate::typescript::estimate_lookup_work(
                document,
                &preparation,
                binding_sites,
                cancellation,
            )?)
            .ok_or(ResolutionError::CountOverflow)?;
        Ok(ResolutionWorkEstimate {
            required,
            limit: self.limits.work_limit(),
        })
    }

    pub(crate) fn resolve_occurrence(
        &self,
        occurrence: &OccurrenceRecord,
        index: &CandidateIndex<'_>,
        work: &mut ResolutionWorkBudget,
        cancellation: &Cancellation,
    ) -> Result<ResolutionDecision, ResolutionError> {
        if let Some(call) = index.python_import_calls.get(&occurrence.id) {
            work.consume()?;
            return python_imports::decision(occurrence, call.target);
        }
        if let Some(target) = index.markdown.target(occurrence, index) {
            work.consume()?;
            return markdown::decision(occurrence, target);
        }
        if crate::typescript::native_import(occurrence, &index.files) {
            return crate::application::resolve_typescript_import(self, occurrence, index);
        }
        if crate::typescript::compiler_key_reference(occurrence, &index.files) {
            return Ok(index.typescript.resolve_key(occurrence));
        }
        if let Some(decision) = index.classic.resolve(occurrence) {
            return Ok(decision);
        }
        if let Some(decision) = index.perl.resolve(occurrence) {
            return Ok(decision);
        }
        if let Some(decision) = index.rust.resolve(occurrence) {
            return Ok(decision);
        }
        if let Some(decision) = index.cxx.resolve(occurrence) {
            return Ok(decision);
        }
        if let Some(decision) = index.fsharp.resolve(occurrence) {
            return Ok(decision);
        }
        if let Some(entry) = index
            .groovy
            .inherited_entry(occurrence)
            .or_else(|| index.groovy.static_import_entry(occurrence))
        {
            work.consume_many(entry.selection.work)?;
        }
        if let Some(decision) = index
            .groovy
            .resolve(occurrence, self.limits.candidate_limit())?
        {
            return Ok(decision);
        }
        let file_language = index
            .files
            .get(&occurrence.file)
            .map(|file| file.language.as_str())
            .ok_or(ResolutionError::InvalidScore)?;
        let language = if matches!(file_language, "markdown" | "html") {
            // Host provenance cannot label embedded native syntax. Missing
            // namespace evidence must not fall back to a host-language match.
            occurrence
                .syntax_kind
                .split_once('.')
                .map_or("", |(language, _)| language)
        } else {
            file_language
        };
        if language == "elm"
            && occurrence.syntax_kind == "elm.import"
            && occurrence.role == OccurrenceRole::ImportUse
        {
            return self.resolve_elm_import(occurrence, index, work, cancellation);
        }
        if language == "elm"
            && occurrence.syntax_kind == "elm.type.reference"
            && occurrence.role == OccurrenceRole::TypeUse
        {
            return self.resolve_elm_local_type(occurrence, index, work, cancellation);
        }
        let example =
            (file_language == "markdown").then(|| markdown_example(occurrence.enclosing, index));
        let matlab_primary_candidate =
            language == "matlab" && matlab_candidate_reference(occurrence);
        let rule = if matlab_primary_candidate {
            ResolutionRule::MatlabPrimaryFunctionCandidate
        } else if occurrence.role == OccurrenceRole::ImportUse {
            ResolutionRule::Import
        } else {
            ResolutionRule::LexicalScope
        };
        let bare_ecmascript_name = matches!(
            (language, occurrence.role, occurrence.syntax_kind.as_str()),
            (
                "typescript",
                OccurrenceRole::CallSite,
                "typescript.call.call"
            ) | (
                "javascript",
                OccurrenceRole::CallSite,
                "javascript.call.call"
            ) | (
                "typescript",
                OccurrenceRole::Reference,
                "typescript.identifier.reference"
            ) | (
                "javascript",
                OccurrenceRole::Reference,
                "javascript.identifier.reference"
            )
        );
        let bare_python_name = language == "python"
            && matches!(
                (occurrence.role, occurrence.syntax_kind.as_str()),
                (OccurrenceRole::CallSite, "python.call.call")
                    | (OccurrenceRole::Reference, "python.identifier.reference")
            );
        let lexical_candidates = javascript_lexical_scope(occurrence, index)
            .map(|scope| index.javascript_lexical_candidates(occurrence, scope));
        let same_spelling = if let Some((candidates, scope_work)) = &lexical_candidates {
            work.consume_many(*scope_work)?;
            candidates.as_slice()
        } else {
            index
                .by_name_hash
                .get(&occurrence.syntactic_text_hash)
                .map(|bucket| bucket.entries.as_slice())
                .unwrap_or_default()
        };
        let mut candidates = BinaryHeap::with_capacity(self.limits.candidate_limit());
        let mut rejected = Vec::new();
        let mut candidate_total = 0_u64;
        let mut rejected_total = 0_u64;
        let mut kind_rejection_total = 0_u64;
        let mut best_score = None;
        let mut best_score_count = 0_u64;

        for indexed in same_spelling {
            cancellation.check()?;
            work.consume()?;
            let entity = indexed.entity;
            if matlab_primary_candidate && !matlab_primary_function(occurrence, entity, index) {
                continue;
            }
            let parameter_call = language == "r"
                && entity.kind == EntityKind::Parameter
                && occurrence.role == OccurrenceRole::CallSite
                && occurrence.syntax_kind == "r.call.call";
            let rejection = if entity.language != language {
                Some(RejectionReason::LanguageMismatch)
            } else if (matches!(entity.language.as_str(), "typescript" | "javascript")
                && matches!(
                    entity.kind,
                    EntityKind::MarkupElement | EntityKind::MarkupAttribute
                ))
                || (!parameter_call && !kind_supports_role(entity.kind, occurrence.role))
            {
                Some(RejectionReason::TargetKindMismatch)
            } else if bare_ecmascript_name
                && language == "typescript"
                && entity_source_file(entity) != Some(occurrence.file)
            {
                // A cross-file value requires an import or a configured ambient
                // binding. A coincident spelling supplies neither.
                Some(RejectionReason::MissingLexicalEvidence)
            } else if bare_ecmascript_name && entity.kind == EntityKind::Method {
                // A method property name cannot establish a receiverless lexical binding.
                Some(RejectionReason::MissingLexicalEvidence)
            } else if bare_python_name
                && (entity.kind == EntityKind::Method
                    || entity_source_file(entity) != Some(occurrence.file))
            {
                // A bare Python name needs a written import or a lexical binding.
                Some(RejectionReason::MissingLexicalEvidence)
            } else if language == "python" && entity.kind == EntityKind::Field {
                // An instance field requires a receiver proof before name scoring.
                Some(RejectionReason::MissingLexicalEvidence)
            } else if matches!(entity.language.as_str(), "csharp" | "cpp")
                && entity.kind == EntityKind::Parameter
            {
                // Structural formals cannot donate a spelling candidate. Their
                // current native owner proof has already resolved exact uses.
                Some(RejectionReason::MissingLexicalEvidence)
            } else if entity.language == "typescript" && entity.kind == EntityKind::TypeParameter {
                // Native generic scopes, including anonymous type signatures,
                // must establish these bindings before language-neutral scoring.
                Some(RejectionReason::MissingLexicalEvidence)
            } else if index
                .typescript_class_expression_symbols
                .contains(&entity.id)
            {
                // A semantic container cannot prove an internal expression name is visible.
                Some(RejectionReason::MissingLexicalEvidence)
            } else if index
                .typescript_type_alias_field_symbols
                .contains(&entity.id)
            {
                // Written type-only fields do not establish a bare lexical binding.
                Some(RejectionReason::MissingLexicalEvidence)
            } else if index
                .typescript_computed_method_symbols
                .contains(&entity.id)
            {
                // A source-owned computed Method does not name an evaluated property.
                Some(RejectionReason::MissingLexicalEvidence)
            } else if index
                .typescript_local_type_alias_symbols
                .contains(&entity.id)
            {
                // A local type name requires the producer's native lexical proof.
                Some(RejectionReason::MissingLexicalEvidence)
            } else if entity.language == "rust"
                && (entity.kind == EntityKind::Parameter
                    || index.rust_lexical_symbols.contains(&entity.id))
            {
                // Source order, pattern namespaces and capture barriers are
                // producer-owned; a same-file score cannot prove visibility.
                Some(RejectionReason::MissingLexicalEvidence)
            } else if index.python_local_symbols.contains(&entity.id) {
                // Written local identity cannot donate a cross-scope name candidate.
                Some(RejectionReason::MissingLexicalEvidence)
            } else if example.is_some_and(|example| {
                example.is_none()
                    || entity_source_file(entity) != Some(occurrence.file)
                    || markdown_example(Some(entity.id), index) != example
            }) || parameter_outside_r_scope(occurrence, entity, index)
            {
                Some(RejectionReason::OutsideLexicalScope)
            } else {
                None
            };
            if let Some(reason) = rejection {
                if reason == RejectionReason::TargetKindMismatch {
                    kind_rejection_total = kind_rejection_total
                        .checked_add(1)
                        .ok_or(ResolutionError::CountOverflow)?;
                }
                rejected_total = rejected_total
                    .checked_add(1)
                    .ok_or(ResolutionError::CountOverflow)?;
                if rejected.len() < self.limits.candidate_limit() {
                    rejected.push(RejectedCandidate {
                        symbol: entity.id,
                        reason,
                    });
                }
                continue;
            }
            candidate_total = candidate_total
                .checked_add(1)
                .ok_or(ResolutionError::CountOverflow)?;
            let mut candidate = score_candidate(occurrence, entity, indexed.name_match, index)?;
            if matlab_primary_candidate {
                // Runtime variables and path order can override an indexed .m file.
                candidate.score = confidence(candidate.score.get().min(399))?;
                candidate
                    .penalties
                    .push(ResolutionPenalty::UnverifiedMatlabSearchPath);
            }
            if parameter_call {
                // A formal binding is not proof of the function value supplied at runtime.
                candidate.score = confidence(candidate.score.get().min(899))?;
                candidate
                    .penalties
                    .push(ResolutionPenalty::IndirectCallableBinding);
            }
            if occurrence.role == OccurrenceRole::CallSite
                && !self.policy.allows_exact_call(language)
            {
                candidate.score = confidence(candidate.score.get().min(899))?;
                candidate
                    .penalties
                    .push(ResolutionPenalty::DynamicCallUncalibrated);
            }
            match best_score {
                None => {
                    best_score = Some(candidate.score);
                    best_score_count = 1;
                }
                Some(score) => match candidate.score.cmp(&score) {
                    Ordering::Greater => {
                        best_score = Some(candidate.score);
                        best_score_count = 1;
                    }
                    Ordering::Equal => {
                        best_score_count = best_score_count
                            .checked_add(1)
                            .ok_or(ResolutionError::CountOverflow)?;
                    }
                    Ordering::Less => {}
                },
            }
            let ranked = RankedCandidate {
                explanation: candidate,
                lexical_order: (rule == ResolutionRule::LexicalScope)
                    .then(|| LexicalCandidateOrder::new(entity, index)),
            };
            if candidates.len() < self.limits.candidate_limit() {
                candidates.push(ranked);
            } else if candidates.peek().is_some_and(|worst| ranked < *worst) {
                candidates.pop();
                candidates.push(ranked);
            }
        }

        let mut candidates = candidates
            .into_iter()
            .map(|candidate| candidate.explanation)
            .collect::<Vec<_>>();
        candidates.sort_unstable_by(candidate_order);

        if candidate_total == 1 && is_scoped_call_syntax(&occurrence.syntax_kind) {
            let candidate = candidates
                .first_mut()
                .ok_or(ResolutionError::InvalidScore)?;
            let entity = index
                .entities
                .get(&candidate.symbol)
                .copied()
                .ok_or(ResolutionError::InvalidScore)?;
            let occurrence_tier = index
                .provenance
                .get(&occurrence.provenance)
                .map(|provenance| provenance.tier)
                .ok_or(ResolutionError::InvalidScore)?;
            let tier_ceiling =
                confidence_ceiling(occurrence_tier).min(confidence_ceiling(entity.tier));
            candidate.score = if candidate
                .positive_signals
                .contains(&ResolutionSignal::QualifiedNameHash)
                && is_static_erlang_call_binding(occurrence, entity, index)
            {
                // Exact atom/module/arity and source ownership prove this binding;
                // the native frontend's broader Tier D completeness is unchanged.
                confidence(EXACT_BINDING_THRESHOLD)?
            } else {
                confidence(
                    candidate
                        .score
                        .get()
                        .saturating_add(UNIQUE_SCOPED_CALL_BONUS)
                        .min(tier_ceiling),
                )?
            };
            candidate
                .positive_signals
                .push(ResolutionSignal::UniqueScopedCallCandidate);
            best_score = Some(candidate.score);
        }

        candidates.sort_unstable_by(candidate_order);
        rejected.sort_unstable_by_key(|candidate| candidate.symbol);

        let top_is_unique = best_score_count == 1
            && candidates
                .first()
                .is_some_and(|candidate| Some(candidate.score) == best_score);
        let exact = candidates
            .first()
            .filter(|candidate| top_is_unique && candidate.score.get() >= EXACT_BINDING_THRESHOLD)
            .map(|candidate| (candidate.symbol, candidate.score));
        let materialized_count = candidates.len();

        let outcome = if let Some((symbol, confidence)) = exact {
            ResolutionOutcome::Resolved { symbol, confidence }
        } else if let Some(top) = candidates.first() {
            ResolutionOutcome::Candidates {
                symbols: candidates
                    .iter()
                    .map(|candidate| candidate.symbol)
                    .collect(),
                total_count: candidate_total,
                completeness: if candidate_total
                    > u64::try_from(materialized_count)
                        .map_err(|_| ResolutionError::CountOverflow)?
                {
                    CoverageStatus::Bounded
                } else {
                    CoverageStatus::Complete
                },
                confidence: top.score,
            }
        } else {
            ResolutionOutcome::Unresolved {
                reason: unresolved_reason(occurrence.role, kind_rejection_total),
                confidence: confidence(0)?,
            }
        };
        let explanation = ResolutionExplanation {
            rule,
            provider_name: RESOLVER_PROVIDER_NAME,
            provider_version: RESOLVER_PROVIDER_VERSION,
            candidates,
            rejected_candidates: rejected,
            rejected_total,
            completeness_assumptions: vec![
                CompletenessAssumption::ValidatedNormalizedDocument,
                CompletenessAssumption::SingleGeneration,
                CompletenessAssumption::CanonicalNameHash,
                CompletenessAssumption::NoRepositoryExecution,
            ],
        };

        Ok(ResolutionDecision {
            occurrence: occurrence.id,
            outcome,
            explanation,
        })
    }

    fn resolve_elm_import(
        &self,
        occurrence: &OccurrenceRecord,
        index: &CandidateIndex<'_>,
        work: &mut ResolutionWorkBudget,
        cancellation: &Cancellation,
    ) -> Result<ResolutionDecision, ResolutionError> {
        let source_length = occurrence
            .source
            .span()
            .end_byte()
            .checked_sub(occurrence.source.span().start_byte())
            .ok_or(ResolutionError::InvalidScore)?;
        let mut candidates = Vec::new();
        let mut candidate_total = 0_u64;
        for indexed in index
            .by_name_hash
            .get(&occurrence.syntactic_text_hash)
            .map(|bucket| &bucket.entries)
            .into_iter()
            .flatten()
        {
            cancellation.check()?;
            work.consume()?;
            let entity = indexed.entity;
            let Some(target_file) = entity_source_file(entity) else {
                continue;
            };
            if indexed.name_match != NameMatch::Canonical
                || entity.language != "elm"
                || entity.kind != EntityKind::Module
                || entity.flags.contains(&EntityFlag::Synthetic)
                || entity.container != Some(ContainerRef::File(target_file))
                || target_file == occurrence.file
                || index
                    .files
                    .get(&target_file)
                    .map(|file| file.language.as_str())
                    != Some("elm")
                || u64::try_from(entity.canonical_name.len())
                    .map_err(|_| ResolutionError::CountOverflow)?
                    != source_length
            {
                continue;
            }
            candidate_total = candidate_total
                .checked_add(1)
                .ok_or(ResolutionError::CountOverflow)?;
            if candidates.len() < self.limits.candidate_limit() {
                candidates.push(CandidateExplanation {
                    symbol: entity.id,
                    score: confidence(950)?,
                    positive_signals: vec![
                        ResolutionSignal::SourceDeclaredModule,
                        ResolutionSignal::CanonicalNameHash,
                        ResolutionSignal::SameLanguage,
                        ResolutionSignal::CompatibleKind,
                    ],
                    penalties: Vec::new(),
                });
            }
        }
        let outcome = if candidate_total == 1 {
            ResolutionOutcome::Resolved {
                symbol: candidates
                    .first()
                    .ok_or(ResolutionError::InvalidScore)?
                    .symbol,
                confidence: confidence(950)?,
            }
        } else if candidate_total > 1 {
            ResolutionOutcome::Candidates {
                symbols: candidates
                    .iter()
                    .map(|candidate| candidate.symbol)
                    .collect(),
                total_count: candidate_total,
                completeness: if u64::try_from(candidates.len())
                    .map_err(|_| ResolutionError::CountOverflow)?
                    == candidate_total
                {
                    CoverageStatus::Complete
                } else {
                    CoverageStatus::Bounded
                },
                confidence: confidence(950)?,
            }
        } else {
            ResolutionOutcome::Unresolved {
                reason: UnresolvedReason::MissingDependency,
                confidence: confidence(0)?,
            }
        };
        Ok(ResolutionDecision {
            occurrence: occurrence.id,
            outcome,
            explanation: ResolutionExplanation {
                rule: ResolutionRule::ElmModuleImport,
                provider_name: RESOLVER_PROVIDER_NAME,
                provider_version: RESOLVER_PROVIDER_VERSION,
                candidates,
                rejected_candidates: Vec::new(),
                rejected_total: 0,
                completeness_assumptions: vec![
                    CompletenessAssumption::ValidatedNormalizedDocument,
                    CompletenessAssumption::SingleGeneration,
                    CompletenessAssumption::CanonicalNameHash,
                    CompletenessAssumption::NoRepositoryExecution,
                ],
            },
        })
    }

    fn resolve_elm_local_type(
        &self,
        occurrence: &OccurrenceRecord,
        index: &CandidateIndex<'_>,
        work: &mut ResolutionWorkBudget,
        cancellation: &Cancellation,
    ) -> Result<ResolutionDecision, ResolutionError> {
        let source_length = occurrence
            .source
            .span()
            .end_byte()
            .checked_sub(occurrence.source.span().start_byte())
            .ok_or(ResolutionError::InvalidScore)?;
        let mut candidates = Vec::new();
        let mut candidate_total = 0_u64;
        for indexed in index
            .by_name_hash
            .get(&occurrence.syntactic_text_hash)
            .map(|bucket| &bucket.entries)
            .into_iter()
            .flatten()
        {
            cancellation.check()?;
            work.consume()?;
            let entity = indexed.entity;
            if indexed.name_match != NameMatch::Canonical
                || entity.language != "elm"
                || !matches!(entity.kind, EntityKind::Enum | EntityKind::TypeAlias)
                || entity.flags.contains(&EntityFlag::Synthetic)
                || entity_source_file(entity) != Some(occurrence.file)
                || !elm_local_type_owner(entity, occurrence, index)
                || u64::try_from(entity.canonical_name.len())
                    .map_err(|_| ResolutionError::CountOverflow)?
                    != source_length
            {
                continue;
            }
            candidate_total = candidate_total
                .checked_add(1)
                .ok_or(ResolutionError::CountOverflow)?;
            if candidates.len() < self.limits.candidate_limit() {
                candidates.push(CandidateExplanation {
                    symbol: entity.id,
                    score: confidence(950)?,
                    positive_signals: vec![
                        ResolutionSignal::CanonicalNameHash,
                        ResolutionSignal::SameLanguage,
                        ResolutionSignal::SameFile,
                        ResolutionSignal::CompatibleKind,
                    ],
                    penalties: Vec::new(),
                });
            }
        }
        let outcome = if candidate_total == 1 {
            ResolutionOutcome::Resolved {
                symbol: candidates
                    .first()
                    .ok_or(ResolutionError::InvalidScore)?
                    .symbol,
                confidence: confidence(950)?,
            }
        } else if candidate_total > 1 {
            ResolutionOutcome::Candidates {
                symbols: candidates
                    .iter()
                    .map(|candidate| candidate.symbol)
                    .collect(),
                total_count: candidate_total,
                completeness: if u64::try_from(candidates.len())
                    .map_err(|_| ResolutionError::CountOverflow)?
                    == candidate_total
                {
                    CoverageStatus::Complete
                } else {
                    CoverageStatus::Bounded
                },
                confidence: confidence(950)?,
            }
        } else {
            ResolutionOutcome::Unresolved {
                reason: UnresolvedReason::NoCandidate,
                confidence: confidence(0)?,
            }
        };
        Ok(ResolutionDecision {
            occurrence: occurrence.id,
            outcome,
            explanation: ResolutionExplanation {
                rule: ResolutionRule::ElmLocalType,
                provider_name: RESOLVER_PROVIDER_NAME,
                provider_version: RESOLVER_PROVIDER_VERSION,
                candidates,
                rejected_candidates: Vec::new(),
                rejected_total: 0,
                completeness_assumptions: vec![
                    CompletenessAssumption::ValidatedNormalizedDocument,
                    CompletenessAssumption::SingleGeneration,
                    CompletenessAssumption::CanonicalNameHash,
                    CompletenessAssumption::NoRepositoryExecution,
                ],
            },
        })
    }
}

fn candidate_order(left: &CandidateExplanation, right: &CandidateExplanation) -> Ordering {
    right
        .score
        .cmp(&left.score)
        .then_with(|| left.symbol.cmp(&right.symbol))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CandidateLocation<'a> {
    Source {
        path: &'a str,
        locator: Option<(&'static str, &'a [String])>,
        start: u64,
        end: u64,
    },
    SourceLess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct LexicalCandidateOrder<'a> {
    location: CandidateLocation<'a>,
    kind: EntityKind,
    canonical_name: &'a str,
    qualified_name: &'a str,
    display_name: &'a str,
    tier_ceiling: Reverse<u16>,
}

impl<'a> LexicalCandidateOrder<'a> {
    fn new(entity: &'a EntityRecord, index: &CandidateIndex<'a>) -> Self {
        let location = entity
            .evidence
            .source
            .as_ref()
            .map(rootlight_ir::SourceRef::span)
            .and_then(|span| {
                let file = index.files.get(&span.file()).copied()?;
                Some(CandidateLocation::Source {
                    path: &file.path,
                    // Escaped display paths can coincide for distinct raw paths.
                    locator: file
                        .path_locator
                        .as_ref()
                        .map(|path| (path.encoding().as_str(), path.components())),
                    start: span.start_byte(),
                    end: span.end_byte(),
                })
            })
            .unwrap_or(CandidateLocation::SourceLess);
        Self {
            location,
            kind: entity.kind,
            canonical_name: &entity.canonical_name,
            qualified_name: &entity.qualified_name,
            display_name: &entity.display_name,
            tier_ceiling: Reverse(confidence_ceiling(entity.tier)),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct RankedCandidate<'a> {
    explanation: CandidateExplanation,
    lexical_order: Option<LexicalCandidateOrder<'a>>,
}

impl Ord for RankedCandidate<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .explanation
            .score
            .cmp(&self.explanation.score)
            // Repository-scoped IDs can select different declarations at a tied cutoff.
            .then_with(|| self.lexical_order.cmp(&other.lexical_order))
            .then_with(|| self.explanation.symbol.cmp(&other.explanation.symbol))
    }
}

impl PartialOrd for RankedCandidate<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ResolutionContextKey {
    file: FileId,
    enclosing: Option<SymbolId>,
    spelling: ContentHash,
    provenance: FactId,
    role: OccurrenceRole,
    syntax_kind: usize,
}

impl ResolutionContextKey {
    fn for_occurrence(occurrence: &OccurrenceRecord, index: &CandidateIndex<'_>) -> Option<Self> {
        if !Self::reusable(occurrence, index) {
            return None;
        }
        let syntax_kind = *index.syntax_kinds.get(occurrence.syntax_kind.as_str())?;
        let enclosing = if index
            .files
            .get(&occurrence.file)
            .is_some_and(|file| file.language == "typescript")
            && index
                .by_name_hash
                .get(&occurrence.syntactic_text_hash)?
                .rejects_all_typescript(occurrence.role)
        {
            // Every candidate is rejected before scope scoring, so enclosing
            // cannot distinguish these otherwise identical decisions.
            None
        } else {
            occurrence.enclosing
        };
        Some(Self {
            file: occurrence.file,
            enclosing,
            spelling: occurrence.syntactic_text_hash,
            provenance: occurrence.provenance,
            role: occurrence.role,
            syntax_kind,
        })
    }

    fn reusable(occurrence: &OccurrenceRecord, index: &CandidateIndex<'_>) -> bool {
        if matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
            || !resolvable_occurrence(occurrence)
            || index.project_type_query_overloads(occurrence)
            || index.configured_type_candidates(occurrence)
            || !index
                .by_name_hash
                .contains_key(&occurrence.syntactic_text_hash)
            || javascript_lexical_scope(occurrence, index).is_some()
            || crate::typescript::native_import(occurrence, &index.files)
            || crate::typescript::compiler_key_reference(occurrence, &index.files)
            || index.classic.proof(occurrence).is_some()
            || index.perl.eligible(occurrence)
            || index.rust.eligible(occurrence)
            || index.cxx.proof(occurrence).is_some()
            || index.fsharp.eligible(occurrence)
            || index.groovy.proof(occurrence).is_some()
            || index.groovy.inherited_entry(occurrence).is_some()
            || index.groovy.static_import_entry(occurrence).is_some()
        {
            return false;
        }
        let Some(file) = index.files.get(&occurrence.file) else {
            return false;
        };
        let language = if matches!(file.language.as_str(), "markdown" | "html") {
            occurrence
                .syntax_kind
                .split_once('.')
                .map_or("", |(language, _)| language)
        } else {
            file.language.as_str()
        };
        // Native routes may inspect source length or occurrence-owned evidence.
        // Only ordinary scoring is independent of the omitted source span and ID.
        !((language == "elm"
            && ((occurrence.syntax_kind == "elm.import"
                && occurrence.role == OccurrenceRole::ImportUse)
                || (occurrence.syntax_kind == "elm.type.reference"
                    && occurrence.role == OccurrenceRole::TypeUse)))
            || (language == "matlab" && matlab_candidate_reference(occurrence))
            || (language == "erlang" && occurrence.syntax_kind == "erlang.function.scoped_call"))
    }
}

pub(crate) struct ResolutionMemo {
    repeated: BTreeSet<ResolutionContextKey>,
    estimated: BTreeSet<ResolutionContextKey>,
    decisions: BTreeMap<ResolutionContextKey, ResolutionDecision>,
}

impl ResolutionMemo {
    pub(crate) fn new(
        occurrences: &[OccurrenceRecord],
        index: &CandidateIndex<'_>,
        cancellation: &Cancellation,
    ) -> Result<Self, ResolutionError> {
        let mut seen = BTreeSet::new();
        let mut repeated = BTreeSet::new();
        for occurrence in occurrences {
            cancellation.check()?;
            if let Some(key) = ResolutionContextKey::for_occurrence(occurrence, index)
                && !seen.insert(key)
            {
                repeated.insert(key);
            }
        }
        Ok(Self {
            repeated,
            estimated: BTreeSet::new(),
            decisions: BTreeMap::new(),
        })
    }

    pub(crate) fn estimated_work(
        &mut self,
        occurrence: &OccurrenceRecord,
        index: &CandidateIndex<'_>,
        site_work: usize,
    ) -> usize {
        if site_work > 0
            && let Some(key) = ResolutionContextKey::for_occurrence(occurrence, index)
            && self.repeated.contains(&key)
            && !self.estimated.insert(key)
        {
            return 1;
        }
        site_work
    }

    pub(crate) fn repeated_key(
        &self,
        occurrence: &OccurrenceRecord,
        index: &CandidateIndex<'_>,
    ) -> Option<ResolutionContextKey> {
        let key = ResolutionContextKey::for_occurrence(occurrence, index)?;
        self.repeated.contains(&key).then_some(key)
    }

    pub(crate) fn resolve(
        &mut self,
        engine: &ResolutionEngine,
        occurrence: &OccurrenceRecord,
        index: &CandidateIndex<'_>,
        work: &mut ResolutionWorkBudget,
        cancellation: &Cancellation,
    ) -> Result<ResolutionDecision, ResolutionError> {
        if index.python_import_calls.contains_key(&occurrence.id) {
            return engine.resolve_occurrence(occurrence, index, work, cancellation);
        }
        work.consume()?;
        if let Some(key) = ResolutionContextKey::for_occurrence(occurrence, index)
            && self.repeated.contains(&key)
        {
            if let Some(decision) = self.decisions.get(&key) {
                let mut decision = decision.clone();
                decision.occurrence = occurrence.id;
                return Ok(decision);
            }
            // Scoring depends on this context, not the source span or fact ID.
            let decision = engine.resolve_occurrence(occurrence, index, work, cancellation)?;
            self.decisions.insert(key, decision.clone());
            return Ok(decision);
        }
        engine.resolve_occurrence(occurrence, index, work, cancellation)
    }
}

pub(crate) enum ResolutionWorkMode {
    Report,
    Document,
}

pub(crate) struct ResolutionWorkBudget {
    remaining: usize,
    maximum: usize,
    refused_minimum: Option<usize>,
}

impl ResolutionWorkBudget {
    pub(crate) const fn new(maximum: usize) -> Self {
        Self {
            remaining: maximum,
            maximum,
            refused_minimum: None,
        }
    }

    pub(crate) fn consume(&mut self) -> Result<(), ResolutionError> {
        self.consume_many(1)
    }

    pub(crate) fn consume_many(&mut self, amount: usize) -> Result<(), ResolutionError> {
        let Some(remaining) = self.remaining.checked_sub(amount) else {
            self.refused_minimum = Some(self.consumed().saturating_add(amount));
            return Err(ResolutionError::WorkLimit {
                maximum: self.maximum,
            });
        };
        self.remaining = remaining;
        Ok(())
    }

    pub(crate) fn take_refused_minimum(&mut self) -> Option<usize> {
        self.refused_minimum.take()
    }

    pub(crate) const fn consumed(&self) -> usize {
        self.maximum - self.remaining
    }

    pub(crate) const fn remaining(&self) -> usize {
        self.remaining
    }
}

#[test]
fn refused_bulk_work_reports_its_lower_bound_without_a_partial_debit() {
    let mut work = ResolutionWorkBudget::new(20);
    work.consume_many(12).unwrap();
    assert!(matches!(
        work.consume_many(15),
        Err(ResolutionError::WorkLimit { maximum: 20 })
    ));
    assert_eq!(work.consumed(), 12);
    assert_eq!(work.take_refused_minimum(), Some(27));
    assert_eq!(work.take_refused_minimum(), None);
    work.consume_many(8).unwrap();
    assert_eq!(work.remaining(), 0);
}

impl Default for ResolutionEngine {
    fn default() -> Self {
        Self::new(ResolutionLimits::default())
    }
}

pub(crate) struct CandidateIndex<'a> {
    markdown: markdown::Documents<'a>,
    python_import_calls: BTreeMap<FactId, python_imports::RecoveredCall>,
    pub(crate) classic: crate::classic::ClassicIndex<'a>,
    pub(crate) groovy: crate::groovy::GroovyIndex<'a>,
    pub(crate) perl: crate::perl::PerlIndex<'a>,
    pub(crate) rust: crate::rust::RustIndex<'a>,
    pub(crate) cxx: crate::cxx::CxxIndex,
    pub(crate) typescript: crate::typescript::TypeScriptIndex<'a>,
    pub(crate) cxx_definitions: Vec<usize>,
    pub(crate) cxx_calls: Vec<usize>,
    pub(crate) fsharp: crate::fsharp::FSharpIndex<'a>,
    by_name_hash: BTreeMap<ContentHash, CandidateBucket<'a>>,
    javascript_by_scope: BTreeMap<(ContentHash, FileId, ContainerRef), Vec<IndexedCandidate<'a>>>,
    pub(crate) entities: BTreeMap<SymbolId, &'a EntityRecord>,
    pub(crate) files: BTreeMap<FileId, &'a FileRecord>,
    pub(crate) provenance: BTreeMap<FactId, &'a ProvenanceRecord>,
    rust_lexical_symbols: BTreeSet<SymbolId>,
    python_local_symbols: BTreeSet<SymbolId>,
    typescript_class_expression_symbols: BTreeSet<SymbolId>,
    typescript_type_alias_field_symbols: BTreeSet<SymbolId>,
    typescript_computed_method_symbols: BTreeSet<SymbolId>,
    typescript_local_type_alias_symbols: BTreeSet<SymbolId>,
    syntax_kinds: BTreeMap<String, usize>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NameMatch {
    Canonical,
    Display,
    Qualified,
}

#[derive(Clone, Copy)]
struct IndexedCandidate<'a> {
    entity: &'a EntityRecord,
    name_match: NameMatch,
}

#[derive(Default)]
struct CandidateBucket<'a> {
    entries: Vec<IndexedCandidate<'a>>,
    typescript_possible_roles: u8,
}

impl CandidateBucket<'_> {
    fn rejects_all_typescript(&self, role: OccurrenceRole) -> bool {
        typescript_memo_role(role).is_some_and(|role| self.typescript_possible_roles & role == 0)
    }
}

fn typescript_memo_role(role: OccurrenceRole) -> Option<u8> {
    match role {
        OccurrenceRole::CallSite => Some(1),
        OccurrenceRole::TypeUse
        | OccurrenceRole::InheritanceUse
        | OccurrenceRole::ImplementationUse => Some(2),
        OccurrenceRole::ImportUse => Some(4),
        _ => None,
    }
}

impl<'a> CandidateIndex<'a> {
    pub(crate) fn build(
        file_records: &'a [FileRecord],
        entity_records: &'a [EntityRecord],
        provenance_records: &'a [ProvenanceRecord],
        extension_records: &'a [rootlight_ir::ExtensionEnvelope],
        coverage_records: &'a [rootlight_ir::CoverageRecord],
        source_records: (&[OccurrenceRecord], &[rootlight_ir::RelationRecord]),
        cancellation: &Cancellation,
    ) -> Result<Self, ResolutionError> {
        Self::build_with_source_occurrences(
            file_records,
            entity_records,
            provenance_records,
            extension_records,
            coverage_records,
            (source_records.0, source_records.1, None),
            cancellation,
        )
    }

    pub(crate) fn build_with_source_occurrences(
        file_records: &'a [FileRecord],
        entity_records: &'a [EntityRecord],
        provenance_records: &'a [ProvenanceRecord],
        extension_records: &'a [rootlight_ir::ExtensionEnvelope],
        coverage_records: &'a [rootlight_ir::CoverageRecord],
        source_frame: (
            &[OccurrenceRecord],
            &[rootlight_ir::RelationRecord],
            Option<&crate::typescript::Preparation>,
        ),
        cancellation: &Cancellation,
    ) -> Result<Self, ResolutionError> {
        let (occurrence_records, relation_records, source_occurrences) = source_frame;
        if let Some(source) = source_occurrences {
            source.extensions.check_frame(extension_records)?;
            if let Some(occurrences) = &source.occurrences {
                occurrences.check_frame(occurrence_records)?;
            }
        }
        let mut by_name_hash = BTreeMap::<ContentHash, CandidateBucket<'_>>::new();
        let mut javascript_by_scope = BTreeMap::new();
        let mut markdown = markdown::Documents::default();
        let mut entities = BTreeMap::new();
        let mut files = BTreeMap::new();
        let mut provenance = BTreeMap::new();
        for file in file_records {
            cancellation.check()?;
            files.insert(file.id, file);
        }
        for record in provenance_records {
            cancellation.check()?;
            provenance.insert(record.id, record);
        }
        for entity in entity_records {
            cancellation.check()?;
            entities.insert(entity.id, entity);
            if entity.language == "markdown" && entity.kind == EntityKind::Module {
                markdown.index(entity, &files, &provenance);
            }
            if entity.kind == EntityKind::ExternalSymbol
                && entity.language == "typescript"
                && entity.evidence.source.is_none()
                && provenance.get(&entity.provenance).is_some_and(|record| {
                    record.producer_kind == ProducerKind::Rule
                        && record.rule.as_deref()
                            == Some(crate::typescript::package_globals::DECLARATION_RULE)
                })
            {
                // This exact declaration is only visible in its checked Programs.
                continue;
            }
            if entity.language == "typescript" && entity.kind == EntityKind::Export {
                // UMD alias references require the authenticated compiler stage;
                // matching the alias spelling cannot establish value visibility.
                continue;
            }
            index_name(
                &mut by_name_hash,
                entity.canonical_name.as_bytes(),
                entity,
                NameMatch::Canonical,
            );
            index_name(
                &mut by_name_hash,
                entity.display_name.as_bytes(),
                entity,
                NameMatch::Display,
            );
            index_name(
                &mut by_name_hash,
                entity.qualified_name.as_bytes(),
                entity,
                NameMatch::Qualified,
            );
            if entity.language == "javascript"
                && let Some(file) = entity_source_file(entity)
            {
                // Bare names cannot bind declarations in sibling functions or
                // unrelated files without source-owned import evidence.
                let owner = match entity.container {
                    Some(ContainerRef::Entity(parent)) => ContainerRef::Entity(parent),
                    Some(ContainerRef::File(file)) => ContainerRef::File(file),
                    Some(ContainerRef::Repository(_)) | None => ContainerRef::File(file),
                };
                for (name, name_match) in [
                    (entity.canonical_name.as_bytes(), NameMatch::Canonical),
                    (entity.display_name.as_bytes(), NameMatch::Display),
                    (entity.qualified_name.as_bytes(), NameMatch::Qualified),
                ] {
                    let indexed = IndexedCandidate { entity, name_match };
                    javascript_by_scope
                        .entry((content_hash(name), file, owner))
                        .or_insert_with(Vec::new)
                        .push(indexed);
                }
            }
        }
        by_name_hash.retain(|_, bucket| {
            bucket
                .entries
                .sort_unstable_by_key(|entry| (entry.entity.id, entry.name_match));
            let mut previous = None;
            bucket.entries.retain(|entry| {
                let distinct = previous != Some(entry.entity.id);
                previous = Some(entry.entity.id);
                // Written object shapes and their Fields cannot donate bare
                // names. Fuse this exclusion with the existing deduplication.
                distinct && !ecmascript_source_object_entity(entry.entity, &entities)
            });
            !bucket.entries.is_empty()
        });
        for entries in javascript_by_scope.values_mut() {
            entries.retain(|entry| !ecmascript_source_object_entity(entry.entity, &entities));
            entries.sort_unstable_by_key(|entry| (entry.entity.id, entry.name_match));
            entries.dedup_by_key(|entry| entry.entity.id);
        }
        let mut index = Self {
            classic: crate::classic::ClassicIndex::default(),
            groovy: crate::groovy::GroovyIndex::build(
                &files,
                &entities,
                &provenance,
                coverage_records,
                extension_records,
                occurrence_records,
                cancellation,
            )?,
            perl: crate::perl::PerlIndex::build(
                &files,
                &entities,
                &provenance,
                extension_records,
                cancellation,
            )?,
            rust: crate::rust::RustIndex::build(
                &files,
                &entities,
                &provenance,
                extension_records,
                occurrence_records,
                cancellation,
            )?,
            fsharp: crate::fsharp::FSharpIndex::build(
                &files,
                &entities,
                &provenance,
                extension_records,
                cancellation,
            )?,
            typescript: if let Some(source) = source_occurrences {
                crate::typescript::TypeScriptIndex::build_with_source_occurrences(
                    &files,
                    &entities,
                    &provenance,
                    extension_records,
                    (occurrence_records, relation_records),
                    Some(source),
                    cancellation,
                )?
            } else {
                crate::typescript::TypeScriptIndex::build(
                    &files,
                    &entities,
                    &provenance,
                    extension_records,
                    (occurrence_records, relation_records),
                    cancellation,
                )?
            },
            cxx: crate::cxx::CxxIndex::default(),
            cxx_definitions: Vec::new(),
            cxx_calls: Vec::new(),
            by_name_hash,
            markdown,
            python_import_calls: python_imports::targets(
                occurrence_records,
                relation_records,
                &entities,
                &files,
                &provenance,
                cancellation,
            )?,
            javascript_by_scope,
            entities,
            files,
            provenance,
            rust_lexical_symbols: BTreeSet::new(),
            python_local_symbols: BTreeSet::new(),
            typescript_class_expression_symbols: BTreeSet::new(),
            typescript_type_alias_field_symbols: BTreeSet::new(),
            typescript_computed_method_symbols: BTreeSet::new(),
            typescript_local_type_alias_symbols: BTreeSet::new(),
            syntax_kinds: BTreeMap::new(),
        };
        for (ordinal, occurrence) in occurrence_records.iter().enumerate() {
            cancellation.check()?;
            // Reuse the shared dispatch pass; C++ preparation must not rescan
            // unrelated language facts before bounded occurrence selection.
            let cxx_destination = match (occurrence.role, occurrence.syntax_kind.as_str()) {
                (OccurrenceRole::Definition, "cpp.identifier.definition") => {
                    Some(&mut index.cxx_definitions)
                }
                (OccurrenceRole::CallSite, "cpp.call.call") => Some(&mut index.cxx_calls),
                _ => None,
            };
            if let Some(destination) = cxx_destination
                && index
                    .files
                    .get(&occurrence.file)
                    .is_some_and(|file| file.language == "cpp")
            {
                destination.push(ordinal);
            }
            if occurrence.role == OccurrenceRole::Definition
                && matches!(
                    occurrence.syntax_kind.as_str(),
                    "python.local_variable_name.definition"
                        | "python.doctest_binding_name.definition"
                        | "python.doctest_function_scope_name.definition"
                )
                && let OccurrenceTarget::Resolved { symbol } = occurrence.target
                && index.entities.get(&symbol).is_some_and(|entity| {
                    entity.language == "python"
                        && (entity.kind == EntityKind::Variable
                            || entity.kind == EntityKind::Function
                                && matches!(
                                    occurrence.syntax_kind.as_str(),
                                    "python.doctest_binding_name.definition"
                                        | "python.doctest_function_scope_name.definition"
                                ))
                })
            {
                index.python_local_symbols.insert(symbol);
            }
            if occurrence.role == OccurrenceRole::Definition
                && occurrence.syntax_kind == "typescript.computed_source_method.definition"
                && let OccurrenceTarget::Resolved { symbol } = occurrence.target
                && index.entities.get(&symbol).is_some_and(|entity| {
                    entity.language == "typescript"
                        && entity.kind == EntityKind::Method
                        && entity.canonical_name == "<computed-method>"
                        && entity.flags.contains(&rootlight_ir::EntityFlag::Synthetic)
                })
            {
                index.typescript_computed_method_symbols.insert(symbol);
            }
            if occurrence.role == OccurrenceRole::Definition
                && occurrence.syntax_kind
                    == "typescript.class_expression.type_identifier.definition"
                && let OccurrenceTarget::Resolved { symbol } = occurrence.target
                && index.entities.get(&symbol).is_some_and(|entity| {
                    entity.language == "typescript" && entity.kind == EntityKind::Class
                })
            {
                index.typescript_class_expression_symbols.insert(symbol);
            }
            if occurrence.role == OccurrenceRole::Definition
                && matches!(
                    occurrence.syntax_kind.as_str(),
                    "typescript.type_alias.property_identifier.definition"
                        | "typescript.interface_field.property_identifier.definition"
                        | "typescript.class_field.property_identifier.definition"
                        | "typescript.alias_field.property_identifier.definition"
                        | "typescript.variable_field.property_identifier.definition"
                        | "typescript.function_return_field.property_identifier.definition"
                        | "typescript.parameter_field.property_identifier.definition"
                        | "typescript.parameter_property_field.definition"
                        | "typescript.source_shape.property_identifier.definition"
                        | "typescript.source_shape.string.definition"
                        | "typescript.computed_source_field.definition"
                        | "typescript.source_object_field.property_identifier.definition"
                        | "typescript.source_object_field.string.definition"
                        | "typescript.source_object_field.number.definition"
                        | "typescript.source_object_shorthand_field.definition"
                        | "typescript.source_object_computed_field.definition"
                        | "typescript.source_object_computed_literal_field.definition"
                )
                && let OccurrenceTarget::Resolved { symbol } = occurrence.target
                && index.entities.get(&symbol).is_some_and(|entity| {
                    entity.language == "typescript" && entity.kind == EntityKind::Field
                })
            {
                index.typescript_type_alias_field_symbols.insert(symbol);
            }
            if occurrence.role == OccurrenceRole::Definition
                && occurrence.syntax_kind
                    == "typescript.local_type_alias.type_identifier.definition"
                && let OccurrenceTarget::Resolved { symbol } = occurrence.target
                && index.entities.get(&symbol).is_some_and(|entity| {
                    entity.language == "typescript" && entity.kind == EntityKind::TypeAlias
                })
            {
                index.typescript_local_type_alias_symbols.insert(symbol);
            }
            if matches!(
                occurrence.role,
                OccurrenceRole::Definition | OccurrenceRole::Declaration
            ) && matches!(
                occurrence.syntax_kind.as_str(),
                "rust.local_variable.definition"
                    | "rust.local_variable.declaration"
                    | "rust.parameter.definition"
                    | "rust.parameter.declaration"
                    | "rust.anonymous_function.declaration"
            ) && let OccurrenceTarget::Resolved { symbol } = occurrence.target
                && index
                    .entities
                    .get(&symbol)
                    .is_some_and(|entity| entity.language == "rust")
            {
                index.rust_lexical_symbols.insert(symbol);
            }
            if ResolutionContextKey::reusable(occurrence, &index)
                && !index
                    .syntax_kinds
                    .contains_key(occurrence.syntax_kind.as_str())
            {
                // Own each distinct label so application can mutate occurrences;
                // full-string lookup preserves identity without hash collisions.
                index.syntax_kinds.insert(occurrence.syntax_kind.clone(), 0);
            }
        }
        for (token, value) in index.syntax_kinds.values_mut().enumerate() {
            cancellation.check()?;
            *value = token;
        }
        Ok(index)
    }

    // The project producer's complete local overload group carries the value-scope decision.
    fn configured_type_candidates(&self, occurrence: &OccurrenceRecord) -> bool {
        let OccurrenceTarget::Candidates {
            symbols,
            total_count,
            completeness: CoverageStatus::Complete,
        } = &occurrence.target
        else {
            return false;
        };
        if symbols.len() < 2
            || u64::try_from(symbols.len()).ok() != Some(*total_count)
            || !matches!(
                occurrence.role,
                OccurrenceRole::Reference | OccurrenceRole::TypeUse
            )
        {
            return false;
        }
        self.provenance
            .get(&occurrence.provenance)
            .is_some_and(|producer| {
                producer.producer_kind == rootlight_ir::ProducerKind::Rule
                    && producer.producer.name() == "rootlight-typescript-type-references"
                    && producer.tier == AnalysisTier::TierB
                    && producer.language == "typescript"
                    && producer.rule.as_deref()
                        == Some("typescript.compiler-project-type-reference/1")
                    && producer.derivation_parents.iter().any(|parent| {
                        let rootlight_ir::FactRef::Fact(id) = parent else {
                            return false;
                        };
                        self.provenance.get(id).is_some_and(|authority| {
                            authority.rule.as_deref()
                                == Some("typescript.compiler-program-capture/1")
                                && authority.generation == producer.generation
                                && authority.repository == producer.repository
                        })
                    })
                    && symbols.iter().all(|id| {
                        self.entities.get(id).is_some_and(|entity| {
                            entity.language == "typescript"
                                && matches!(
                                    entity.kind,
                                    EntityKind::Interface
                                        | EntityKind::TypeAlias
                                        | EntityKind::TypeParameter
                                        | EntityKind::Class
                                        | EntityKind::Enum
                                        | EntityKind::Namespace
                                )
                        })
                    })
            })
    }

    fn project_type_query_overloads(&self, occurrence: &OccurrenceRecord) -> bool {
        if occurrence.role != OccurrenceRole::Reference
            || occurrence.syntax_kind != "typescript.type_query_value.reference"
            || !self
                .provenance
                .get(&occurrence.provenance)
                .is_some_and(|producer| {
                    producer.producer.name() == "rootlight-project-semantics"
                        && producer.producer_kind == rootlight_ir::ProducerKind::Derivation
                        && producer.tier == AnalysisTier::TierB
                        && producer.language == "typescript"
                })
        {
            return false;
        }
        let OccurrenceTarget::Candidates {
            symbols,
            completeness: CoverageStatus::Complete,
            ..
        } = &occurrence.target
        else {
            return false;
        };
        let [first, _, ..] = symbols.as_slice() else {
            return false;
        };
        let Some(owner) = self.entities.get(first).and_then(|entity| entity.container) else {
            return false;
        };
        symbols.iter().all(|symbol| {
            self.entities.get(symbol).is_some_and(|entity| {
                entity.kind == EntityKind::Function
                    && entity.language == "typescript"
                    && entity.container == Some(owner)
                    && entity_source_file(entity) == Some(occurrence.file)
            })
        })
    }

    pub(crate) fn occurrence_work(
        &self,
        occurrence: &OccurrenceRecord,
        mode: ResolutionWorkMode,
    ) -> Result<Option<usize>, ResolutionError> {
        if self.python_import_calls.contains_key(&occurrence.id) {
            return Ok(Some(1));
        }
        if self.markdown.target(occurrence, self).is_some() {
            return Ok(Some(1));
        }
        if crate::typescript::compiler_key_reference(occurrence, &self.files)
            && (!matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
                || self
                    .provenance
                    .get(&occurrence.provenance)
                    .is_some_and(|record| {
                        record.rule.as_deref() == Some(crate::typescript::COMPILER_KEY_RULE)
                    }))
        {
            return Ok(Some(1));
        }
        if crate::typescript::native_import(occurrence, &self.files)
            && (!matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
                || self
                    .provenance
                    .get(&occurrence.provenance)
                    .is_some_and(|record| {
                        matches!(
                            record.rule.as_deref(),
                            Some(
                                crate::typescript::RULE
                                    | crate::typescript::CONFIGURED_RULE
                                    | crate::typescript::COMPILER_RULE
                            )
                        )
                    }))
        {
            return Ok(Some(1));
        }
        if !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
            && let Some(entry) = self
                .groovy
                .inherited_entry(occurrence)
                .or_else(|| self.groovy.static_import_entry(occurrence))
        {
            return entry
                .selection
                .work
                .checked_add(1)
                .map(Some)
                .ok_or(ResolutionError::CountOverflow);
        }
        if !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
            && (self.perl.eligible(occurrence)
                || self.rust.eligible(occurrence)
                || self.cxx.proof(occurrence).is_some()
                || self.fsharp.eligible(occurrence)
                || self.groovy.proof(occurrence).is_some()
                || self.classic.proof(occurrence).is_some())
        {
            return Ok(Some(1));
        }
        if matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
            || !resolvable_occurrence(occurrence)
            || self.project_type_query_overloads(occurrence)
            || self.configured_type_candidates(occurrence)
        {
            return Ok(None);
        }
        if matlab_candidate_reference(occurrence)
            && (self
                .files
                .get(&occurrence.file)
                .is_none_or(|file| file.language != "matlab")
                || !self
                    .by_name_hash
                    .get(&occurrence.syntactic_text_hash)
                    .is_some_and(|bucket| {
                        bucket
                            .entries
                            .iter()
                            .any(|entry| matlab_primary_function(occurrence, entry.entity, self))
                    }))
        {
            return Ok(None);
        }
        if let Some(scope) = javascript_lexical_scope(occurrence, self) {
            let (candidates, scope_work) = self.javascript_lexical_candidates(occurrence, scope);
            return 1_usize
                .checked_add(scope_work)
                .and_then(|work| work.checked_add(candidates.len()))
                .map(Some)
                .ok_or(ResolutionError::CountOverflow);
        }
        let bucket = self.by_name_hash.get(&occurrence.syntactic_text_hash);
        if matches!(mode, ResolutionWorkMode::Document)
            && bucket.is_none()
            && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
            && matches!(
                (occurrence.role, occurrence.syntax_kind.as_str()),
                (OccurrenceRole::CallSite, "typescript.call.call")
                    | (OccurrenceRole::Reference, "typescript.identifier.reference")
            )
            && self
                .files
                .get(&occurrence.file)
                .is_some_and(|file| file.language == "typescript")
        {
            // After the native routes, this lookup can only produce an unresolved
            // decision that document application discards.
            return Ok(None);
        }
        1_usize
            .checked_add(bucket.map_or(0, |bucket| bucket.entries.len()))
            .map(Some)
            .ok_or(ResolutionError::CountOverflow)
    }

    pub(crate) fn retains_python_import_call(&self, occurrence: FactId, target: SymbolId) -> bool {
        self.python_import_calls
            .get(&occurrence)
            .is_some_and(|call| call.target == target && call.retains_site_edge)
    }

    fn javascript_lexical_candidates(
        &self,
        occurrence: &OccurrenceRecord,
        scope: JavascriptLexicalScope,
    ) -> (Vec<IndexedCandidate<'a>>, usize) {
        let mut candidates = Vec::new();
        let hash = occurrence.syntactic_text_hash;
        if scope == JavascriptLexicalScope::File
            && let Some(entries) = self.javascript_by_scope.get(&(
                hash,
                occurrence.file,
                ContainerRef::File(occurrence.file),
            ))
        {
            candidates.extend_from_slice(entries);
        }
        let mut scope_work = 0;
        let mut current = occurrence.enclosing;
        let mut visited = BTreeSet::new();
        let mut guest_rooted = false;
        for _ in 0..MAX_SCOPE_DEPTH {
            let Some(symbol) = current else { break };
            if !visited.insert(symbol) {
                break;
            }
            scope_work += 1;
            let enclosure = self.entities.get(&symbol).copied();
            if scope == JavascriptLexicalScope::HtmlGuest
                && !enclosure.is_some_and(|entity| html_javascript_enclosure(entity, occurrence))
            {
                break;
            }
            if let Some(entries) =
                self.javascript_by_scope
                    .get(&(hash, occurrence.file, ContainerRef::Entity(symbol)))
            {
                candidates.extend_from_slice(entries);
            }
            // Separate script bodies can share a physical host. Only the
            // current guest's source-backed module closes this lexical chain.
            if scope == JavascriptLexicalScope::HtmlGuest
                && enclosure.is_some_and(|entity| entity.kind == EntityKind::Module)
            {
                guest_rooted = true;
                break;
            }
            current = enclosure.and_then(|entity| {
                if let Some(ContainerRef::Entity(parent)) = entity.container {
                    Some(parent)
                } else {
                    None
                }
            });
        }
        if scope == JavascriptLexicalScope::HtmlGuest && !guest_rooted {
            return (Vec::new(), scope_work);
        }
        candidates.sort_unstable_by_key(|entry| (entry.entity.id, entry.name_match));
        candidates.dedup_by_key(|entry| entry.entity.id);
        (candidates, scope_work)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JavascriptLexicalScope {
    File,
    HtmlGuest,
}

fn javascript_lexical_scope(
    occurrence: &OccurrenceRecord,
    index: &CandidateIndex<'_>,
) -> Option<JavascriptLexicalScope> {
    if occurrence.role != OccurrenceRole::Reference
        || occurrence.syntax_kind != "javascript.identifier.reference"
    {
        return None;
    }
    match index.files.get(&occurrence.file)?.language.as_str() {
        "javascript" => Some(JavascriptLexicalScope::File),
        "html" => Some(JavascriptLexicalScope::HtmlGuest),
        _ => None,
    }
}

fn html_javascript_enclosure(entity: &EntityRecord, occurrence: &OccurrenceRecord) -> bool {
    entity.language == "javascript"
        && entity.evidence.source.as_ref().is_some_and(|scope| {
            let site = &occurrence.source;
            scope.repository() == site.repository()
                && scope.generation() == site.generation()
                && scope.content_hash() == site.content_hash()
                && scope.span().file() == site.span().file()
                && scope.span().start_byte() <= site.span().start_byte()
                && site.span().end_byte() <= scope.span().end_byte()
        })
}

fn score_candidate(
    occurrence: &OccurrenceRecord,
    entity: &EntityRecord,
    name_match: NameMatch,
    index: &CandidateIndex<'_>,
) -> Result<CandidateExplanation, ResolutionError> {
    let mut score = NAME_AND_LANGUAGE_SCORE;
    let mut positive_signals = vec![
        name_match.signal(),
        ResolutionSignal::SameLanguage,
        ResolutionSignal::CompatibleKind,
    ];
    let mut penalties = Vec::new();

    if occurrence.role == OccurrenceRole::ImportUse {
        score = score.saturating_add(IMPORTABLE_BONUS);
        positive_signals.push(ResolutionSignal::ImportableDeclaration);
    } else if occurrence.enclosing == Some(entity.id) {
        score = score.saturating_add(SAME_SCOPE_BONUS);
        positive_signals.push(ResolutionSignal::EnclosingEntity);
    } else if let Some(depth) = declaring_scope_depth(occurrence, entity, index) {
        let depth = u16::try_from(depth).map_err(|_| ResolutionError::InvalidScore)?;
        let deduction = depth.saturating_mul(ANCESTOR_SCOPE_STEP_PENALTY);
        let bonus = ANCESTOR_SCOPE_BASE_BONUS.saturating_sub(deduction);
        score = score.saturating_add(bonus);
        if depth == 0 {
            positive_signals.push(ResolutionSignal::SameScope);
        } else {
            positive_signals.push(ResolutionSignal::AncestorScope { depth });
        }
    } else if entity_source_file(entity) == Some(occurrence.file)
        || entity.container == Some(ContainerRef::File(occurrence.file))
    {
        score = score.saturating_add(SAME_FILE_BONUS);
        positive_signals.push(ResolutionSignal::SameFile);
    } else if matches!(entity.container, None | Some(ContainerRef::Repository(_))) {
        score = score.saturating_sub(REPOSITORY_SCOPE_PENALTY);
        penalties.push(ResolutionPenalty::RepositoryScope);
    } else {
        score = score.saturating_sub(CROSS_FILE_PENALTY);
        penalties.push(ResolutionPenalty::CrossFile);
    }

    let occurrence_tier = index
        .provenance
        .get(&occurrence.provenance)
        .map(|provenance| provenance.tier)
        .ok_or(ResolutionError::InvalidScore)?;
    let tier_ceiling = confidence_ceiling(occurrence_tier).min(confidence_ceiling(entity.tier));

    Ok(CandidateExplanation {
        symbol: entity.id,
        score: confidence(score.min(tier_ceiling))?,
        positive_signals,
        penalties,
    })
}

fn is_scoped_call_syntax(syntax_kind: &str) -> bool {
    syntax_kind.ends_with(".scoped_call")
}

fn is_static_erlang_call_binding(
    occurrence: &OccurrenceRecord,
    target: &EntityRecord,
    index: &CandidateIndex<'_>,
) -> bool {
    if occurrence.role != OccurrenceRole::CallSite
        || occurrence.syntax_kind != "erlang.function.scoped_call"
        || index
            .files
            .get(&occurrence.file)
            .is_none_or(|file| file.language != "erlang")
        || target.language != "erlang"
        || target.kind != EntityKind::Function
    {
        return false;
    }
    let Some(caller) = occurrence.enclosing.and_then(|id| index.entities.get(&id)) else {
        return false;
    };
    let Some(caller_source) = caller.evidence.source.as_ref() else {
        return false;
    };
    if caller.language != "erlang"
        || caller.kind != EntityKind::Function
        || caller_source.span().file() != occurrence.file
        || caller_source.content_hash() != occurrence.source.content_hash()
        || caller_source.span().start_byte() > occurrence.source.span().start_byte()
        || caller_source.span().end_byte() < occurrence.source.span().end_byte()
    {
        return false;
    }
    let Some(ContainerRef::Entity(module_id)) = target.container else {
        return false;
    };
    let Some(module) = index.entities.get(&module_id) else {
        return false;
    };
    let (Some(module_source), Some(target_source)) = (
        module.evidence.source.as_ref(),
        target.evidence.source.as_ref(),
    ) else {
        return false;
    };
    module.language == "erlang"
        && module.kind == EntityKind::Module
        && module_source.span().file() == target_source.span().file()
        && module_source.content_hash() == target_source.content_hash()
        && target
            .qualified_name
            .strip_prefix(&module.canonical_name)
            .and_then(|name| name.strip_prefix("::"))
            == Some(target.canonical_name.as_str())
}

impl NameMatch {
    fn signal(self) -> ResolutionSignal {
        match self {
            Self::Canonical => ResolutionSignal::CanonicalNameHash,
            Self::Display => ResolutionSignal::DisplayNameHash,
            Self::Qualified => ResolutionSignal::QualifiedNameHash,
        }
    }
}

fn index_name<'a>(
    index: &mut BTreeMap<ContentHash, CandidateBucket<'a>>,
    name: &[u8],
    entity: &'a EntityRecord,
    name_match: NameMatch,
) {
    let bucket = index.entry(content_hash(name)).or_default();
    if entity.language == "typescript"
        && !matches!(
            entity.kind,
            EntityKind::TypeParameter | EntityKind::MarkupElement | EntityKind::MarkupAttribute
        )
    {
        for role in [
            OccurrenceRole::CallSite,
            OccurrenceRole::TypeUse,
            OccurrenceRole::ImportUse,
        ] {
            if let Some(bit) = typescript_memo_role(role)
                && kind_supports_role(entity.kind, role)
            {
                bucket.typescript_possible_roles |= bit;
            }
        }
    }
    bucket.entries.push(IndexedCandidate { entity, name_match });
}

fn ecmascript_source_object_entity(
    entity: &EntityRecord,
    entities: &BTreeMap<SymbolId, &EntityRecord>,
) -> bool {
    fn shape(entity: &EntityRecord) -> bool {
        matches!(entity.language.as_str(), "typescript" | "javascript")
            && entity.kind == EntityKind::Struct
            && entity.canonical_name == "<object-literal>"
            && entity.flags.contains(&EntityFlag::Synthetic)
    }

    shape(entity)
        || (matches!(entity.language.as_str(), "typescript" | "javascript")
            && entity.kind == EntityKind::Field
            && matches!(entity.container, Some(ContainerRef::Entity(parent))
            if entities.get(&parent).is_some_and(|owner| {
                owner.language == entity.language && shape(owner)
            })))
}

fn declaring_scope_depth(
    occurrence: &OccurrenceRecord,
    candidate: &EntityRecord,
    index: &CandidateIndex<'_>,
) -> Option<usize> {
    let target_container = candidate.container?;
    let mut current = occurrence.enclosing;
    for depth in 0..MAX_SCOPE_DEPTH {
        let scope = current?;
        if target_container == ContainerRef::Entity(scope) {
            return Some(depth);
        }
        current = index.entities.get(&scope).and_then(|entity| {
            if let Some(ContainerRef::Entity(parent)) = entity.container {
                Some(parent)
            } else {
                None
            }
        });
    }
    None
}

fn markdown_example(mut current: Option<SymbolId>, index: &CandidateIndex<'_>) -> Option<SymbolId> {
    for _ in 0..MAX_SCOPE_DEPTH {
        let entity = index.entities.get(&current?)?;
        let parent = match entity.container {
            Some(ContainerRef::Entity(parent)) => parent,
            _ => return None,
        };
        // A synthetic nested host module owns an authored code example. The
        // file module itself is not a shared lexical scope between examples.
        if entity.language == "markdown"
            && entity.kind == EntityKind::Module
            && entity.flags.contains(&rootlight_ir::EntityFlag::Synthetic)
        {
            return Some(entity.id);
        }
        current = Some(parent);
    }
    None
}

fn parameter_outside_r_scope(
    occurrence: &OccurrenceRecord,
    candidate: &EntityRecord,
    index: &CandidateIndex<'_>,
) -> bool {
    if candidate.language != "r"
        || candidate.kind != EntityKind::Parameter
        || !matches!(
            occurrence.syntax_kind.as_str(),
            "r.identifier.reference" | "r.call.call"
        )
    {
        return false;
    }
    let Some(ContainerRef::Entity(owner)) = candidate.container else {
        return false;
    };
    let mut current = occurrence.enclosing;
    for _ in 0..MAX_SCOPE_DEPTH {
        let Some(scope) = current else {
            return true;
        };
        if scope == owner {
            return false;
        }
        let Some(entity) = index.entities.get(&scope) else {
            return false;
        };
        current = match entity.container {
            Some(ContainerRef::Entity(parent)) => Some(parent),
            _ => None,
        };
    }
    // Exhausting the bounded walk is uncertainty, not evidence of invisibility.
    false
}

// Elm's complete leading module owns its top-level type declarations. Accept
// that direct parser-owned scope without extending local lookup into imports
// or arbitrary nested entities; older file-owned type facts remain compatible.
fn elm_local_type_owner(
    entity: &EntityRecord,
    occurrence: &OccurrenceRecord,
    index: &CandidateIndex<'_>,
) -> bool {
    let Some(ContainerRef::Entity(module_id)) = entity.container else {
        return entity.container == Some(ContainerRef::File(occurrence.file));
    };
    let (Some(module), Some(file), Some(target_source)) = (
        index.entities.get(&module_id),
        index.files.get(&occurrence.file),
        entity.evidence.source.as_ref(),
    ) else {
        return false;
    };
    let Some(module_source) = module.evidence.source.as_ref() else {
        return false;
    };
    let parser_owned = index
        .provenance
        .get(&module.provenance)
        .is_some_and(|record| {
            record.language == "elm" && record.producer_kind == rootlight_ir::ProducerKind::Parser
        });
    if file.language != "elm"
        || module.language != "elm"
        || module.kind != EntityKind::Module
        || module.flags.contains(&EntityFlag::Synthetic)
        || module.container != Some(ContainerRef::File(file.id))
        || !module.evidence.derivation.is_empty()
        || !parser_owned
        || module.repository != file.repository
        || module.generation != file.generation
        || entity.repository != file.repository
        || entity.generation != file.generation
        || occurrence.repository != file.repository
        || occurrence.generation != file.generation
    {
        return false;
    }
    for source in [module_source, target_source, &occurrence.source] {
        if source.repository() != file.repository
            || source.generation() != file.generation
            || source.content_hash() != file.content_hash
            || source.span().file() != file.id
            || source.span().start_byte() >= source.span().end_byte()
            || source.span().end_byte() > file.byte_length
        {
            return false;
        }
    }
    module_source.span().end_byte() == file.byte_length
        && module_source.span().start_byte() < target_source.span().start_byte()
        && target_source.span().end_byte() <= module_source.span().end_byte()
        && module_source.span().start_byte() <= occurrence.source.span().start_byte()
        && occurrence.source.span().end_byte() <= module_source.span().end_byte()
}

fn entity_source_file(entity: &EntityRecord) -> Option<FileId> {
    entity
        .evidence
        .source
        .as_ref()
        .map(|source| source.span().file())
}

fn confidence(score: u16) -> Result<Confidence, ResolutionError> {
    Confidence::new(score).map_err(|_| ResolutionError::InvalidScore)
}

fn confidence_ceiling(tier: AnalysisTier) -> u16 {
    match tier {
        AnalysisTier::TierA => 1_000,
        AnalysisTier::TierB => 999,
        AnalysisTier::TierC => 699,
        AnalysisTier::TierD => 399,
        _ => 399,
    }
}

fn unresolved_reason(role: OccurrenceRole, kind_rejection_total: u64) -> UnresolvedReason {
    if kind_rejection_total > 0 {
        UnresolvedReason::UnsupportedTargetKind
    } else if role == OccurrenceRole::ImportUse {
        UnresolvedReason::MissingDependency
    } else {
        UnresolvedReason::NoCandidate
    }
}

fn identifier_effect_action(label: &str) -> Option<&str> {
    if matches!(
        label,
        "typescript.value_load_identifier.reference" | "javascript.value_load_identifier.reference"
    ) {
        return Some("read");
    }
    if matches!(
        label,
        "typescript.iteration_write_identifier.reference"
            | "javascript.iteration_write_identifier.reference"
    ) {
        return Some("write");
    }
    let tail = label
        .strip_prefix("javascript.unproved_identifier_")
        .or_else(|| label.strip_prefix("typescript.unproved_identifier_"))?
        .strip_suffix(".reference")?;
    let (operator, action) = tail.rsplit_once('_')?;
    if !matches!(
        operator,
        "assign"
            | "add"
            | "subtract"
            | "multiply"
            | "divide"
            | "remainder"
            | "exponent"
            | "shift_left"
            | "shift_right"
            | "shift_unsigned"
            | "bit_and"
            | "bit_xor"
            | "bit_or"
            | "logical_and"
            | "logical_or"
            | "nullish"
            | "prefix_increment"
            | "postfix_increment"
            | "prefix_decrement"
            | "postfix_decrement"
    ) {
        return None;
    }
    match action {
        "write" => Some(action),
        "read" if operator != "assign" => Some(action),
        _ => None,
    }
}

fn member_effect_action(label: &str) -> Option<&str> {
    if matches!(
        label,
        "typescript.iteration_write_member.reference"
            | "javascript.iteration_write_member.reference"
            | "typescript.iteration_write_element.reference"
            | "javascript.iteration_write_element.reference"
    ) {
        return Some("write");
    }

    if matches!(
        label,
        "typescript.value_load_member.reference"
            | "javascript.value_load_member.reference"
            | "typescript.value_load_element.reference"
            | "javascript.value_load_element.reference"
    ) {
        return Some("read");
    }
    member_effect_parts(label).map(|(_, action)| action)
}

/// Returns the written member operator label and its admitted action.
pub(crate) fn member_effect_parts(label: &str) -> Option<(&str, &str)> {
    let tail = label
        .strip_prefix("javascript.unproved_member_")
        .or_else(|| label.strip_prefix("typescript.unproved_member_"))?
        .strip_suffix(".reference")?;
    let (written_operator, action) = tail.rsplit_once('_')?;
    let operator = written_operator
        .strip_prefix("subscript_")
        .unwrap_or(written_operator);
    if !matches!(
        operator,
        "assign"
            | "add"
            | "subtract"
            | "multiply"
            | "divide"
            | "remainder"
            | "exponent"
            | "shift_left"
            | "shift_right"
            | "shift_unsigned"
            | "bit_and"
            | "bit_xor"
            | "bit_or"
            | "prefix_increment"
            | "postfix_increment"
            | "prefix_decrement"
            | "postfix_decrement"
            | "delete"
    ) {
        return None;
    }
    match action {
        "write" => Some((written_operator, action)),
        "read" if !matches!(operator, "assign" | "delete") => Some((written_operator, action)),
        _ => None,
    }
}

#[cfg(test)]
#[test]
fn member_deletion_effect_is_write_only() {
    for language in ["javascript", "typescript"] {
        for access in ["member", "member_subscript"] {
            let write = format!("{language}.unproved_{access}_delete_write.reference");
            let read = format!("{language}.unproved_{access}_delete_read.reference");
            assert_eq!(member_effect_action(&write), Some("write"));
            assert_eq!(member_effect_action(&read), None);
        }
        let identifier = format!("{language}.unproved_identifier_delete_write.reference");
        assert_eq!(identifier_effect_action(&identifier), None);
    }
}

pub(crate) fn resolvable_occurrence(occurrence: &OccurrenceRecord) -> bool {
    // Written effects carry neither target binding nor operation legality proof.
    if member_effect_action(&occurrence.syntax_kind).is_some()
        || identifier_effect_action(&occurrence.syntax_kind).is_some()
    {
        return false;
    }
    // The native lexical scope owns the complete set of var declarations.
    if matches!(
        (occurrence.role, occurrence.syntax_kind.as_str()),
        (
            OccurrenceRole::Read,
            "javascript.lexical_value.read" | "typescript.lexical_value.read"
        ) | (
            OccurrenceRole::Write,
            "javascript.lexical_value.write" | "typescript.lexical_value.write"
        ) | (
            OccurrenceRole::Reference,
            "javascript.lexical_value.reference" | "typescript.lexical_value.reference"
        )
    ) {
        return false;
    }
    // The source-owned module/export graph owns these module statement names.
    // Spelling scores cannot replace its targets or repair a refused binding.
    if matches!(
        occurrence.role,
        OccurrenceRole::Reference | OccurrenceRole::ImportUse
    ) && matches!(
        occurrence.syntax_kind.as_str(),
        "typescript.import_name.reference"
            | "typescript.export_name.reference"
            | "typescript.export_local.reference"
            | crate::typescript::export_equals::USE
            | "javascript.import_name.reference"
            | "javascript.export_name.reference"
            | "javascript.export_local.reference"
    ) {
        return false;
    }
    // Namespace/export proofs and runtime receiver candidates are owned by
    // the ECMAScript producer. A leaf spelling cannot widen either target set.
    if occurrence.role == OccurrenceRole::CallSite
        && matches!(
            occurrence.syntax_kind.as_str(),
            "javascript.member_call.call" | "typescript.member_call.call"
        )
    {
        return false;
    }
    // Invocation syntax alone proves neither construction nor dynamic dispatch.
    // These full callee sites must not acquire ordinary function name candidates.
    if matches!(
        occurrence.syntax_kind.as_str(),
        "javascript.unproved_constructor.call"
            | "typescript.unproved_constructor.call"
            | "javascript.unproved_invocation.call"
            | "typescript.unproved_invocation.call"
    ) {
        return false;
    }
    // The JSX stage owns materialization and retraction, including resolved uses.
    if occurrence.syntax_kind == crate::typescript::jsx::REFERENCE {
        return false;
    }
    // Native type visibility owns both retained candidates and refused uses.
    if occurrence.role == OccurrenceRole::TypeUse
        && matches!(
            occurrence.syntax_kind.as_str(),
            "typescript.local_type_alias.type_use.reference"
                | "typescript.local_type_alias.unavailable_type_use.reference"
                | "typescript.type_parameter.type_use.reference"
                | "typescript.type_parameter.unavailable_type_use.reference"
        )
    {
        return false;
    }
    if occurrence.syntax_kind.starts_with("liquid.")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    if occurrence.syntax_kind.starts_with("html.closing_tag")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    if occurrence.syntax_kind.starts_with("php.ordinary_")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    if (occurrence.syntax_kind.starts_with("bash.module_reference.")
        || occurrence
            .syntax_kind
            .starts_with("bash.unproven_module_reference.")
        || matches!(
            occurrence.syntax_kind.as_str(),
            "bash.assignment_write.reference"
                | "bash.default_parameter_read.reference"
                | "bash.embedded_call.call"
                | "bash.unproven_read.reference"
                | "bash.pipeline_module_read.reference"
                | "bash.pipeline_input_write.reference"
                | "bash.pipeline_input_read.reference"
                | "bash.pipeline_input_reference.reference"
                | "bash.pipeline_assignment_read.reference"
                | "bash.pipeline_assignment_reference.reference"
        ))
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    if occurrence.syntax_kind.starts_with("bash.direct_wrapper")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // CUDA host/device lookup and launch binding require language-owned proof.
    // Preserve unresolved/candidate source uses without changing ordinary C++.
    if occurrence.syntax_kind.starts_with("cuda.")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    if occurrence.syntax_kind.starts_with("idris.")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    if occurrence.syntax_kind.starts_with("sed.")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    if (occurrence.syntax_kind.starts_with("php.this_method.")
        || occurrence
            .syntax_kind
            .starts_with("php.unproven_this_method."))
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    if (occurrence
        .syntax_kind
        .starts_with("go.direct_file_function.")
        || occurrence
            .syntax_kind
            .starts_with("go.unproven_direct_function."))
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // Source paths and host filters do not denote same-spelled local symbols.
    if (occurrence.syntax_kind.starts_with("gyp.")
        || matches!(
            occurrence.syntax_kind.as_str(),
            "html.vue_filter_name.reference" | "vento.filter_name.reference"
        ))
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // These sites require a binding identity supplied by their source producer.
    if matches!(
        occurrence.syntax_kind.as_str(),
        "ruby.formal_receiver.reference"
            | "ruby.unproven_formal_receiver.reference"
            | "python.parameter_body.reference"
            | "python.parameter_assignment_write.reference"
            | "python.captured_formal_read.reference"
            | "python.captured_formal_value_read.reference"
            | "python.captured_local_read.reference"
            | "python.captured_local_value_read.reference"
            | "python.import_annotation_read.reference"
            | "python.import_annotation_value_read.reference"
            | "python.receiver_field_reference.reference"
            | "python.receiver_field_read.reference"
            | "python.receiver_field_write.reference"
            | "python.receiver_field_initial_write.reference"
            | "python.module_callable_read.reference"
            | "python.module_callable_value_read.reference"
            | "python.module_read.reference"
            | "python.module_function.reference"
            | "python.module_binding_unavailable.reference"
            | "python.attribute_name.reference"
            | "python.keyword_argument_name.reference"
            | "python.module_call_unavailable.call"
            | "python.local_binding_unavailable.reference"
            | "python.local_call_unavailable.call"
            | "python.local_callable_read.reference"
            | "python.local_callable_value_read.reference"
            | "python.declared_local_callable.call"
            | "python.local_read.reference"
            | "python.local_value_read.reference"
            | "python.comprehension_read.reference"
            | "python.comprehension_value_read.reference"
            | "python.comprehension_write.reference"
            | "python.local_iteration_read.reference"
            | "python.local_iteration_value_read.reference"
            | "python.local_iteration_write.reference"
            | "python.local_assignment_write.reference"
            | "python.rebound_local_initial_write.reference"
            | "python.rebound_local_write.reference"
            | "python.enclosing_assignment_write.reference"
            | "python.enclosing_assignment_read.reference"
            | "python.enclosing_assignment_value_read.reference"
            | "python.module_context_read.reference"
            | "python.module_context_value_read.reference"
            | "python.module_context_write.reference"
            | "python.from_import_read.reference"
            | "python.from_import_value_read.reference"
            | "python.global_directive.reference"
            | "python.nonlocal_directive.reference"
            | "python.scope_directive_unavailable.reference"
            | "python.global_name_read.reference"
            | "python.nonlocal_name_read.reference"
            | "python.global_name_write.reference"
            | "python.nonlocal_name_write.reference"
            | "python.written_store.reference"
            | "python.written_expression_load.reference"
            | "python.written_name_load.reference"
            | "python.augmented_target_load.reference"
            | "python.parameter_callee.call"
            | "python.comprehension_local_callable.call"
            | "python.comprehension_callable_read.reference"
            | "python.comprehension_callable_value_read.reference"
            | "python.computed_callee.call"
            | "python.generic_origin.call"
            | "python.doctest_generic_origin.call"
            | "python.returned_function.call"
            | "python.decorated_returned_function.call"
            | "python.doctest_returned_function.call"
            | "python.qualified_call.call"
            | "python.module_member_call.call"
            | "python.written_class_method.call"
            | "python.from_import_call.call"
            | "python.doctest_callee.call"
            | "python.doctest_module_callee.call"
            | "python.doctest_local_callee.call"
            | "python.doctest_reference.reference"
            | "python.doctest_value_read.reference"
            | "python.doctest_nested_reference.reference"
            | "python.doctest_nested_value_read.reference"
            | "python.doctest_nested_formal_reference.reference"
            | "python.doctest_nested_formal_read.reference"
            | "python.doctest_write.reference"
            | "python.doctest_repeated_write.reference"
            | "python.class_base.inheritance_use"
            | "python.import_binding.reference"
            | "python.type_parameter_use.reference"
            | "python.type_parameter_value.reference"
            | "python.type_parameter_value_read.reference"
            | "typescript.const_value.reference"
            | "typescript.computed_unique_symbol_key.reference"
            | "typescript.computed_source_key.reference"
            | "javascript.const_receiver.reference"
            | "typescript.const_value_read.read"
            | "javascript.method_var.reference"
            | "javascript.default_class_export.reference"
            | "javascript.method_var_read.read"
            | "astro.template_binding_read.reference"
            | "astro.template_value_read.read"
            | "java.setter_parameter.reference"
            | "java.local_receiver.reference"
            | "java.unproven_local_receiver.reference"
            | "go.composite_formal_value.reference"
            | "go.call_formal.reference"
            | "go.unproven_call_formal.reference"
            | "scala.ordinary_formal.reference"
            | "scala.unproven_formal.reference"
            | "c.formal_value.reference"
            | "c.formal_return.reference"
            | "c.unproven_formal_value.reference"
            | "c.written_variable.reference"
            | "c.local_address.reference"
            | "ruby.lexical_receiver.reference"
            | "ruby.unproven_receiver.reference"
            | "c.unproven_variable.reference"
            | "cpp.const_formal_receiver.reference"
            | "cpp.unproven_const_formal.reference"
    ) && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // Written component/tag names do not prove lexical or runtime bindings.
    if (occurrence.syntax_kind.starts_with("typescript.jsx_")
        || occurrence.syntax_kind.starts_with("javascript.jsx_"))
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // JSON Schema targets require exact dialect, resource and pointer proof.
    // A matching terminal name cannot recover a missing source-owned binding.
    if occurrence.syntax_kind.starts_with("json_schema.")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    if (occurrence.syntax_kind.starts_with("dockerfile.")
        || occurrence.syntax_kind.starts_with("meson.")
        || occurrence.syntax_kind.starts_with("coffeescript.")
        || occurrence.syntax_kind.starts_with("gdscript."))
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    if occurrence.syntax_kind.starts_with("chapel.")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    if occurrence.syntax_kind.starts_with("lean.")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    if occurrence.syntax_kind.starts_with("wolfram.")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    if occurrence.syntax_kind.starts_with("qsharp.")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    if matches!(
        occurrence.syntax_kind.as_str(),
        "powershell.formal_value.reference" | "powershell.unproven_formal.reference"
    ) && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // C# formal receiver certificates require their current native owner proof.
    if matches!(
        occurrence.syntax_kind.as_str(),
        "csharp.formal_receiver.reference" | "csharp.unproven_formal.reference"
    ) && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // Native SML/WAT bindings require their own exact source proof.
    if (occurrence.syntax_kind.starts_with("sml.") || occurrence.syntax_kind.starts_with("wat."))
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // Written Mojo identities do not establish field or method bindings.
    if occurrence.syntax_kind.starts_with("mojo.")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // Haxe local argument proof cannot be repaired with spelling scores.
    if occurrence.syntax_kind.starts_with("haxe.")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // Native QML id/component proof cannot be repaired with spelling scores.
    if occurrence.syntax_kind.starts_with("qml.")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // Hare file-local native proof cannot be reconstructed from spelling.
    if occurrence.syntax_kind.starts_with("hare.")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // Ring's native first-effect proof cannot be reconstructed from spelling.
    if occurrence.syntax_kind.starts_with("ring.")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // Native Modelica input ownership rejects shadowed and unproved reads.
    // Spelling scores cannot recover those bindings or justify candidates.
    if occurrence.syntax_kind.starts_with("modelica.")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // Rust paths, value/type namespaces and dispatch require language-owned
    // proof. Preserve written uncertainty, including producer-owned candidates,
    // instead of substituting an unrelated same-name item.
    if occurrence.syntax_kind.starts_with("rust.")
        && (occurrence.syntax_kind.ends_with(".reference")
            || occurrence.syntax_kind.ends_with(".call")
            || occurrence.syntax_kind.ends_with(".scoped_call"))
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // Written V spelling cannot establish receiver, import or compile-time binding.
    if occurrence.syntax_kind.starts_with("v.")
        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    {
        return false;
    }
    if occurrence.syntax_kind.starts_with("thinkscript.")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    if occurrence.syntax_kind.starts_with("agda.rhs")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // Written Coq terms leave local binders, modules and elaboration unresolved.
    // A same-name global is not a justified candidate for these source uses.
    if occurrence.syntax_kind == "coq.written_reference.reference"
        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    {
        return false;
    }
    // Authored HDL names do not establish preprocessing, elaboration or library binding.
    if (occurrence.syntax_kind.starts_with("verilog.")
        || occurrence.syntax_kind.starts_with("systemverilog."))
        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    {
        return false;
    }
    // Eiffel inheritance, renaming and dynamic feature dispatch need language-owned
    // proof; generic name scores cannot supply an adapter's missing binding.
    if occurrence.syntax_kind.starts_with("eiffel.")
        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    {
        return false;
    }
    // Written Julia spelling does not prove macro expansion, module loading or
    // multiple-dispatch targets; only the language-owned proof may resolve these.
    if occurrence.syntax_kind.starts_with("julia.")
        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    {
        return false;
    }
    // CMake command, macro and variable evaluation requires language-owned proof.
    // Physical spelling alone cannot supply a target left unresolved by the adapter.
    if occurrence.syntax_kind.starts_with("cmake.")
        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    {
        return false;
    }
    // Written XML/DTD Names do not prove namespace, end-tag or entity targets.
    if (occurrence.syntax_kind.starts_with("xml.") || occurrence.syntax_kind.starts_with("dtd."))
        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    {
        return false;
    }
    // Assembly expansion, dialect scopes and address/value lookup require
    // assembler-owned proof; physical spelling alone cannot establish a target.
    if occurrence.syntax_kind.starts_with("assembly.")
        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    {
        return false;
    }
    // Common Lisp readtable, package and function/macro bindings need
    // language-owned proof; written qualification does not establish a target.
    if occurrence.syntax_kind.starts_with("common_lisp.")
        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    {
        return false;
    }
    if occurrence.syntax_kind.starts_with("prolog.")
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    if occurrence.syntax_kind == "scheme.direct_file_call.reference"
        && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // Scheme lexical environments, reader state and macro expansion need
    // language-owned proof; matching source spelling cannot establish a target.
    if occurrence.syntax_kind.starts_with("scheme.")
        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    {
        return false;
    }
    if matches!(
        occurrence.syntax_kind.as_str(),
        "ocaml.match_formal.reference" | "ocaml.direct_file_call.call"
    ) && !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
    {
        return false;
    }
    // Module paths and polymorphic applications require OCaml-owned binding
    // evidence; matching raw names cannot override unresolved written uses.
    if (occurrence.syntax_kind.starts_with("ocaml.")
        || occurrence.syntax_kind.starts_with("ocaml_interface."))
        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    {
        return false;
    }
    // Written qualifiers, overloads and accessor names do not prove Pascal
    // targets. Preserve unresolved source until language-owned binding exists.
    if occurrence.syntax_kind.starts_with("pascal.")
        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    {
        return false;
    }
    // Shader scopes, types and members require language-owned binding proof;
    // matching written names cannot resolve an adapter gap.
    if (occurrence.syntax_kind.starts_with("glsl.")
        || occurrence.syntax_kind.starts_with("hlsl.")
        || occurrence.syntax_kind.starts_with("wgsl."))
        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    {
        return false;
    }
    // A written virtual base remains a possible target, even when it is the
    // only retained candidate. Generic scores cannot close the receiver universe.
    if occurrence.syntax_kind == "apex.virtual_instance_call.call" {
        return false;
    }
    // Apex member/overload/platform targets require language-owned proof;
    // spelling scores cannot supply a target the adapter left unresolved.
    if occurrence.syntax_kind.starts_with("apex.")
        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    {
        return false;
    }
    // Macro expansion, FCMP environments and dataset runtime identity require
    // SAS-owned proof; a matching source spelling cannot establish those targets.
    if occurrence.syntax_kind.starts_with("sas.")
        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    {
        return false;
    }
    // Package/schema lookup, overload selection and call-or-index syntax need
    // PL/SQL-owned evidence; spelling scores cannot establish those targets.
    if occurrence.syntax_kind.starts_with("plsql.")
        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    {
        return false;
    }
    // Fortran USE association, case-insensitive binding and call-or-index
    // disambiguation require language-owned proof, not same-spelling scoring.
    if occurrence.syntax_kind.starts_with("fortran.")
        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    {
        return false;
    }
    // Duplicate local type declarations can collapse to one durable identity.
    // The parser retains the written ambiguity, which name scoring must not erase.
    if occurrence.syntax_kind == "elm.ambiguous_type.reference" {
        return false;
    }
    // YAML serialization bindings depend on source order within one document.
    // A name/scope score cannot recover a binding the adapter could not prove.
    if occurrence.syntax_kind == "yaml.alias.reference" {
        return false;
    }
    // Markdown labels bind within their document; destinations need URI/path
    // semantics. A code symbol with the same spelling proves neither target.
    if occurrence.syntax_kind.starts_with("markdown.") {
        return false;
    }
    // Nix lexical identity belongs to the adapter's recursive environments.
    // Remaining reads, attribute selections and calls need evidence that a
    // spelling-only score cannot supply, including correct inherit visibility.
    if occurrence.syntax_kind.starts_with("nix.") {
        return false;
    }
    // Haskell imports, type classes and local pattern bindings need lexical and
    // type evidence. Matching a written name cannot establish those targets.
    if occurrence.syntax_kind.starts_with("haskell.") {
        return false;
    }
    // F# open declarations and member/type targets require language-owned name
    // resolution. A spelling score cannot establish those bindings.
    if occurrence.syntax_kind.starts_with("fsharp.") {
        return false;
    }
    // COBOL storage qualification, CALL/PERFORM targets and COPY inputs need
    // language-owned evidence; matching a written name proves none of them.
    if occurrence.syntax_kind.starts_with("cobol.") {
        return false;
    }
    // MATLAB applications can index arrays or call functions. Only source-owned
    // primary function files may be offered as uncertain cross-file candidates.
    if occurrence.syntax_kind.starts_with("matlab.") {
        return matlab_candidate_reference(occurrence);
    }
    // VBA names bind case-insensitively inside language-owned environments.
    // Exact-spelling scores cannot recover a rejected local or dynamic target.
    if occurrence.syntax_kind.starts_with("vba.") {
        return false;
    }
    // Perl sigils, package context and runtime imports require language-owned
    // binding evidence; identical spelling alone does not establish a target.
    if occurrence.syntax_kind.starts_with("perl.") {
        return false;
    }
    // Groovy lexical and generic visibility is established by the adapter.
    // Name scoring cannot recover a rejected static binding or dynamic receiver.
    if occurrence.syntax_kind.starts_with("groovy.") {
        return false;
    }
    // SCSS mixins, selectors, and module URLs require Sass-owned visibility
    // and selector semantics. A same-spelling symbol is not binding evidence.
    if occurrence.syntax_kind.starts_with("flux.") {
        return false;
    }
    if occurrence.syntax_kind.starts_with("less.") {
        return false;
    }
    if occurrence.syntax_kind.starts_with("sass.") {
        return false;
    }
    if occurrence.syntax_kind.starts_with("scss.") {
        return false;
    }
    // ECMAScript member leaves require their receiver's module/type evidence.
    // Re-scoring a source-backed adapter gap by spelling would invent a target.
    if matches!(
        occurrence.syntax_kind.as_str(),
        "javascript.member_name.reference"
            | "typescript.member_name.reference"
            | "typescript.type_member_name.reference"
            | "typescript.type_namespace_member.reference"
            | "typescript.type_query_member_name.reference"
            | "typescript.type_namespace_root.reference"
            | "javascript.unavailable_name.reference"
            | "javascript.unavailable_name.call"
            | "typescript.unavailable_name.reference"
            | "typescript.unavailable_name.call"
    ) {
        return false;
    }
    // R namespaces, object members and computed callees need their own environment
    // evidence. A matching local spelling is not even a justified candidate.
    if matches!(
        occurrence.syntax_kind.as_str(),
        "r.namespace_name.reference"
            | "r.namespace_call.call"
            | "r.member_name.reference"
            | "r.member_call.call"
            | "r.computed_call.call"
            | "r.unavailable_name.reference"
            | "r.unavailable_name.call"
    ) {
        return false;
    }
    !matches!(
        occurrence.role,
        OccurrenceRole::Definition
            | OccurrenceRole::Declaration
            | OccurrenceRole::Documentation
            | OccurrenceRole::StringEvidence
    )
}

fn matlab_candidate_reference(occurrence: &OccurrenceRecord) -> bool {
    occurrence.role == OccurrenceRole::Reference
        && matches!(
            occurrence.syntax_kind.as_str(),
            "matlab.identifier.reference" | "matlab.unqualified_function_handle_name.reference"
        )
}

fn matlab_primary_function(
    occurrence: &OccurrenceRecord,
    entity: &EntityRecord,
    index: &CandidateIndex<'_>,
) -> bool {
    if entity.language != "matlab" || entity.kind != EntityKind::Function {
        return false;
    }
    let Some(ContainerRef::Entity(module_id)) = entity.container else {
        return false;
    };
    let Some(module) = index.entities.get(&module_id) else {
        return false;
    };
    let Some(ContainerRef::File(file_id)) = module.container else {
        return false;
    };
    if module.kind != EntityKind::Module
        || module.language != "matlab"
        || file_id == occurrence.file
        || entity_source_file(module) != Some(file_id)
        || entity_source_file(entity) != Some(file_id)
    {
        return false;
    }
    let Some(file) = index.files.get(&file_id) else {
        return false;
    };
    if file.language != "matlab" {
        return false;
    }
    let Some(stem) = file
        .path
        .rsplit('/')
        .next()
        .and_then(|name| name.strip_suffix(".m"))
    else {
        return false;
    };
    // Package, class and private directories have their own visibility rules.
    !file
        .path
        .split('/')
        .any(|segment| segment == "private" || segment.starts_with('+') || segment.starts_with('@'))
        && stem == entity.canonical_name
}

fn kind_supports_role(kind: EntityKind, role: OccurrenceRole) -> bool {
    match role {
        OccurrenceRole::CallSite => matches!(
            kind,
            EntityKind::Function
                | EntityKind::Method
                | EntityKind::Constructor
                | EntityKind::Closure
                | EntityKind::ExternalSymbol
        ),
        OccurrenceRole::TypeUse
        | OccurrenceRole::InheritanceUse
        | OccurrenceRole::ImplementationUse => matches!(
            kind,
            EntityKind::Class
                | EntityKind::Struct
                | EntityKind::Enum
                | EntityKind::Union
                | EntityKind::TypeAlias
                | EntityKind::Trait
                | EntityKind::Interface
                | EntityKind::Protocol
                | EntityKind::TypeParameter
                | EntityKind::ExternalSymbol
        ),
        OccurrenceRole::ImportUse => matches!(
            kind,
            EntityKind::Package
                | EntityKind::BuildTarget
                | EntityKind::Directory
                | EntityKind::File
                | EntityKind::Module
                | EntityKind::Namespace
                | EntityKind::Import
                | EntityKind::Export
                | EntityKind::ExternalSymbol
        ),
        OccurrenceRole::RouteUse => matches!(
            kind,
            EntityKind::Route
                | EntityKind::Service
                | EntityKind::Function
                | EntityKind::Method
                | EntityKind::ExternalSymbol
        ),
        OccurrenceRole::TestUse => matches!(
            kind,
            EntityKind::Test
                | EntityKind::Function
                | EntityKind::Method
                | EntityKind::ExternalSymbol
        ),
        OccurrenceRole::Definition
        | OccurrenceRole::Declaration
        | OccurrenceRole::Documentation
        | OccurrenceRole::StringEvidence => false,
        OccurrenceRole::Reference
        | OccurrenceRole::Write
        | OccurrenceRole::Read
        | OccurrenceRole::DecoratorUse
        | OccurrenceRole::MacroUse => !matches!(
            kind,
            EntityKind::Repository
                | EntityKind::Worktree
                | EntityKind::Directory
                | EntityKind::Commit
                | EntityKind::Change
                | EntityKind::CommunityView
        ),
    }
}

#[cfg(test)]
mod source_owned_target_tests {
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    use super::*;

    #[test]
    fn unproved_identifier_effects_never_admit_name_candidates() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"value");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 5).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Write,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: String::new(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        let mut admitted_labels = 0;
        for language in ["typescript", "javascript"] {
            for operator in [
                "assign",
                "add",
                "subtract",
                "multiply",
                "divide",
                "remainder",
                "exponent",
                "shift_left",
                "shift_right",
                "shift_unsigned",
                "bit_and",
                "bit_xor",
                "bit_or",
                "logical_and",
                "logical_or",
                "nullish",
                "prefix_increment",
                "postfix_increment",
                "prefix_decrement",
                "postfix_decrement",
            ] {
                for (action, role) in [
                    ("read", OccurrenceRole::Read),
                    ("write", OccurrenceRole::Write),
                ] {
                    let label =
                        format!("{language}.unproved_identifier_{operator}_{action}.reference");
                    if action == "read" && operator == "assign" {
                        assert!(identifier_effect_action(&label).is_none());
                        continue;
                    }
                    admitted_labels += 1;
                    site.syntax_kind = label;
                    site.role = role;
                    for target in [
                        OccurrenceTarget::Unresolved { text_hash: hash },
                        OccurrenceTarget::Candidates {
                            symbols: vec![symbol],
                            total_count: 1,
                            completeness: CoverageStatus::Complete,
                        },
                        OccurrenceTarget::Resolved { symbol },
                    ] {
                        site.target = target;
                        assert!(!resolvable_occurrence(&site), "{}", site.syntax_kind);
                    }
                }
            }
        }
        assert_eq!(admitted_labels, 78);
        for label in [
            "javascript.unproved_identifier_assign_read.reference",
            "typescript.unproved_identifier_unknown_write.reference",
            "typescript.unproved_identifier_add_write.reference.extra",
            "other.unproved_identifier_add_write.reference",
        ] {
            assert!(identifier_effect_action(label).is_none(), "{label}");
        }
        site.syntax_kind = "typescript.identifier.reference".to_owned();
        site.role = OccurrenceRole::Reference;
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(resolvable_occurrence(&site));
    }

    // Closed member labels cannot turn a same-spelling entity into effect authority.
    #[test]
    fn unproved_member_updates_never_admit_name_candidates() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"count");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 5).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Write,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: String::new(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        let mut count = 0;
        for language in ["typescript", "javascript"] {
            for operator in [
                "assign",
                "prefix_increment",
                "postfix_increment",
                "prefix_decrement",
                "postfix_decrement",
            ] {
                for (action, role) in [
                    ("read", OccurrenceRole::Read),
                    ("write", OccurrenceRole::Write),
                ] {
                    if operator == "assign" && action == "read" {
                        continue;
                    }
                    site.syntax_kind =
                        format!("{language}.unproved_member_{operator}_{action}.reference");
                    site.role = role;
                    count += 1;
                    for target in [
                        OccurrenceTarget::Unresolved { text_hash: hash },
                        OccurrenceTarget::Candidates {
                            symbols: vec![symbol],
                            total_count: 1,
                            completeness: CoverageStatus::Complete,
                        },
                        OccurrenceTarget::Resolved { symbol },
                    ] {
                        site.target = target;
                        assert!(!resolvable_occurrence(&site), "{}", site.syntax_kind);
                    }
                }
            }
        }
        assert_eq!(count, 18);
    }

    // Written eager effects cannot acquire target authority from same-spelling names.
    #[test]
    fn unproved_member_compounds_never_admit_name_candidates() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"value");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 5).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Write,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: String::new(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        let mut count = 0;
        for language in ["typescript", "javascript"] {
            for operator in [
                "add",
                "subtract",
                "multiply",
                "divide",
                "remainder",
                "exponent",
                "shift_left",
                "shift_right",
                "shift_unsigned",
                "bit_and",
                "bit_xor",
                "bit_or",
            ] {
                for (action, role) in [
                    ("read", OccurrenceRole::Read),
                    ("write", OccurrenceRole::Write),
                ] {
                    for access in ["member", "member_subscript"] {
                        site.syntax_kind =
                            format!("{language}.unproved_{access}_{operator}_{action}.reference");
                        site.role = role;
                        count += 1;
                        for target in [
                            OccurrenceTarget::Unresolved { text_hash: hash },
                            OccurrenceTarget::Candidates {
                                symbols: vec![symbol],
                                total_count: 1,
                                completeness: CoverageStatus::Complete,
                            },
                            OccurrenceTarget::Resolved { symbol },
                        ] {
                            site.target = target;
                            assert!(!resolvable_occurrence(&site), "{}", site.syntax_kind);
                        }
                    }
                }
            }
            for invalid in [
                "logical_and_write",
                "logical_or_read",
                "nullish_write",
                "assign_read",
                "add_write_extra",
                "subscript_logical_and_write",
                "subscript_assign_read",
                "subscript_subscript_add_write",
            ] {
                assert!(
                    member_effect_action(&format!(
                        "{language}.unproved_member_{invalid}.reference"
                    ))
                    .is_none()
                );
            }
        }
        assert_eq!(count, 96);
    }

    #[test]
    fn unproved_ecmascript_invocations_never_admit_name_candidates() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"target");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 6).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::CallSite,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: String::new(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        for syntax in [
            "javascript.unproved_constructor.call",
            "typescript.unproved_constructor.call",
            "javascript.unproved_invocation.call",
            "typescript.unproved_invocation.call",
            "javascript.member_call.call",
            "typescript.member_call.call",
        ] {
            site.syntax_kind = syntax.to_owned();
            for target in [
                OccurrenceTarget::Unresolved { text_hash: hash },
                OccurrenceTarget::Candidates {
                    symbols: vec![symbol],
                    total_count: 1,
                    completeness: CoverageStatus::Complete,
                },
                OccurrenceTarget::Resolved { symbol },
            ] {
                site.target = target;
                assert!(!resolvable_occurrence(&site), "{syntax}");
            }
        }
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        for syntax in ["javascript.member_call.call", "typescript.member_call.call"] {
            site.syntax_kind = syntax.to_owned();
            site.role = OccurrenceRole::Reference;
            assert!(
                resolvable_occurrence(&site),
                "the reservation is role specific"
            );
        }
        site.role = OccurrenceRole::CallSite;
        for syntax in [
            "typescript.call.call",
            "javascript.call.call",
            "typescript.member_call.call.extra",
            "other.member_call.call",
        ] {
            site.syntax_kind = syntax.to_owned();
            assert!(
                resolvable_occurrence(&site),
                "the reservation is exact: {syntax}"
            );
        }
        site.syntax_kind = "typescript.identifier.reference".to_owned();
        site.role = OccurrenceRole::Reference;
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(resolvable_occurrence(&site));
    }

    #[test]
    fn computed_unique_symbol_keys_require_producer_binding_proof() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"key");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 3).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: "typescript.computed_unique_symbol_key.reference".to_owned(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(399).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Candidates {
            symbols: vec![symbol],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        };
        assert!(
            !resolvable_occurrence(&site),
            "a singleton candidate is not a local unique-symbol proof"
        );
        site.target = OccurrenceTarget::Resolved { symbol };
        assert!(
            resolvable_occurrence(&site),
            "the producer's actual binding remains authoritative"
        );
        site.syntax_kind = "typescript.identifier.reference".to_owned();
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(
            resolvable_occurrence(&site),
            "ordinary TypeScript resolution is unchanged"
        );
    }

    #[test]
    fn json_schema_pointer_barriers_do_not_admit_spelling_candidates() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"x");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 1).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::TypeUse,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: String::new(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        for syntax in [
            "json_schema.local_ref.reference",
            "json_schema.unresolved_ref.reference",
            "json_schema.unsupported_resource_ref.reference",
        ] {
            site.syntax_kind = syntax.to_owned();
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(
                resolvable_occurrence(&site),
                "native proof survives: {syntax}"
            );
        }
        site.syntax_kind = "python.identifier.reference".to_owned();
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(
            resolvable_occurrence(&site),
            "unrelated generic resolution is unchanged"
        );
    }

    #[test]
    fn prolog_direct_goals_require_language_owned_proof() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"x");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 1).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::CallSite,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: String::new(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        for syntax in ["prolog.direct_goal.reference", "prolog.unknown.reference"] {
            site.syntax_kind = syntax.to_owned();
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(
                resolvable_occurrence(&site),
                "native proof survives: {syntax}"
            );
        }
        site.syntax_kind = "python.identifier.reference".to_owned();
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(
            resolvable_occurrence(&site),
            "unrelated generic resolution is unchanged"
        );
    }

    #[test]
    fn qsharp_unproved_occurrences_do_not_admit_spelling_candidates() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"x");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 1).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: String::new(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        {
            let syntax = "qsharp.unresolved_name.reference";
            site.syntax_kind = syntax.to_owned();
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(
                resolvable_occurrence(&site),
                "native proof survives: {syntax}"
            );
        }
        site.syntax_kind = "python.identifier.reference".to_owned();
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(
            resolvable_occurrence(&site),
            "unrelated generic resolution is unchanged"
        );
    }

    #[test]
    fn sml_unproved_occurrences_do_not_admit_spelling_candidates() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"x");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 1).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: String::new(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        {
            let syntax = "sml.unresolved_name.reference";
            site.syntax_kind = syntax.to_owned();
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(
                resolvable_occurrence(&site),
                "native proof survives: {syntax}"
            );
        }
        site.syntax_kind = "python.identifier.reference".to_owned();
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(
            resolvable_occurrence(&site),
            "unrelated generic resolution is unchanged"
        );
    }

    #[test]
    fn wat_unproved_occurrences_do_not_admit_spelling_candidates() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"x");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 1).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: String::new(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        {
            let syntax = "wat.unresolved_name.reference";
            site.syntax_kind = syntax.to_owned();
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(
                resolvable_occurrence(&site),
                "native proof survives: {syntax}"
            );
        }
        site.syntax_kind = "python.identifier.reference".to_owned();
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(
            resolvable_occurrence(&site),
            "unrelated generic resolution is unchanged"
        );
    }

    #[test]
    fn mojo_unproved_references_do_not_admit_spelling_candidates() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"x");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 1).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: String::new(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        {
            let syntax = "mojo.unresolved_name.reference";
            site.syntax_kind = syntax.to_owned();
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(
                resolvable_occurrence(&site),
                "native proof survives: {syntax}"
            );
        }
        site.syntax_kind = "python.identifier.reference".to_owned();
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(
            resolvable_occurrence(&site),
            "unrelated generic resolution is unchanged"
        );
    }

    #[test]
    fn haxe_native_local_read_barriers_do_not_admit_spelling_candidates() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"x");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 1).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Read,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: String::new(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        for syntax in [
            "haxe.unresolved_read.reference",
            "haxe.local_read.reference",
        ] {
            site.syntax_kind = syntax.to_owned();
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(
                resolvable_occurrence(&site),
                "native proof survives: {syntax}"
            );
        }
        site.syntax_kind = "python.identifier.reference".to_owned();
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(
            resolvable_occurrence(&site),
            "unrelated generic resolution is unchanged"
        );
    }

    #[test]
    fn flux_native_local_read_barriers_do_not_admit_spelling_candidates() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"x");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 1).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Read,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: String::new(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        for syntax in [
            "flux.unresolved_read.reference",
            "flux.parameter_read.reference",
        ] {
            site.syntax_kind = syntax.to_owned();
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Resolved { symbol };
            // Already resolved sites bypass generic selection before this
            // predicate; Flux never permits spelling-based re-resolution.
            assert!(
                !resolvable_occurrence(&site),
                "already resolved Flux targets must not be rescored: {syntax}"
            );
        }
        site.syntax_kind = "python.identifier.reference".to_owned();
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(
            resolvable_occurrence(&site),
            "unrelated generic resolution is unchanged"
        );
    }

    #[test]
    fn qml_native_receiver_barriers_do_not_admit_spelling_candidates() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"x");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 1).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::CallSite,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: String::new(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        for syntax in [
            "qml.unresolved.call",
            "qml.unavailable_name.call",
            "qml.unique_id_method.call",
        ] {
            site.syntax_kind = syntax.to_owned();
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(
                resolvable_occurrence(&site),
                "native proof survives: {syntax}"
            );
        }
        site.syntax_kind = "python.identifier.reference".to_owned();
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(
            resolvable_occurrence(&site),
            "unrelated generic resolution is unchanged"
        );
    }

    #[test]
    fn ring_native_formal_barriers_do_not_admit_spelling_candidates() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"x");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 1).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Read,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: String::new(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        for syntax in [
            "ring.unresolved_read.reference",
            "ring.parameter_read.reference",
        ] {
            site.syntax_kind = syntax.to_owned();
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(
                resolvable_occurrence(&site),
                "native proof survives: {syntax}"
            );
        }
        site.syntax_kind = "python.identifier.reference".to_owned();
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(
            resolvable_occurrence(&site),
            "unrelated generic resolution is unchanged"
        );
    }

    #[test]
    fn hare_native_call_barriers_do_not_admit_spelling_candidates() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"x");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 1).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::CallSite,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: String::new(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        for syntax in [
            "hare.unresolved_call.reference",
            "hare.direct_file_function.reference",
        ] {
            site.syntax_kind = syntax.to_owned();
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(
                resolvable_occurrence(&site),
                "native proof survives: {syntax}"
            );
        }
        site.syntax_kind = "python.identifier.reference".to_owned();
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(
            resolvable_occurrence(&site),
            "unrelated generic resolution is unchanged"
        );
    }

    #[test]
    fn modelica_native_binding_barriers_do_not_admit_spelling_candidates() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"x");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 1).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Read,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: String::new(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        for syntax in [
            "modelica.unresolved_read.reference",
            "modelica.unresolved_reference.reference",
            "modelica.input_read.reference",
        ] {
            site.syntax_kind = syntax.to_owned();
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site), "{syntax}");
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(
                resolvable_occurrence(&site),
                "native proof survives: {syntax}"
            );
        }
        site.syntax_kind = "python.identifier.reference".to_owned();
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(
            resolvable_occurrence(&site),
            "unrelated generic resolution is unchanged"
        );
    }

    #[test]
    fn apex_virtual_singleton_stays_bounded_even_at_maximum_confidence() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"this.beforeInsert()");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 19).unwrap(),
            hash,
            None,
        );
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::CallSite,
            enclosing: Some(SymbolId::from_bytes([5; 20])),
            target: OccurrenceTarget::Candidates {
                symbols: vec![SymbolId::from_bytes([6; 20])],
                total_count: 1,
                completeness: CoverageStatus::Bounded,
            },
            syntactic_text_hash: hash,
            syntax_kind: "apex.virtual_instance_call.call".to_owned(),
            provenance: FactId::from_bytes([7; 20]),
            confidence: Confidence::new(1000).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        assert!(!resolvable_occurrence(&site));
        site.syntax_kind = "apex.private_instance_call.call".to_owned();
        site.target = OccurrenceTarget::Resolved {
            symbol: SymbolId::from_bytes([6; 20]),
        };
        assert!(
            resolvable_occurrence(&site),
            "independent private proof is preserved"
        );
    }

    #[test]
    fn unproven_language_references_cannot_acquire_spelling_only_targets() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"Value");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 5).unwrap(),
            hash,
            None,
        );
        let mut occurrence = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: String::new(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        for syntax in [
            "rust.value.reference",
            "rust.identifier.reference",
            "rust.type_identifier.reference",
            "rust.macro_token.reference",
            "rust.call.call",
            "rust.scoped_call.call",
            "rust.generic_call.call",
            "rust.identifier.call",
            "rust.field_identifier.call",
            "rust.scoped_call.scoped_call",
            "rust.path_name.reference",
            "rust.pattern_binding_unavailable.reference",
            "v.written_call.call",
            "v.identifier.reference",
            "v.type.reference",
            "v.written_import.import",
            "eiffel.written_call.call",
            "eiffel.identifier.reference",
            "verilog.identifier.reference",
            "verilog.type.reference",
            "verilog.written_call.call",
            "systemverilog.identifier.reference",
            "systemverilog.type.reference",
            "systemverilog.written_call.call",
            "eiffel.type.reference",
            "julia.written_call.call",
            "julia.identifier.reference",
            "julia.written_import.import",
            "cmake.command.call",
            "cmake.normal_variable.reference",
            "cmake.cache_variable.reference",
            "cmake.environment_variable.reference",
            "cmake.written_import.import",
            "assembly.identifier.reference",
            "assembly.macro.reference",
            "assembly.label.reference",
            "assembly.unproven_call.reference",
            "common_lisp.symbol.reference",
            "common_lisp.function.scoped_call",
            "scheme.symbol.reference",
            "ocaml.value.reference",
            "ocaml.application.call",
            "ocaml_interface.value.reference",
            "sas.macro_call.reference",
            "sas.macro_variable.reference",
            "sas.dataset.reference",
            "apex.identifier.reference",
            "apex.member.reference",
            "apex.unproven_call.reference",
            "pascal.identifier.reference",
            "pascal.unit_reference.reference",
            "pascal.member_reference.reference",
            "glsl.identifier.reference",
            "glsl.member.reference",
            "glsl.unproven_call.reference",
            "glsl.formal_value.reference",
            "glsl.direct_file_function.reference",
            "hlsl.identifier.reference",
            "hlsl.member.reference",
            "hlsl.unproven_call.reference",
            "wgsl.identifier.reference",
            "wgsl.type.reference",
            "wgsl.member.reference",
            "wgsl.unproven_call.reference",
            "xml.end_name.reference",
            "xml.entity_name.reference",
            "dtd.dtd_declared_name.reference",
            "dtd.parameter_entity_name.reference",
        ] {
            occurrence.syntax_kind = syntax.to_owned();
            assert!(!resolvable_occurrence(&occurrence), "{syntax}");
            occurrence.role = OccurrenceRole::CallSite;
            assert!(!resolvable_occurrence(&occurrence), "{syntax}");
            occurrence.role = OccurrenceRole::Reference;
        }
        occurrence.syntax_kind = "python.identifier.reference".to_owned();
        assert!(resolvable_occurrence(&occurrence));
        occurrence.target = OccurrenceTarget::Resolved {
            symbol: SymbolId::from_bytes([6; 20]),
        };
        for syntax in [
            "rust.value.reference",
            "rust.type_identifier.reference",
            "rust.identifier.call",
            "rust.scoped_call.scoped_call",
            "v.written_call.call",
            "v.identifier.reference",
            "v.type.reference",
            "v.written_import.import",
            "eiffel.written_call.call",
            "eiffel.identifier.reference",
            "verilog.identifier.reference",
            "verilog.type.reference",
            "verilog.written_call.call",
            "systemverilog.identifier.reference",
            "systemverilog.type.reference",
            "systemverilog.written_call.call",
            "eiffel.type.reference",
            "julia.written_call.call",
            "julia.identifier.reference",
            "julia.written_import.import",
            "cmake.command.call",
            "cmake.normal_variable.reference",
            "cmake.written_import.import",
            "assembly.unproven_call.reference",
            "common_lisp.function.scoped_call",
            "scheme.symbol.reference",
            "ocaml.value.reference",
            "ocaml.application.call",
            "ocaml_interface.value.reference",
            "sas.macro_call.reference",
            "apex.unproven_call.reference",
            "pascal.member_reference.reference",
            "glsl.identifier.reference",
            "glsl.member.reference",
            "glsl.unproven_call.reference",
            "glsl.formal_value.reference",
            "glsl.direct_file_function.reference",
            "hlsl.identifier.reference",
            "hlsl.member.reference",
            "hlsl.unproven_call.reference",
            "wgsl.identifier.reference",
            "wgsl.type.reference",
            "wgsl.member.reference",
            "wgsl.unproven_call.reference",
            "xml.end_name.reference",
            "xml.entity_name.reference",
            "dtd.dtd_declared_name.reference",
            "dtd.parameter_entity_name.reference",
        ] {
            occurrence.syntax_kind = syntax.to_owned();
            assert!(
                resolvable_occurrence(&occurrence),
                "the guard does not erase independent target proof"
            );
        }
        occurrence.target = OccurrenceTarget::Candidates {
            symbols: vec![SymbolId::from_bytes([6; 20]), SymbolId::from_bytes([7; 20])],
            total_count: 2,
            completeness: CoverageStatus::Complete,
        };
        for syntax in [
            "rust.value.reference",
            "rust.type_identifier.reference",
            "rust.identifier.call",
            "rust.scoped_call.scoped_call",
            "v.written_call.call",
            "v.identifier.reference",
            "v.type.reference",
            "v.written_import.import",
            "eiffel.written_call.call",
            "eiffel.identifier.reference",
            "verilog.identifier.reference",
            "verilog.type.reference",
            "verilog.written_call.call",
            "systemverilog.identifier.reference",
            "systemverilog.type.reference",
            "systemverilog.written_call.call",
            "eiffel.type.reference",
            "julia.written_call.call",
            "julia.identifier.reference",
            "julia.written_import.import",
            "cmake.command.call",
            "cmake.cache_variable.reference",
            "cmake.environment_variable.reference",
            "scheme.symbol.reference",
            "ocaml.value.reference",
            "ocaml.application.call",
            "ocaml_interface.value.reference",
            "glsl.identifier.reference",
            "glsl.member.reference",
            "glsl.unproven_call.reference",
            "glsl.formal_value.reference",
            "glsl.direct_file_function.reference",
            "hlsl.identifier.reference",
            "hlsl.member.reference",
            "hlsl.unproven_call.reference",
            "wgsl.identifier.reference",
            "wgsl.type.reference",
            "wgsl.member.reference",
            "wgsl.unproven_call.reference",
            "xml.end_name.reference",
            "xml.entity_name.reference",
            "dtd.dtd_declared_name.reference",
            "dtd.parameter_entity_name.reference",
        ] {
            occurrence.syntax_kind = syntax.to_owned();
            if syntax.starts_with("rust.") {
                assert!(
                    !resolvable_occurrence(&occurrence),
                    "Rust written candidates remain unchanged"
                );
            } else {
                assert!(
                    resolvable_occurrence(&occurrence),
                    "independent ambiguity remains eligible"
                );
            }
        }
        occurrence.role = OccurrenceRole::Definition;
        assert!(!resolvable_occurrence(&occurrence));
    }
}

#[cfg(test)]
mod python_parameter_source_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn only_native_certified_python_formal_targets_survive_the_new_label_fence() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"a");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 1).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: "python.parameter_body.reference".to_owned(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        for (label, role) in [
            ("python.parameter_body.reference", OccurrenceRole::Reference),
            (
                "python.parameter_assignment_write.reference",
                OccurrenceRole::Write,
            ),
            ("python.module_read.reference", OccurrenceRole::Reference),
            ("python.local_read.reference", OccurrenceRole::Reference),
            ("python.local_value_read.reference", OccurrenceRole::Read),
            (
                "python.local_callable_read.reference",
                OccurrenceRole::Reference,
            ),
            (
                "python.local_callable_value_read.reference",
                OccurrenceRole::Read,
            ),
            (
                "python.declared_local_callable.call",
                OccurrenceRole::CallSite,
            ),
            (
                "python.comprehension_read.reference",
                OccurrenceRole::Reference,
            ),
            (
                "python.comprehension_value_read.reference",
                OccurrenceRole::Read,
            ),
            (
                "python.comprehension_write.reference",
                OccurrenceRole::Write,
            ),
            (
                "python.local_iteration_read.reference",
                OccurrenceRole::Reference,
            ),
            (
                "python.local_iteration_value_read.reference",
                OccurrenceRole::Read,
            ),
            (
                "python.local_iteration_write.reference",
                OccurrenceRole::Write,
            ),
            (
                "python.local_assignment_write.reference",
                OccurrenceRole::Write,
            ),
            (
                "python.rebound_local_initial_write.reference",
                OccurrenceRole::Write,
            ),
            (
                "python.rebound_local_write.reference",
                OccurrenceRole::Write,
            ),
            (
                "python.enclosing_assignment_write.reference",
                OccurrenceRole::Write,
            ),
            (
                "python.enclosing_assignment_read.reference",
                OccurrenceRole::Reference,
            ),
            (
                "python.enclosing_assignment_value_read.reference",
                OccurrenceRole::Read,
            ),
            (
                "python.module_context_read.reference",
                OccurrenceRole::Reference,
            ),
            (
                "python.module_context_value_read.reference",
                OccurrenceRole::Read,
            ),
            (
                "python.module_context_write.reference",
                OccurrenceRole::Write,
            ),
            (
                "python.global_directive.reference",
                OccurrenceRole::Reference,
            ),
            (
                "python.nonlocal_directive.reference",
                OccurrenceRole::Reference,
            ),
            (
                "python.scope_directive_unavailable.reference",
                OccurrenceRole::Reference,
            ),
            ("python.global_name_read.reference", OccurrenceRole::Read),
            ("python.nonlocal_name_read.reference", OccurrenceRole::Read),
            ("python.global_name_write.reference", OccurrenceRole::Write),
            (
                "python.nonlocal_name_write.reference",
                OccurrenceRole::Write,
            ),
            (
                "python.module_binding_unavailable.reference",
                OccurrenceRole::Reference,
            ),
            (
                "python.module_call_unavailable.call",
                OccurrenceRole::CallSite,
            ),
            (
                "python.local_binding_unavailable.reference",
                OccurrenceRole::Reference,
            ),
            (
                "python.local_call_unavailable.call",
                OccurrenceRole::CallSite,
            ),
            ("python.written_store.reference", OccurrenceRole::Write),
            ("python.receiver_field_read.reference", OccurrenceRole::Read),
            (
                "python.receiver_field_reference.reference",
                OccurrenceRole::Reference,
            ),
            (
                "python.receiver_field_initial_write.reference",
                OccurrenceRole::Write,
            ),
            (
                "python.receiver_field_write.reference",
                OccurrenceRole::Write,
            ),
            (
                "python.written_expression_load.reference",
                OccurrenceRole::Read,
            ),
            ("python.written_name_load.reference", OccurrenceRole::Read),
            (
                "python.augmented_target_load.reference",
                OccurrenceRole::Read,
            ),
            ("python.parameter_callee.call", OccurrenceRole::CallSite),
            ("python.computed_callee.call", OccurrenceRole::CallSite),
            ("python.generic_origin.call", OccurrenceRole::CallSite),
            ("python.returned_function.call", OccurrenceRole::CallSite),
            (
                "python.doctest_returned_function.call",
                OccurrenceRole::CallSite,
            ),
            (
                "python.doctest_generic_origin.call",
                OccurrenceRole::CallSite,
            ),
            ("python.qualified_call.call", OccurrenceRole::CallSite),
            (
                rootlight_adapter_sdk::PYTHON_MODULE_MEMBER_CALL,
                OccurrenceRole::CallSite,
            ),
            ("python.from_import_call.call", OccurrenceRole::CallSite),
            ("python.doctest_callee.call", OccurrenceRole::CallSite),
            (
                "python.doctest_module_callee.call",
                OccurrenceRole::CallSite,
            ),
            ("python.doctest_local_callee.call", OccurrenceRole::CallSite),
            (
                "python.doctest_reference.reference",
                OccurrenceRole::Reference,
            ),
            ("python.doctest_value_read.reference", OccurrenceRole::Read),
            (
                "python.doctest_nested_reference.reference",
                OccurrenceRole::Reference,
            ),
            (
                "python.doctest_nested_value_read.reference",
                OccurrenceRole::Read,
            ),
            (
                "python.doctest_nested_formal_reference.reference",
                OccurrenceRole::Reference,
            ),
            (
                "python.doctest_nested_formal_read.reference",
                OccurrenceRole::Read,
            ),
            ("python.doctest_write.reference", OccurrenceRole::Write),
            (
                "python.doctest_repeated_write.reference",
                OccurrenceRole::Write,
            ),
            (
                "python.class_base.inheritance_use",
                OccurrenceRole::InheritanceUse,
            ),
            (
                "python.type_parameter_use.reference",
                OccurrenceRole::TypeUse,
            ),
            (
                "python.type_parameter_value.reference",
                OccurrenceRole::Reference,
            ),
            (
                "python.type_parameter_value_read.reference",
                OccurrenceRole::Read,
            ),
        ] {
            site.syntax_kind = label.to_owned();
            site.role = role;
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            assert!(!resolvable_occurrence(&site), "{label}");
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site), "{label}");
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site), "{label}");
        }
        site.role = OccurrenceRole::Reference;
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        site.syntax_kind = "python.identifier.reference".to_owned();
        assert!(
            resolvable_occurrence(&site),
            "unrelated generic Python remains unchanged"
        );
    }
}

#[cfg(test)]
mod java_setter_parameter_source_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn only_native_certified_java_setter_formal_targets_survive_the_new_label_fence() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"a");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 1).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: "java.setter_parameter.reference".to_owned(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Candidates {
            symbols: vec![symbol],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Resolved { symbol };
        assert!(resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        site.syntax_kind = "java.identifier.reference".to_owned();
        assert!(
            resolvable_occurrence(&site),
            "unrelated generic Java remains unchanged"
        );
    }
}

#[cfg(test)]
mod go_composite_formal_source_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn only_native_certified_go_composite_formal_targets_survive_the_new_label_fence() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"a");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 1).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: "go.composite_formal_value.reference".to_owned(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Candidates {
            symbols: vec![symbol],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Resolved { symbol };
        assert!(resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        site.syntax_kind = "go.identifier.reference".to_owned();
        assert!(
            resolvable_occurrence(&site),
            "unrelated generic Go remains unchanged"
        );
    }
    #[test]
    fn native_call_argument_labels_refuse_generic_candidates_until_source_owned() {
        for label in [
            "go.call_formal.reference",
            "go.unproven_call_formal.reference",
        ] {
            let repository = RepositoryId::from_bytes([1; 16]);
            let generation = GenerationId::from_bytes([2; 20]);
            let file = FileId::from_bytes([3; 20]);
            let hash = content_hash(b"a");
            let source = SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 0, 1).unwrap(),
                hash,
                None,
            );
            let symbol = SymbolId::from_bytes([6; 20]);
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([4; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role: OccurrenceRole::Reference,
                enclosing: None,
                target: OccurrenceTarget::Unresolved { text_hash: hash },
                syntactic_text_hash: hash,
                syntax_kind: label.to_owned(),
                provenance: FactId::from_bytes([5; 20]),
                confidence: Confidence::new(0).unwrap(),
                evidence: FactEvidence {
                    source: Some(source),
                    derivation: Vec::new(),
                },
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            site.syntax_kind = "go.identifier.reference".to_owned();
            assert!(
                resolvable_occurrence(&site),
                "unrelated generic Go remains unchanged"
            );
        }
    }
}

#[cfg(test)]
mod scheme_direct_call_proof_tests {
    use super::*;
    use rootlight_ids::{FactId, FileId, GenerationId, RepositoryId, SymbolId, content_hash};
    use rootlight_ir::{Confidence, FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn scheme_direct_calls_need_native_proof_before_name_scoring() {
        let hash = content_hash(b"target");
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 6).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::CallSite,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: "scheme.direct_file_call.reference".to_owned(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(1000).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Candidates {
            symbols: vec![symbol],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Resolved { symbol };
        assert!(resolvable_occurrence(&site));
        site.syntax_kind = "python.identifier.reference".to_owned();
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(resolvable_occurrence(&site));
    }
}

#[cfg(test)]
mod astro_template_proof_fence_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn rejected_native_astro_template_targets_never_enter_generic_spelling_selection() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"posts");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 5).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: "astro.template_binding_read.reference".to_owned(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Candidates {
            symbols: vec![symbol],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Resolved { symbol };
        assert!(resolvable_occurrence(&site));
        site.syntax_kind = "typescript.identifier.reference".to_owned();
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(resolvable_occurrence(&site));
        site.syntax_kind = "astro.template_value_read.read".to_owned();
        site.role = OccurrenceRole::Read;
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Candidates {
            symbols: vec![symbol],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Resolved { symbol };
        assert!(resolvable_occurrence(&site));
    }
}

#[cfg(test)]
mod mojo_self_member_source_tests {
    use super::*;
    use rootlight_ids::{FactId, FileId, GenerationId, RepositoryId, SymbolId, content_hash};
    use rootlight_ir::{Confidence, CoverageStatus, FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn unproved_self_member_labels_cannot_borrow_generic_name_candidates() {
        for (label, role) in [
            ("mojo.self_field_read.reference", OccurrenceRole::Read),
            ("mojo.self_method_call.call", OccurrenceRole::CallSite),
        ] {
            let repository = RepositoryId::from_bytes([1; 16]);
            let generation = GenerationId::from_bytes([2; 20]);
            let file = FileId::from_bytes([3; 20]);
            let hash = content_hash(b"data");
            let source = SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 0, 4).unwrap(),
                hash,
                None,
            );
            let symbol = SymbolId::from_bytes([6; 20]);
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([4; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role,
                enclosing: None,
                target: OccurrenceTarget::Unresolved { text_hash: hash },
                syntactic_text_hash: hash,
                syntax_kind: label.into(),
                provenance: FactId::from_bytes([5; 20]),
                confidence: Confidence::new(0).unwrap(),
                evidence: FactEvidence {
                    source: Some(source),
                    derivation: Vec::new(),
                },
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
        }
    }
}

#[cfg(test)]
mod scala_formal_source_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn ordinary_formal_labels_require_native_source_binding() {
        for label in [
            "scala.ordinary_formal.reference",
            "python.module_function.reference",
            "scala.unproven_formal.reference",
            "c.formal_return.reference",
            "gyp.source_path.reference",
            "html.vue_filter_name.reference",
            "vento.filter_name.reference",
        ] {
            let repository = RepositoryId::from_bytes([1; 16]);
            let generation = GenerationId::from_bytes([2; 20]);
            let file = FileId::from_bytes([3; 20]);
            let hash = content_hash(b"value");
            let source = SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 0, 5).unwrap(),
                hash,
                None,
            );
            let symbol = SymbolId::from_bytes([6; 20]);
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([4; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role: if label == "c.formal_return.reference" {
                    OccurrenceRole::Read
                } else {
                    OccurrenceRole::Reference
                },
                enclosing: None,
                target: OccurrenceTarget::Unresolved { text_hash: hash },
                syntactic_text_hash: hash,
                syntax_kind: label.to_owned(),
                provenance: FactId::from_bytes([5; 20]),
                confidence: Confidence::new(0).unwrap(),
                evidence: FactEvidence {
                    source: Some(source),
                    derivation: Vec::new(),
                },
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            site.syntax_kind = "scala.identifier.reference".to_owned();
            assert!(
                resolvable_occurrence(&site),
                "ordinary Scala keeps its existing generic route"
            );
        }
    }
}

#[cfg(test)]
mod ocaml_written_binding_source_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn ocaml_native_certificates_cannot_be_completed_by_generic_candidate_scoring() {
        for (label, role) in [
            ("ocaml.match_formal.reference", OccurrenceRole::Reference),
            ("ocaml.direct_file_call.call", OccurrenceRole::CallSite),
        ] {
            let repository = RepositoryId::from_bytes([1; 16]);
            let generation = GenerationId::from_bytes([2; 20]);
            let file = FileId::from_bytes([3; 20]);
            let hash = content_hash(b"value");
            let source = SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 0, 5).unwrap(),
                hash,
                None,
            );
            let symbol = SymbolId::from_bytes([6; 20]);
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([4; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role,
                enclosing: None,
                target: OccurrenceTarget::Unresolved { text_hash: hash },
                syntactic_text_hash: hash,
                syntax_kind: label.to_owned(),
                provenance: FactId::from_bytes([5; 20]),
                confidence: Confidence::new(0).unwrap(),
                evidence: FactEvidence {
                    source: Some(source),
                    derivation: Vec::new(),
                },
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
        }
    }
}

#[cfg(test)]
mod csharp_formal_source_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn csharp_formal_receiver_labels_require_current_native_source_binding() {
        for label in [
            "csharp.formal_receiver.reference",
            "csharp.unproven_formal.reference",
        ] {
            let repository = RepositoryId::from_bytes([1; 16]);
            let generation = GenerationId::from_bytes([2; 20]);
            let file = FileId::from_bytes([3; 20]);
            let hash = content_hash(b"value");
            let source = SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 0, 5).unwrap(),
                hash,
                None,
            );
            let symbol = SymbolId::from_bytes([6; 20]);
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([4; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role: OccurrenceRole::Reference,
                enclosing: None,
                target: OccurrenceTarget::Unresolved { text_hash: hash },
                syntactic_text_hash: hash,
                syntax_kind: label.to_owned(),
                provenance: FactId::from_bytes([5; 20]),
                confidence: Confidence::new(0).unwrap(),
                evidence: FactEvidence {
                    source: Some(source),
                    derivation: Vec::new(),
                },
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            site.syntax_kind = "csharp.identifier.reference".to_owned();
            assert!(
                resolvable_occurrence(&site),
                "ordinary C# keeps its existing generic route"
            );
        }
    }
}

#[cfg(test)]
mod cpp_formal_source_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn cpp_formal_receiver_labels_require_current_native_source_binding() {
        for label in [
            "cpp.const_formal_receiver.reference",
            "cpp.unproven_const_formal.reference",
        ] {
            let repository = RepositoryId::from_bytes([1; 16]);
            let generation = GenerationId::from_bytes([2; 20]);
            let file = FileId::from_bytes([3; 20]);
            let hash = content_hash(b"value");
            let source = SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 0, 5).unwrap(),
                hash,
                None,
            );
            let symbol = SymbolId::from_bytes([6; 20]);
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([4; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role: OccurrenceRole::Reference,
                enclosing: None,
                target: OccurrenceTarget::Unresolved { text_hash: hash },
                syntactic_text_hash: hash,
                syntax_kind: label.to_owned(),
                provenance: FactId::from_bytes([5; 20]),
                confidence: Confidence::new(0).unwrap(),
                evidence: FactEvidence {
                    source: Some(source),
                    derivation: Vec::new(),
                },
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            site.syntax_kind = "cpp.identifier.reference".to_owned();
            assert!(
                resolvable_occurrence(&site),
                "ordinary C++ keeps its existing generic route"
            );
        }
    }
}

#[cfg(test)]
mod chapel_initializer_source_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn chapel_initializer_and_unproved_names_require_current_native_source_binding() {
        for label in [
            "chapel.formal_initializer.reference",
            "chapel.unresolved_name.reference",
        ] {
            let repository = RepositoryId::from_bytes([1; 16]);
            let generation = GenerationId::from_bytes([2; 20]);
            let file = FileId::from_bytes([3; 20]);
            let hash = content_hash(b"value");
            let source = SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 0, 5).unwrap(),
                hash,
                None,
            );
            let symbol = SymbolId::from_bytes([6; 20]);
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([4; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role: if label == "chapel.formal_initializer.reference" {
                    OccurrenceRole::Read
                } else {
                    OccurrenceRole::Reference
                },
                enclosing: None,
                target: OccurrenceTarget::Unresolved { text_hash: hash },
                syntactic_text_hash: hash,
                syntax_kind: label.to_owned(),
                provenance: FactId::from_bytes([5; 20]),
                confidence: Confidence::new(0).unwrap(),
                evidence: FactEvidence {
                    source: Some(source),
                    derivation: Vec::new(),
                },
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            site.syntax_kind = "csharp.identifier.reference".to_owned();
            assert!(
                resolvable_occurrence(&site),
                "foreign ordinary labels keep their existing generic route"
            );
        }
    }
}

#[cfg(test)]
mod java_local_receiver_source_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn java_local_receiver_labels_require_current_native_source_binding() {
        for label in [
            "java.local_receiver.reference",
            "java.unproven_local_receiver.reference",
        ] {
            let repository = RepositoryId::from_bytes([1; 16]);
            let generation = GenerationId::from_bytes([2; 20]);
            let file = FileId::from_bytes([3; 20]);
            let hash = content_hash(b"value");
            let source = SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 0, 5).unwrap(),
                hash,
                None,
            );
            let symbol = SymbolId::from_bytes([6; 20]);
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([4; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role: OccurrenceRole::Reference,
                enclosing: None,
                target: OccurrenceTarget::Unresolved { text_hash: hash },
                syntactic_text_hash: hash,
                syntax_kind: label.to_owned(),
                provenance: FactId::from_bytes([5; 20]),
                confidence: Confidence::new(0).unwrap(),
                evidence: FactEvidence {
                    source: Some(source),
                    derivation: Vec::new(),
                },
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            site.syntax_kind = "java.identifier.reference".to_owned();
            assert!(
                resolvable_occurrence(&site),
                "ordinary Java keeps its existing generic route"
            );
        }
    }
}

#[cfg(test)]
mod meson_source_owned_tests {
    use super::*;
    use rootlight_ids::{FactId, FileId, GenerationId, RepositoryId, SymbolId, content_hash};
    use rootlight_ir::{Confidence, FactEvidence, SourceRef, SourceSpan};
    #[test]
    fn meson_names_require_the_source_owned_certificate_before_generic_scoring() {
        for label in [
            "meson.adjacent_iterable.reference",
            "meson.unproved_name.reference",
        ] {
            let repository = RepositoryId::from_bytes([1; 16]);
            let generation = GenerationId::from_bytes([2; 20]);
            let file = FileId::from_bytes([3; 20]);
            let hash = content_hash(b"a");
            let source = SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 0, 1).unwrap(),
                hash,
                None,
            );
            let symbol = SymbolId::from_bytes([6; 20]);
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([4; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role: OccurrenceRole::Reference,
                enclosing: None,
                target: OccurrenceTarget::Unresolved { text_hash: hash },
                syntactic_text_hash: hash,
                syntax_kind: label.to_owned(),
                provenance: FactId::from_bytes([5; 20]),
                confidence: Confidence::new(0).unwrap(),
                evidence: FactEvidence {
                    source: Some(source),
                    derivation: Vec::new(),
                },
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            site.syntax_kind = "go.identifier.reference".to_owned();
            assert!(
                resolvable_occurrence(&site),
                "unrelated generic Go remains unchanged"
            );
        }
    }
}

#[cfg(test)]
mod dockerfile_source_owned_tests {
    use super::*;
    use rootlight_ids::{FactId, FileId, GenerationId, RepositoryId, SymbolId, content_hash};
    use rootlight_ir::{Confidence, FactEvidence, SourceRef, SourceSpan};
    #[test]
    fn dockerfile_names_require_the_source_owned_certificate_before_generic_scoring() {
        for label in [
            "dockerfile.copy_from.reference",
            "dockerfile.unproved_copy.reference",
        ] {
            let repository = RepositoryId::from_bytes([1; 16]);
            let generation = GenerationId::from_bytes([2; 20]);
            let file = FileId::from_bytes([3; 20]);
            let hash = content_hash(b"a");
            let source = SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 0, 1).unwrap(),
                hash,
                None,
            );
            let symbol = SymbolId::from_bytes([6; 20]);
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([4; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role: OccurrenceRole::Reference,
                enclosing: None,
                target: OccurrenceTarget::Unresolved { text_hash: hash },
                syntactic_text_hash: hash,
                syntax_kind: label.to_owned(),
                provenance: FactId::from_bytes([5; 20]),
                confidence: Confidence::new(0).unwrap(),
                evidence: FactEvidence {
                    source: Some(source),
                    derivation: Vec::new(),
                },
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            site.syntax_kind = "go.identifier.reference".to_owned();
            assert!(
                resolvable_occurrence(&site),
                "unrelated generic Go remains unchanged"
            );
        }
    }
}

#[cfg(test)]
mod coffeescript_source_owned_tests {
    use super::*;
    use rootlight_ids::{FactId, FileId, GenerationId, RepositoryId, SymbolId, content_hash};
    use rootlight_ir::{Confidence, FactEvidence, SourceRef, SourceSpan};
    #[test]
    fn coffeescript_names_require_the_source_owned_certificate_before_generic_scoring() {
        for label in [
            "coffeescript.unresolved_name.reference",
            "coffeescript.forged_call.reference",
        ] {
            let repository = RepositoryId::from_bytes([1; 16]);
            let generation = GenerationId::from_bytes([2; 20]);
            let file = FileId::from_bytes([3; 20]);
            let hash = content_hash(b"a");
            let source = SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 0, 1).unwrap(),
                hash,
                None,
            );
            let symbol = SymbolId::from_bytes([6; 20]);
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([4; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role: OccurrenceRole::Reference,
                enclosing: None,
                target: OccurrenceTarget::Unresolved { text_hash: hash },
                syntactic_text_hash: hash,
                syntax_kind: label.to_owned(),
                provenance: FactId::from_bytes([5; 20]),
                confidence: Confidence::new(0).unwrap(),
                evidence: FactEvidence {
                    source: Some(source),
                    derivation: Vec::new(),
                },
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            site.syntax_kind = "go.identifier.reference".to_owned();
            assert!(
                resolvable_occurrence(&site),
                "unrelated generic Go remains unchanged"
            );
        }
    }
}
#[cfg(test)]
mod go_written_call_fence_tests {
    use super::*;
    use rootlight_ids::{FactId, FileId, GenerationId, RepositoryId, SymbolId, content_hash};
    use rootlight_ir::{Confidence, FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn written_callee_certificates_need_a_current_binding_before_generic_scoring() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"target");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 6).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        for label in [
            "go.direct_file_function.reference",
            "go.unproven_direct_function.reference",
            "go.unproven_direct_function.call",
            "go.unproven_direct_function.call_name",
        ] {
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([4; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role: OccurrenceRole::CallSite,
                enclosing: None,
                target: OccurrenceTarget::Unresolved { text_hash: hash },
                syntactic_text_hash: hash,
                syntax_kind: label.to_owned(),
                provenance: FactId::from_bytes([5; 20]),
                confidence: Confidence::new(0).unwrap(),
                evidence: FactEvidence {
                    source: Some(source.clone()),
                    derivation: Vec::new(),
                },
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
            site.syntax_kind = "go.identifier.reference".to_owned();
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            assert!(resolvable_occurrence(&site));
        }
    }
}

#[cfg(test)]
mod php_written_call_fence_tests {
    use super::*;
    use rootlight_ids::{FactId, FileId, GenerationId, RepositoryId, SymbolId, content_hash};
    use rootlight_ir::{Confidence, FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn written_callee_certificates_need_a_current_binding_before_generic_scoring() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"target");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 6).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        for label in [
            "php.this_method.reference",
            "php.unproven_this_method.reference",
            "php.unproven_this_method.call",
            "php.unproven_this_method.call_name",
            "php.ordinary_formal.reference",
            "php.ordinary_unproved_variable.reference",
            "php.ordinary_function_call.call",
        ] {
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([4; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role: OccurrenceRole::CallSite,
                enclosing: None,
                target: OccurrenceTarget::Unresolved { text_hash: hash },
                syntactic_text_hash: hash,
                syntax_kind: label.to_owned(),
                provenance: FactId::from_bytes([5; 20]),
                confidence: Confidence::new(0).unwrap(),
                evidence: FactEvidence {
                    source: Some(source.clone()),
                    derivation: Vec::new(),
                },
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
            site.syntax_kind = "php.name.reference".to_owned();
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            assert!(resolvable_occurrence(&site));
        }
    }
}

#[cfg(test)]
mod c_local_address_source_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn c_local_address_requires_native_binding_before_generic_spelling() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"local");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 5).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: "c.local_address.reference".to_owned(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Candidates {
            symbols: vec![symbol],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Resolved { symbol };
        assert!(resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        site.syntax_kind = "c.identifier.reference".to_owned();
        assert!(resolvable_occurrence(&site));
    }
}

#[cfg(test)]
mod powershell_formal_source_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn powershell_formal_labels_require_current_native_source_binding() {
        for label in [
            "powershell.formal_value.reference",
            "powershell.unproven_formal.reference",
        ] {
            let repository = RepositoryId::from_bytes([1; 16]);
            let generation = GenerationId::from_bytes([2; 20]);
            let file = FileId::from_bytes([3; 20]);
            let hash = content_hash(b"value");
            let source = SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 0, 5).unwrap(),
                hash,
                None,
            );
            let symbol = SymbolId::from_bytes([6; 20]);
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([4; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role: OccurrenceRole::Reference,
                enclosing: None,
                target: OccurrenceTarget::Unresolved { text_hash: hash },
                syntactic_text_hash: hash,
                syntax_kind: label.to_owned(),
                provenance: FactId::from_bytes([5; 20]),
                confidence: Confidence::new(0).unwrap(),
                evidence: FactEvidence {
                    source: Some(source),
                    derivation: Vec::new(),
                },
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            site.syntax_kind = "powershell.identifier.reference".to_owned();
            assert!(
                resolvable_occurrence(&site),
                "ordinary PowerShell keeps its existing generic route"
            );
        }
    }
}

#[cfg(test)]
mod idris_source_tests;
#[cfg(test)]
#[path = "engine/sed_source_tests.rs"]
mod sed_source_tests;

#[cfg(test)]
mod agda_rhs_source_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn rhs_reference_namespace_never_uses_generic_spelling_candidates() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"var%");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 4).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: "agda.rhs.reference".to_owned(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Candidates {
            symbols: vec![symbol],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Resolved { symbol };
        assert!(resolvable_occurrence(&site));
    }
}

#[cfg(test)]
mod thinkscript_tests;

#[cfg(test)]
mod typescript_const_fence_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn unproved_const_reference_and_read_never_borrow_a_generic_spelling_target() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"value");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 5).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([4; 20]);
        for (role, syntax) in [
            (
                OccurrenceRole::Reference,
                "typescript.const_value.reference",
            ),
            (OccurrenceRole::Read, "typescript.const_value_read.read"),
            (
                OccurrenceRole::Reference,
                "javascript.const_receiver.reference",
            ),
        ] {
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([5; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role,
                enclosing: None,
                target: OccurrenceTarget::Unresolved { text_hash: hash },
                syntactic_text_hash: hash,
                syntax_kind: syntax.to_owned(),
                provenance: FactId::from_bytes([6; 20]),
                confidence: Confidence::new(1000).unwrap(),
                evidence: FactEvidence {
                    source: Some(source.clone()),
                    derivation: Vec::new(),
                },
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
        }
    }
}

#[cfg(test)]
#[path = "engine/bash_source_tests.rs"]
mod bash_source_tests;

#[cfg(test)]
mod cuda_source_tests;

#[cfg(test)]
mod ruby_receiver_source_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn ruby_receiver_requires_native_binding_before_generic_spelling() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"local");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 5).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: "ruby.lexical_receiver.reference".to_owned(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Candidates {
            symbols: vec![symbol],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Resolved { symbol };
        assert!(resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        site.syntax_kind = "ruby.unproven_receiver.reference".to_owned();
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Candidates {
            symbols: vec![symbol],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        site.syntax_kind = "ruby.identifier.reference".to_owned();
        assert!(resolvable_occurrence(&site));
    }
}

#[cfg(test)]
mod ruby_formal_receiver_source_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn refused_ruby_formal_receivers_never_gain_targets_from_spelling() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"a");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 1).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: "ruby.formal_receiver.reference".to_owned(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        for (label, role) in [
            ("ruby.formal_receiver.reference", OccurrenceRole::Reference),
            (
                "ruby.unproven_formal_receiver.reference",
                OccurrenceRole::Reference,
            ),
        ] {
            site.syntax_kind = label.to_owned();
            site.role = role;
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
        }
        site.role = OccurrenceRole::Reference;
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        site.syntax_kind = "ruby.identifier.reference".to_owned();
        assert!(
            resolvable_occurrence(&site),
            "unrelated generic Ruby remains unchanged"
        );
    }
}

#[cfg(test)]
mod javascript_method_var_source_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn method_var_reference_and_read_require_proof_before_generic_spelling() {
        for (label, role) in [
            ("javascript.method_var.reference", OccurrenceRole::Reference),
            ("javascript.method_var_read.read", OccurrenceRole::Read),
        ] {
            let repository = RepositoryId::from_bytes([1; 16]);
            let generation = GenerationId::from_bytes([2; 20]);
            let file = FileId::from_bytes([3; 20]);
            let hash = content_hash(b"local");
            let source = SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 0, 5).unwrap(),
                hash,
                None,
            );
            let symbol = SymbolId::from_bytes([6; 20]);
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([4; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role,
                enclosing: None,
                target: OccurrenceTarget::Unresolved { text_hash: hash },
                syntactic_text_hash: hash,
                syntax_kind: label.to_owned(),
                provenance: FactId::from_bytes([5; 20]),
                confidence: Confidence::new(0).unwrap(),
                evidence: FactEvidence {
                    source: Some(source),
                    derivation: Vec::new(),
                },
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            site.syntax_kind = "javascript.identifier.reference".to_owned();
            site.role = OccurrenceRole::Reference;
            assert!(resolvable_occurrence(&site));
        }
    }
}

#[cfg(test)]
mod javascript_default_class_export_source_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn default_class_export_reference_requires_proof_before_generic_spelling() {
        let label = "javascript.default_class_export.reference";
        let role = OccurrenceRole::Reference;
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"local");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 5).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: label.to_owned(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Candidates {
            symbols: vec![symbol],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Resolved { symbol };
        assert!(resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        site.syntax_kind = "javascript.identifier.reference".to_owned();
        site.role = OccurrenceRole::Reference;
        assert!(resolvable_occurrence(&site));
    }
}

#[cfg(test)]
mod html_closing_tag_source_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn closing_tag_labels_require_native_binding_before_generic_spelling() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"a");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 1).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: "html.closing_tag.reference".to_owned(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        for (label, role) in [
            ("html.closing_tag.reference", OccurrenceRole::Reference),
            (
                "html.closing_tag_unproved.reference",
                OccurrenceRole::Reference,
            ),
        ] {
            site.syntax_kind = label.to_owned();
            site.role = role;
            site.target = OccurrenceTarget::Unresolved { text_hash: hash };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Candidates {
                symbols: vec![symbol],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            };
            assert!(!resolvable_occurrence(&site));
            site.target = OccurrenceTarget::Resolved { symbol };
            assert!(resolvable_occurrence(&site));
        }
        site.role = OccurrenceRole::Reference;
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        site.syntax_kind = "html.ordinary_reference.reference".to_owned();
        assert!(
            resolvable_occurrence(&site),
            "unrelated generic resolution remains unchanged"
        );
    }
}

#[cfg(test)]
mod liquid_local_value_proof_fence_tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};
    use rootlight_ir::{FactEvidence, SourceRef, SourceSpan};

    #[test]
    fn rejected_native_liquid_local_value_targets_never_enter_generic_spelling_selection() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let hash = content_hash(b"posts");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 5).unwrap(),
            hash,
            None,
        );
        let symbol = SymbolId::from_bytes([6; 20]);
        let mut site = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Read,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: "liquid.loop_value.reference".to_owned(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Candidates {
            symbols: vec![symbol],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Resolved { symbol };
        assert!(resolvable_occurrence(&site));
        site.syntax_kind = "typescript.identifier.reference".to_owned();
        site.target = OccurrenceTarget::Unresolved { text_hash: hash };
        assert!(resolvable_occurrence(&site));
        site.syntax_kind = "liquid.runtime_value_unavailable.reference".to_owned();
        site.role = OccurrenceRole::Read;
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Candidates {
            symbols: vec![symbol],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        };
        assert!(!resolvable_occurrence(&site));
        site.target = OccurrenceTarget::Resolved { symbol };
        assert!(resolvable_occurrence(&site));
    }
}
