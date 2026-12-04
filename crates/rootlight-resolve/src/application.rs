//! Provenance-aware application of semantic decisions to normalized IR.
//!
//! Application recomputes every changed occurrence or relation identity and
//! fails closed when an existing derived-fact chain would require a wider
//! identity cascade than this resolver stage owns.

mod typescript_aliased_imports;
mod typescript_application;
mod typescript_export_equals;
mod typescript_jsx;
mod typescript_keys;
mod typescript_library_keys;
mod typescript_local_keys;
mod typescript_package_globals;
mod typescript_property;
mod typescript_umd;

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
};

use rootlight_cancel::Cancellation;
use rootlight_ids::{ContentHash, FactId, SymbolId, content_hash};
use rootlight_ir::{
    AnalysisTier, BuildContextIdentity, Confidence, ContainerRef, EntityFlag, EntityKind,
    EvidenceKind, ExtensionSupport, FactEvidence, FactRef, GenerationNeutralFactIdIndex,
    IrDocumentUsage, IrDocumentValidationError, IrLimits, NormalizedIrDocument,
    NormalizedRebindError, OccurrenceRecord, OccurrenceRole, OccurrenceTarget, ProducerIdentity,
    ProducerKind, ProvenanceRecord, RelationEndpoint, RelationPredicate, RelationRecord, SourceRef,
    SourceSpan, canonicalize_ir_document, derive_occurrence_record_id, derive_provenance_record_id,
    derive_relation_record_id, validate_ir_document,
};

use crate::{
    AppliedResolution, RESOLVER_PROVIDER_NAME, RESOLVER_PROVIDER_VERSION, ResolutionDecision,
    ResolutionEngine, ResolutionError, ResolutionOutcome, ResolutionRule, ResolverFactContext,
    engine::{
        CandidateIndex, ResolutionContextKey, ResolutionMemo, ResolutionWorkBudget,
        ResolutionWorkMode,
    },
    typescript::{BindingSites, SelectedBindings, package_globals},
};

#[derive(Default)]
struct ResolutionSources<'source, 'input> {
    classic: &'input [crate::ClassicProjectSource<'source>],
    native: &'input [crate::NativeClassicProject],
    cxx: &'input [crate::CxxContextInput<'source>],
}

pub(crate) fn resolve_typescript_import(
    engine: &ResolutionEngine,
    occurrence: &OccurrenceRecord,
    lookup: &CandidateIndex<'_>,
) -> Result<ResolutionDecision, ResolutionError> {
    let declined = lookup.typescript.resolve(occurrence);
    let Some(envelope) = lookup.typescript.source_import(&occurrence.source) else {
        return Ok(declined);
    };
    if occurrence.provenance == envelope.provenance {
        return Ok(declined);
    }
    let Some(proof) = lookup.provenance.get(&occurrence.provenance).copied() else {
        return Ok(declined);
    };
    if !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
        || occurrence.confidence.get() != 900
        || occurrence.evidence.source.as_ref() != Some(&occurrence.source)
        || derive_occurrence_record_id(occurrence).ok() != Some(occurrence.id)
        || proof.producer_kind != ProducerKind::Rule
        || proof.producer != resolver_producer(engine.limits, &engine.policy)?
        || !matches!(
            proof.rule.as_deref(),
            Some(
                crate::typescript::RULE
                    | crate::typescript::CONFIGURED_RULE
                    | crate::typescript::COMPILER_RULE
            )
        )
        || !proof
            .derivation_parents
            .contains(&FactRef::Fact(envelope.id))
        || derive_provenance_record_id(proof).ok() != Some(proof.id)
    {
        return Ok(declined);
    }
    // Read-only resolution has no invalidation phase. Reconstruct syntax only
    // after authenticating its old derivation, then check the current recipe.
    let mut native = occurrence.clone();
    native.provenance = envelope.provenance;
    native.target = OccurrenceTarget::Unresolved {
        text_hash: native.syntactic_text_hash,
    };
    native.id = derive_occurrence_record_id(&native).map_err(ResolutionError::FactIdentity)?;
    let mut selected = lookup.typescript.resolve(&native);
    if !matches!(selected.outcome, ResolutionOutcome::Resolved { .. })
        || build_provenance(
            lookup,
            &native,
            &selected,
            &proof.producer,
            ResolverFactContext::new(proof.binary_digest),
            None,
        )? != *proof
    {
        return Ok(declined);
    }
    selected.occurrence = occurrence.id;
    Ok(selected)
}

fn prepare_typescript(
    document: &NormalizedIrDocument,
    work: &mut ResolutionWorkBudget,
    cancellation: &Cancellation,
) -> Result<crate::typescript::Preparation, ResolutionError> {
    crate::typescript::Preparation::build_with_preflight(
        &document.extensions,
        &document.occurrences,
        cancellation,
        |required| work.consume_many(required),
    )
}

struct AppliedTypeScriptSources {
    decisions: Vec<ResolutionDecision>,
    pending: usize,
    assignments: Vec<typescript_property::SelectedAssignment>,
    package_globals: package_globals::Selection,
}

fn apply_typescript_sources(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    preparation: (
        &mut ResolutionWorkBudget,
        &mut crate::typescript::Preparation,
        BindingSites,
    ),
    limits: &IrLimits,
    bounded: bool,
    cancellation: &Cancellation,
) -> Result<AppliedTypeScriptSources, ResolutionError> {
    let (work, preparation, sites) = preparation;
    let sites = preparation.admit_bindings(sites.without_aliased_imports());
    if preparation.extensions.has_shared_selections()
        || (sites.active() && preparation.extensions.selection_families() != 0)
    {
        let required = crate::typescript::selected_work(document, &preparation.extensions, sites)?;
        if !bounded || required <= work.remaining() {
            work.consume_many(required)?;
            let mut selected = crate::typescript::select_shared(
                document,
                preparation,
                work,
                bounded,
                sites,
                cancellation,
            )?;
            // Compiler application rewrites its own occurrence edges. Project
            // file imports keep the file's derivation provenance and endpoints.
            preparation.retain_project_imports(&mut selected.bindings);
            if !selected.library.is_empty() {
                typescript_library_keys::apply_selected(
                    document,
                    producer,
                    context,
                    selected.library,
                    limits,
                    cancellation,
                )?;
            }
            let mut decisions = Vec::new();
            if !selected.local.is_empty() {
                decisions = typescript_local_keys::apply_selected(
                    document,
                    producer,
                    context,
                    preparation,
                    selected.local,
                    limits,
                    cancellation,
                )?;
            }
            if !selected.jsx.is_empty() {
                decisions.extend(typescript_jsx::apply_selected(
                    document,
                    producer,
                    context,
                    preparation,
                    selected.jsx,
                    limits,
                    cancellation,
                )?);
            }
            let properties = if selected.property.is_empty() {
                typescript_property::AppliedProperties::default()
            } else {
                typescript_property::apply_selected(
                    document,
                    producer,
                    context,
                    preparation,
                    selected.property,
                    limits,
                    cancellation,
                )?
            };
            decisions.extend(properties.decisions);
            let (binding_pending, package_globals) = apply_typescript_bindings(
                document,
                producer,
                context,
                selected.bindings,
                &mut decisions,
                limits,
                cancellation,
            )?;
            return Ok(AppliedTypeScriptSources {
                decisions,
                pending: binding_pending,
                assignments: properties.assignments,
                package_globals,
            });
        }
    }
    // A shared full pass may not fit although its first certified stage does.
    // Keep that bounded admission order and charge the separate work performed.
    let library_required =
        crate::typescript::library_keys::required_work(document, &preparation.extensions)?;
    let before_library = work.consumed();
    typescript_library_keys::apply(
        document,
        producer,
        context,
        (&mut *work, &*preparation),
        limits,
        bounded,
        cancellation,
    )?;
    let library_pending = library_required.saturating_sub(work.consumed() - before_library);
    let local_required =
        crate::typescript::local_keys::required_work(document, &preparation.extensions)?;
    let before_local = work.consumed();
    let mut local_decisions = typescript_local_keys::apply(
        document,
        producer,
        context,
        (&mut *work, &mut *preparation),
        limits,
        bounded,
        cancellation,
    )?;
    let local_pending = local_required.saturating_sub(work.consumed() - before_local);
    let jsx_required = crate::typescript::jsx::required_work(document, &preparation.extensions)?;
    let before_jsx = work.consumed();
    let decisions = typescript_jsx::apply(
        document,
        producer,
        context,
        (&mut *work, &mut *preparation),
        limits,
        bounded,
        cancellation,
    )?;
    let jsx_pending = jsx_required.saturating_sub(work.consumed() - before_jsx);
    local_decisions.extend(decisions);
    let (properties, property_pending) = typescript_property::apply(
        document,
        producer,
        context,
        (&mut *work, &mut *preparation),
        limits,
        bounded,
        cancellation,
    )?;
    local_decisions.extend(properties.decisions);
    let mut bindings = crate::typescript::select_bindings(
        document,
        preparation,
        sites,
        work,
        bounded,
        None,
        cancellation,
    )?;
    preparation.retain_project_imports(&mut bindings);
    let (binding_pending, package_globals) = apply_typescript_bindings(
        document,
        producer,
        context,
        bindings,
        &mut local_decisions,
        limits,
        cancellation,
    )?;
    let pending = library_pending
        .checked_add(property_pending)
        .and_then(|work| work.checked_add(jsx_pending))
        .and_then(|work| work.checked_add(local_pending))
        .and_then(|work| work.checked_add(binding_pending))
        .ok_or(ResolutionError::CountOverflow)?;
    Ok(AppliedTypeScriptSources {
        decisions: local_decisions,
        pending,
        assignments: properties.assignments,
        package_globals,
    })
}

fn apply_typescript_bindings(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    bindings: SelectedBindings,
    decisions: &mut Vec<ResolutionDecision>,
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<(usize, package_globals::Selection), ResolutionError> {
    decisions.extend(typescript_umd::apply_selected(
        document,
        producer,
        context,
        bindings.umd,
        typescript_umd::TYPE_MEMBER,
        limits,
        cancellation,
    )?);
    decisions.extend(typescript_export_equals::apply_selected(
        document,
        producer,
        context,
        bindings.export_equals,
        limits,
        cancellation,
    )?);
    decisions.extend(typescript_umd::apply_selected(
        document,
        producer,
        context,
        bindings.constructor_alias,
        typescript_umd::CONSTRUCTOR_ALIAS,
        limits,
        cancellation,
    )?);
    Ok((bindings.pending, bindings.package_globals))
}

fn apply_typescript_assignments_and_package_globals(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    assignments: Vec<typescript_property::SelectedAssignment>,
    (package_globals, watch_aliases, direct_diagnostics): (
        package_globals::Selection,
        Option<&crate::typescript::Preparation>,
        bool,
    ),
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<
    (
        Vec<ResolutionDecision>,
        typescript_package_globals::CommittedGraph,
    ),
    ResolutionError,
> {
    // The new Reference family must yield the remaining IR budget to the
    // assignments that were already admitted before package globals existed.
    let mut decisions = typescript_property::apply_assignments(
        document,
        producer,
        context,
        assignments,
        limits,
        cancellation,
    )?;
    let (package_decisions, usage) = typescript_package_globals::apply_selected(
        document,
        producer,
        context,
        package_globals,
        limits,
        (watch_aliases, direct_diagnostics),
        cancellation,
    )?;
    decisions.extend(package_decisions);
    Ok((decisions, usage))
}

#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DirectAugmentationStage {
    LegacyParentDebit,
    LegacySelection,
    LegacyRewrite,
    InitialDirectRowsNotAdmitted,
    InitialCensusUnavailable,
    InitialCensusStale,
    ParentCustodyUnavailable,
    PostLegacyUsageUnavailable,
    ParentDebit,
    BindingSitesUnavailable,
    ResealedCensusUnavailable,
    EntitySlotsUnavailable,
    CachedCaptureUnavailable,
    CompilerAdmissionUnavailable,
    CaptureChunksUnavailable,
    CompilerHeaderUnavailable,
    FrameDebit,
    RowWorkAdmission,
    CurrentInputFrame,
    ApplicableProgramFrame,
    WatchedBindings,
    SparseOccurrenceRead,
    SparseRelationRead,
    NativeProofSelection,
    SparseOrdinals,
    SparseOrdinalsUnavailable,
    RewritePlan,
    RewriteIdentity,
    ParentDependencies,
    ProjectedUsage,
    FinalRewriteDebit,
    Applied,
}

struct DirectAugmentationTrace {
    late_entry_remaining: usize,
    before_direct_remaining: usize,
    legacy_proof_count: usize,
    legacy_sparse_rewrite: bool,
    selected_proof_count: Option<usize>,
}

impl DirectAugmentationTrace {
    fn enabled() -> bool {
        std::env::var_os("ROOTLIGHT_TYPESCRIPT_DIRECT_AUGMENTATION_DIAGNOSTICS").as_deref()
            == Some(std::ffi::OsStr::new("1"))
    }

    fn start(work: &ResolutionWorkBudget, enabled: bool) -> Option<Self> {
        enabled.then(|| Self {
            late_entry_remaining: work.remaining(),
            before_direct_remaining: work.remaining(),
            legacy_proof_count: 0,
            legacy_sparse_rewrite: false,
            selected_proof_count: None,
        })
    }

    fn finish(
        &self,
        stage: DirectAugmentationStage,
        outcome: &str,
        work: &ResolutionWorkBudget,
        refused_minimum: Option<usize>,
    ) {
        use std::io::Write as _;

        let Ok(mut line) = serde_json::to_vec(&serde_json::json!({
            "schema": "rootlight.typescript-direct-augmentation/1",
            "stage": stage,
            "outcome": outcome,
            "work_limit": work.consumed() + work.remaining(),
            "late_entry_remaining": self.late_entry_remaining,
            "before_direct_remaining": self.before_direct_remaining,
            "after_direct_remaining": work.remaining(),
            "refused_minimum": refused_minimum,
            "legacy_proof_count": self.legacy_proof_count,
            "legacy_sparse_rewrite": self.legacy_sparse_rewrite,
            "selected_proof_count": self.selected_proof_count,
        })) else {
            return;
        };
        if line.len() < 1024 {
            line.push(b'\n');
            let _ = std::io::stderr().lock().write_all(&line);
        }
    }
}

fn apply_aliased_imports_late(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    (sites, preparation, work, direct_diagnostics): (
        BindingSites,
        &crate::typescript::Preparation,
        &mut ResolutionWorkBudget,
        bool,
    ),
    limits: &IrLimits,
    mut package: typescript_package_globals::CommittedGraph,
    cancellation: &Cancellation,
) -> Result<Option<typescript_aliased_imports::RewrittenFactIds>, ResolutionError> {
    use DirectAugmentationStage as Stage;

    let mut trace = DirectAugmentationTrace::start(work, direct_diagnostics);
    let report_legacy_failure = |trace: &Option<DirectAugmentationTrace>,
                                 stage,
                                 work: &ResolutionWorkBudget,
                                 error: &ResolutionError| {
        if let Some(trace) = trace {
            let outcome = match error {
                ResolutionError::WorkLimit { .. } => "work_limit",
                ResolutionError::UnsupportedIdentityRemap => "identity_refused",
                _ => "error",
            };
            trace.finish(stage, outcome, work, None);
        }
    };
    work.consume_many(package.alias_parents.work)
        .inspect_err(|error| {
            report_legacy_failure(&trace, Stage::LegacyParentDebit, work, error)
        })?;
    let selection = crate::typescript::select_aliased_imports_late(
        document,
        work,
        (sites, preparation),
        (
            package.alias_relations.as_ref(),
            package.capture_chunks.as_ref(),
            package.entity_slots.as_ref(),
        ),
        cancellation,
    )
    .inspect_err(|error| report_legacy_failure(&trace, Stage::LegacySelection, work, error))?;
    let had_legacy_proofs = !selection.proofs.is_empty();
    if let Some(trace) = &mut trace {
        trace.legacy_proof_count = selection.proofs.len();
    }
    let legacy_provenance_start = document.provenance.len();
    let direct_relations = package.direct_relations.take();
    let initial_stage = if !selection.has_direct_rows {
        Stage::InitialDirectRowsNotAdmitted
    } else if let Some(census) = &direct_relations {
        if !census.ready(document) {
            Stage::InitialCensusStale
        } else if package.direct_parents.is_none() {
            Stage::ParentCustodyUnavailable
        } else {
            Stage::ParentDebit
        }
    } else {
        Stage::InitialCensusUnavailable
    };
    let direct = direct_relations.filter(|_| matches!(initial_stage, Stage::ParentDebit));
    let unchanged_usage = if direct.is_some() && !had_legacy_proofs {
        package.usage.clone()
    } else {
        None
    };
    let mut aliases = typescript_aliased_imports::apply_selected(
        document,
        producer,
        context,
        (selection, package.alias_relations.as_ref()),
        (limits, package.usage, package.alias_parents),
        work,
        cancellation,
    )
    .inspect_err(|error| report_legacy_failure(&trace, Stage::LegacyRewrite, work, error))?;
    if let Some(trace) = &mut trace {
        trace.before_direct_remaining = work.remaining();
        trace.legacy_sparse_rewrite = aliases.is_some();
    }
    let Some((mut census, custody)) = direct.zip(package.direct_parents) else {
        if let Some(trace) = &trace {
            trace.finish(initial_stage, "unavailable", work, None);
        }
        return Ok(aliases);
    };
    let usage = aliases
        .as_ref()
        .map(|rewrite| rewrite.usage.clone())
        .or(unchanged_usage);
    let Some(usage) = usage else {
        if let Some(trace) = &trace {
            trace.finish(Stage::PostLegacyUsageUnavailable, "unavailable", work, None);
        }
        return Ok(aliases);
    };
    // Sparse legacy writes preserve unaffected slot ordinals and append only owned edges and provenance.
    // The direct verifier still pins every watched row and checks the two transactions' fact identities.
    census.seal(document);
    let stage = Cell::new(Stage::ParentDebit);
    let result = (|| {
        work.consume_many(custody.work)?;
        let direct = crate::typescript::select_direct_augmented_imports_late(
            document,
            (&mut *work, &stage),
            (sites, preparation),
            (
                &census,
                package.capture_chunks.as_ref(),
                package.entity_slots.as_ref(),
                &custody.native_producers,
            ),
            cancellation,
        )?;
        if let Some(trace) = &mut trace {
            trace.selected_proof_count = Some(direct.proofs.len());
        }
        let witnesses = typescript_aliased_imports::DirectRewrite {
            census: &census,
            custody: &custody,
            legacy: aliases.as_ref(),
            legacy_provenance_start,
            stage: &stage,
        };
        typescript_aliased_imports::apply_direct_sparse(
            document,
            producer,
            context,
            (direct, witnesses),
            (limits, usage),
            work,
            cancellation,
        )
    })();
    let refused_minimum = if matches!(&result, Err(ResolutionError::WorkLimit { .. })) {
        work.take_refused_minimum()
    } else {
        None
    };
    if let Some(trace) = &trace {
        let (stage, outcome) = match &result {
            Ok(Some(_)) => (Stage::Applied, "applied"),
            Ok(None) => (stage.get(), "not_applied"),
            Err(ResolutionError::WorkLimit { .. }) => (stage.get(), "work_limit"),
            Err(ResolutionError::UnsupportedIdentityRemap) => (stage.get(), "identity_refused"),
            Err(_) => (stage.get(), "error"),
        };
        trace.finish(stage, outcome, work, refused_minimum);
    }
    match result {
        Ok(Some(direct)) => {
            if let Some(legacy) = &mut aliases {
                legacy.retired.extend(direct.retired);
                legacy.introduced.extend(direct.introduced);
                legacy.usage = direct.usage;
            } else {
                aliases = Some(direct);
            }
        }
        Err(ResolutionError::WorkLimit { .. } | ResolutionError::UnsupportedIdentityRemap)
        | Ok(None) => {}
        Err(error) => return Err(error),
    }
    Ok(aliases)
}

fn canonicalize_after_alias_rewrite(
    document: NormalizedIrDocument,
    limits: &IrLimits,
    rewrite: Option<typescript_aliased_imports::RewrittenFactIds>,
) -> Result<NormalizedIrDocument, ResolutionError> {
    let extensions = ExtensionSupport::default();
    if let Some(ids) = rewrite {
        rootlight_ir::canonicalize_ir_document_after_fact_rewrite(
            document,
            limits,
            &extensions,
            &ids.retired,
            &ids.introduced,
        )
    } else {
        canonicalize_ir_document(document, limits, &extensions)
    }
    .map_err(ResolutionError::InvalidDocument)
}

fn account_aliased_import_work(
    estimate: &mut crate::ResolutionWorkEstimate,
    before: usize,
    work: &mut ResolutionWorkBudget,
    outcome: Result<(), ResolutionError>,
    bounded: bool,
) -> Result<(), ResolutionError> {
    let consumed = work.consumed();
    if consumed != before {
        // The late pass shares the earlier budget. An unused part of the
        // inherited estimate is not another debit.
        estimate.required = estimate.required.max(consumed);
    }
    match outcome {
        Err(ResolutionError::WorkLimit { maximum }) if bounded => {
            let minimum = work
                .take_refused_minimum()
                .or_else(|| maximum.checked_add(1))
                .ok_or(ResolutionError::CountOverflow)?;
            estimate.required = estimate.required.max(minimum);
            Ok(())
        }
        result => result,
    }
}

#[test]
fn late_alias_estimate_uses_the_shared_counter_and_exact_failed_debit() {
    let mut work = ResolutionWorkBudget::new(100);
    work.consume_many(70).unwrap();
    let before = work.consumed();
    let mut estimate = crate::ResolutionWorkEstimate {
        required: 95,
        limit: 100,
    };
    work.consume_many(10).unwrap();
    account_aliased_import_work(&mut estimate, before, &mut work, Ok(()), true).unwrap();
    assert_eq!(estimate.required, 95);
    assert!(estimate.fits());
    let refusal = work.consume_many(21);
    account_aliased_import_work(&mut estimate, before, &mut work, refusal, true).unwrap();
    assert_eq!(estimate.required, 101);
    assert!(!estimate.fits());
    assert_eq!(work.consumed(), 80);
}

impl ResolutionEngine {
    /// Applies semantic decisions to a normalized IR document.
    ///
    /// Exact decisions emit their role-specific relation; proven implicit
    /// getter reads also emit a call. Ambiguous calls emit
    /// only [`RelationPredicate::DispatchCandidate`]; other ambiguous sites
    /// retain their candidates exclusively in [`OccurrenceTarget::Candidates`].
    ///
    /// # Errors
    ///
    /// Returns [`ResolutionError`] when resolution, provenance construction,
    /// identity remapping, or final normalized-IR validation fails.
    pub fn apply(
        &self,
        mut document: NormalizedIrDocument,
        context: ResolverFactContext,
        cancellation: &Cancellation,
    ) -> Result<AppliedResolution, ResolutionError> {
        let ir_limits = IrLimits::default();
        typescript_local_keys::invalidate(&mut document, cancellation)?;
        typescript_library_keys::invalidate(&mut document, cancellation)?;
        typescript_jsx::invalidate(&mut document, cancellation)?;
        typescript_property::invalidate(&mut document, cancellation)?;
        typescript_umd::invalidate(&mut document, cancellation)?;
        typescript_package_globals::invalidate(&mut document, cancellation)?;
        let owns_aliased_import =
            typescript_export_equals::invalidate(&mut document, cancellation)?;
        let mut work = ResolutionWorkBudget::new(self.limits.work_limit());
        if owns_aliased_import {
            typescript_aliased_imports::invalidate(&mut document, &mut work, cancellation)?;
        }
        validate_ir_document(&document, &ir_limits, &ExtensionSupport::default())
            .map_err(ResolutionError::InvalidDocument)?;
        self.invalidate_perl_package_targets(&mut document, context, cancellation)?;
        typescript_application::invalidate(&mut document, cancellation)?;
        let binding_sites = invalidate_typescript_spelling_candidates(&mut document, cancellation)?;
        let producer = resolver_producer(self.limits, &self.policy)?;
        let mut typescript_preparation = prepare_typescript(&document, &mut work, cancellation)?;
        let typed = apply_typescript_sources(
            &mut document,
            &producer,
            context,
            (&mut work, &mut typescript_preparation, binding_sites),
            &ir_limits,
            false,
            cancellation,
        )?;
        let package_reserved = typescript_package_globals::reserved(&typed.package_globals);
        let mut output_budget = OutputRecordBudget::from_document(&document, &ir_limits);
        let (mut batch, mut work) = self.resolve_with_budget_and_source_occurrences(
            &document,
            cancellation,
            work,
            Some(&typescript_preparation),
            &package_reserved,
        )?;
        let lookup = CandidateIndex::build_with_source_occurrences(
            &document.files,
            &document.entities,
            &document.provenance,
            &document.extensions,
            &document.coverage_records,
            (
                &document.occurrences,
                &document.relations,
                Some(&typescript_preparation),
            ),
            cancellation,
        )?;
        let occurrence_indexes = document
            .occurrences
            .iter()
            .enumerate()
            .map(|(index, occurrence)| (occurrence.id, index))
            .collect::<BTreeMap<_, _>>();
        let mut occurrence_remap = BTreeMap::new();
        let mut new_provenance = Vec::new();
        let mut known_provenance = document
            .provenance
            .iter()
            .map(|record| record.id)
            .collect::<BTreeSet<_>>();
        for decision in &batch.decisions {
            cancellation.check()?;
            if matches!(decision.outcome, ResolutionOutcome::Unresolved { .. })
                && decision.explanation.rule != ResolutionRule::TypeScriptCompilerAmbientPartial
            {
                continue;
            }
            let index = *occurrence_indexes
                .get(&decision.occurrence)
                .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
            let provenance = build_provenance(
                &lookup,
                &document.occurrences[index],
                decision,
                &producer,
                context,
                None,
            )?;
            let provenance_id = provenance.id;
            if known_provenance.insert(provenance_id) {
                output_budget.reserve_provenance()?;
                new_provenance.push(provenance);
            }

            let semantics = relation_semantics(&document.occurrences[index], decision, &lookup);
            let occurrence = &mut document.occurrences[index];
            let old_id = occurrence.id;
            apply_target(occurrence, decision);
            occurrence.provenance = provenance_id;
            // Candidate identities already live in the target and resolver
            // provenance. Repeating them in occurrence evidence multiplies
            // storage without adding an independent derivation edge.
            occurrence.id =
                derive_occurrence_record_id(occurrence).map_err(ResolutionError::FactIdentity)?;
            occurrence_remap.insert(old_id, occurrence.id);
            append_relation_specs(
                occurrence,
                decision,
                semantics,
                &mut document.relations,
                &mut output_budget,
                cancellation,
            )?;
        }
        drop(lookup);
        document.provenance.append(&mut new_provenance);

        let (assignments, assignment_work) = remap_resolution_output(
            &mut document,
            &occurrence_remap,
            typed.assignments,
            cancellation,
        )?;
        reconcile_perl_target_gaps(&mut document, cancellation)?;
        reconcile_rust_target_gaps(&mut document, cancellation)?;
        reconcile_fsharp_target_gaps(&mut document, cancellation)?;
        reconcile_groovy_import_gaps(&mut document, cancellation)?;
        reconcile_elm_import_relations(&mut document, cancellation)?;
        reconcile_elm_import_gaps(&mut document, cancellation)?;
        typescript_application::reconcile(&mut document, cancellation)?;
        work.consume_many(assignment_work.total()?)?;
        batch.decisions.extend(typed.decisions);
        let late_sites = typescript_preparation.admit_bindings(binding_sites);
        let direct_diagnostics = DirectAugmentationTrace::enabled();
        let (decisions, package) = apply_typescript_assignments_and_package_globals(
            &mut document,
            &producer,
            context,
            assignments,
            (
                typed.package_globals,
                late_sites
                    .has_aliased_imports()
                    .then_some(&typescript_preparation),
                direct_diagnostics,
            ),
            &ir_limits,
            cancellation,
        )?;
        batch.decisions.extend(decisions);
        let rewrite = apply_aliased_imports_late(
            &mut document,
            &producer,
            context,
            (
                late_sites,
                &typescript_preparation,
                &mut work,
                direct_diagnostics,
            ),
            &ir_limits,
            package,
            cancellation,
        )?;
        batch
            .decisions
            .sort_unstable_by_key(|decision| decision.occurrence);
        let document = canonicalize_after_alias_rewrite(document, &ir_limits, rewrite)?;

        Ok(AppliedResolution { document, batch })
    }

    /// Applies semantic resolution without retaining a repository-sized
    /// explanation batch.
    ///
    /// This path preserves the same targets, provenance, relations, and
    /// canonical identities as [`Self::apply`], but streams one decision at a
    /// time so substantial repositories do not duplicate every candidate and
    /// rejection explanation in memory.
    ///
    /// # Errors
    ///
    /// Returns [`ResolutionError`] under the same validation, resolution,
    /// provenance, remapping, cancellation, and canonicalization conditions as
    /// [`Self::apply`].
    pub fn apply_document(
        &self,
        document: NormalizedIrDocument,
        context: ResolverFactContext,
        cancellation: &Cancellation,
    ) -> Result<NormalizedIrDocument, ResolutionError> {
        self.apply_document_with_work_selection(
            document,
            context,
            cancellation,
            false,
            ResolutionSources::default(),
        )
        .map(|(document, _)| document)
    }

    /// Applies as many semantic decisions as fit the operation-wide work limit.
    ///
    /// Sites requiring fewer same-name candidate inspections are selected
    /// first. Reusable contexts are selected together by their amortized work,
    /// with physical source and local scoring evidence as a generation-independent
    /// tie-breaker. Indistinguishable equal-cost contexts are admitted together.
    /// The returned estimate always describes the complete pass, so callers can
    /// explicitly mark facts that remain bounded.
    ///
    /// # Errors
    ///
    /// Returns [`ResolutionError`] when validation, bounded application,
    /// provenance construction, identity remapping, or canonicalization fails.
    pub fn apply_document_bounded(
        &self,
        document: NormalizedIrDocument,
        context: ResolverFactContext,
        cancellation: &Cancellation,
    ) -> Result<(NormalizedIrDocument, crate::ResolutionWorkEstimate), ResolutionError> {
        self.apply_document_with_work_selection(
            document,
            context,
            cancellation,
            true,
            ResolutionSources::default(),
        )
    }

    /// Resolves native facts with exact retained classic BASIC project sources.
    ///
    /// Membership is read only from indexed declarative project files; source
    /// bytes must match the generation. Missing context never enables name scoring.
    ///
    /// # Errors
    /// Returns [`ResolutionError`] for invalid source identity or the same bounded
    /// validation, application and cancellation failures as [`Self::apply_document_bounded`].
    pub fn apply_document_bounded_with_classic_sources(
        &self,
        document: NormalizedIrDocument,
        context: ResolverFactContext,
        sources: &[crate::ClassicProjectSource<'_>],
        cancellation: &Cancellation,
    ) -> Result<(NormalizedIrDocument, crate::ResolutionWorkEstimate), ResolutionError> {
        self.apply_document_with_work_selection(
            document,
            context,
            cancellation,
            true,
            ResolutionSources {
                classic: sources,
                ..Default::default()
            },
        )
    }

    /// Resolves classic project facts with additional host-verified native inventories.
    ///
    /// Native inventories must describe the exact indexed container version and
    /// retain failed members. Unsupported or incomplete projects establish no links.
    /// Source bytes remain generation-checked; no container or filesystem I/O occurs.
    ///
    /// # Errors
    /// Returns [`ResolutionError`] for stale input identity, invalid IR, exhausted
    /// output limits, cancellation, or failed provenance/identity construction.
    pub fn apply_document_bounded_with_native_projects(
        &self,
        document: NormalizedIrDocument,
        context: ResolverFactContext,
        sources: &[crate::ClassicProjectSource<'_>],
        native: &[crate::NativeClassicProject],
        cancellation: &Cancellation,
    ) -> Result<(NormalizedIrDocument, crate::ResolutionWorkEstimate), ResolutionError> {
        self.apply_document_with_work_selection(
            document,
            context,
            cancellation,
            true,
            ResolutionSources {
                classic: sources,
                native,
                cxx: &[],
            },
        )
    }

    /// Authenticates retained C++ context in the same bounded resolution pass.
    ///
    /// Captured sources establish only their physical identity; unsupported
    /// declarative context never promotes a target or invents include paths.
    ///
    /// # Errors
    /// Returns stale-source, bounded-work, cancellation or ordinary application errors.
    pub fn apply_document_bounded_with_cxx_context(
        &self,
        document: NormalizedIrDocument,
        context: ResolverFactContext,
        sources: &[crate::ClassicProjectSource<'_>],
        native: &[crate::NativeClassicProject],
        cxx: &[crate::CxxContextInput<'_>],
        cancellation: &Cancellation,
    ) -> Result<(NormalizedIrDocument, crate::ResolutionWorkEstimate), ResolutionError> {
        self.apply_document_with_work_selection(
            document,
            context,
            cancellation,
            true,
            ResolutionSources {
                classic: sources,
                native,
                cxx,
            },
        )
    }

    /// Resolves native TypeScript paths using current indexed configuration bytes.
    ///
    /// Configuration construction asserts no target. This pass authenticates raw
    /// source identities and preserves ambiguity before deriving a module edge.
    /// The caller admits `TypeScriptConfigInput::workspace_bytes` before entry.
    ///
    /// # Errors
    /// Returns typed source/limit errors, cancellation, or ordinary resolution errors.
    #[expect(
        clippy::too_many_arguments,
        reason = "independent source authorities remain explicit"
    )]
    pub fn apply_document_bounded_with_typescript_context(
        &self,
        document: NormalizedIrDocument,
        context: ResolverFactContext,
        sources: &[crate::ClassicProjectSource<'_>],
        native: &[crate::NativeClassicProject],
        cxx: &[crate::CxxContextInput<'_>],
        typescript: &[crate::TypeScriptConfigInput<'_>],
        cancellation: &Cancellation,
    ) -> Result<(NormalizedIrDocument, crate::ResolutionWorkEstimate), crate::TypeScriptConfigError>
    {
        if !typescript.is_empty() {
            crate::TypeScriptConfigInput::workspace_bytes(typescript, &document)?;
        }
        self.apply_document_with_work_selection_prepared(
            document,
            context,
            cancellation,
            true,
            ResolutionSources {
                classic: sources,
                native,
                cxx,
            },
            |lookup, work| {
                if typescript.is_empty() {
                    return Ok(true);
                }
                match lookup
                    .typescript
                    .configure(&lookup.files, typescript, work, cancellation)
                {
                    Ok(()) => Ok(true),
                    Err(crate::TypeScriptConfigError::Resolution(ResolutionError::WorkLimit {
                        ..
                    })) => Ok(false),
                    Err(error) => Err(error),
                }
            },
        )
    }

    fn apply_document_with_work_selection(
        &self,
        document: NormalizedIrDocument,
        context: ResolverFactContext,
        cancellation: &Cancellation,
        bounded: bool,
        inputs: ResolutionSources<'_, '_>,
    ) -> Result<(NormalizedIrDocument, crate::ResolutionWorkEstimate), ResolutionError> {
        self.apply_document_with_work_selection_prepared(
            document,
            context,
            cancellation,
            bounded,
            inputs,
            |_, _| Ok(true),
        )
    }

    fn apply_document_with_work_selection_prepared<E>(
        &self,
        mut document: NormalizedIrDocument,
        context: ResolverFactContext,
        cancellation: &Cancellation,
        bounded: bool,
        inputs: ResolutionSources<'_, '_>,
        mut prepare: impl FnMut(&mut CandidateIndex<'_>, &mut ResolutionWorkBudget) -> Result<bool, E>,
    ) -> Result<(NormalizedIrDocument, crate::ResolutionWorkEstimate), E>
    where
        E: From<ResolutionError>,
    {
        let ResolutionSources {
            classic: sources,
            native,
            cxx,
        } = inputs;
        cancellation.check().map_err(ResolutionError::from)?;
        let ir_limits = IrLimits::default();
        typescript_local_keys::invalidate(&mut document, cancellation)?;
        typescript_library_keys::invalidate(&mut document, cancellation)?;
        typescript_jsx::invalidate(&mut document, cancellation)?;
        typescript_property::invalidate(&mut document, cancellation)?;
        typescript_umd::invalidate(&mut document, cancellation)?;
        typescript_package_globals::invalidate(&mut document, cancellation)?;
        let owns_aliased_import =
            typescript_export_equals::invalidate(&mut document, cancellation)?;
        let mut work = ResolutionWorkBudget::new(self.limits.work_limit());
        if owns_aliased_import {
            typescript_aliased_imports::invalidate(&mut document, &mut work, cancellation)?;
        }
        validate_ir_document(&document, &ir_limits, &ExtensionSupport::default())
            .map_err(ResolutionError::InvalidDocument)?;
        self.invalidate_perl_package_targets(&mut document, context, cancellation)?;
        typescript_application::invalidate(&mut document, cancellation)?;
        let binding_sites = invalidate_typescript_spelling_candidates(&mut document, cancellation)?;
        if !native.is_empty() {
            crate::classic::standard::materialize(&mut document, context, sources, cancellation)?;
            validate_ir_document(&document, &ir_limits, &ExtensionSupport::default())
                .map_err(ResolutionError::InvalidDocument)?;
        }
        let producer = resolver_producer(self.limits, &self.policy)?;
        let mut typescript_preparation =
            match prepare_typescript(&document, &mut work, cancellation) {
                Ok(source) => source,
                Err(ResolutionError::WorkLimit { maximum }) if bounded && !owns_aliased_import => {
                    let document =
                        canonicalize_ir_document(document, &ir_limits, &Default::default())
                            .map_err(ResolutionError::InvalidDocument)?;
                    return Ok((
                        document,
                        crate::ResolutionWorkEstimate {
                            required: maximum
                                .checked_add(1)
                                .ok_or(ResolutionError::CountOverflow)?,
                            limit: maximum,
                        },
                    ));
                }
                Err(error) => return Err(error.into()),
            };
        // Exact compiler witnesses precede speculative candidate cohorts. Both
        // stages share the same work authority and the updated output census.
        let typed = apply_typescript_sources(
            &mut document,
            &producer,
            context,
            (&mut work, &mut typescript_preparation, binding_sites),
            &ir_limits,
            bounded,
            cancellation,
        )?;
        let package_reserved = typescript_package_globals::reserved(&typed.package_globals);
        let late_sites = typescript_preparation.admit_bindings(binding_sites);
        let finish_document = |mut document,
                               mut estimate: crate::ResolutionWorkEstimate,
                               assignments,
                               package_globals,
                               work: &mut ResolutionWorkBudget| {
            let direct_diagnostics = estimate.fits() && DirectAugmentationTrace::enabled();
            let (_, package) = apply_typescript_assignments_and_package_globals(
                &mut document,
                &producer,
                context,
                assignments,
                (
                    package_globals,
                    (estimate.fits() && late_sites.has_aliased_imports())
                        .then_some(&typescript_preparation),
                    direct_diagnostics,
                ),
                &ir_limits,
                cancellation,
            )?;
            // Mandatory rollback can never publish a truncated inherited pass.
            if owns_aliased_import && !estimate.fits() {
                return Err(ResolutionError::WorkLimit {
                    maximum: estimate.limit,
                }
                .into());
            }
            // A bounded alias outcome cannot consume capacity needed by any
            // inherited decision or assignment. Earlier truncation wins.
            let mut rewrite = None;
            if estimate.fits() {
                let before = work.consumed();
                // Attribute only a refusal from this alias pass.
                let _ = work.take_refused_minimum();
                let outcome = apply_aliased_imports_late(
                    &mut document,
                    &producer,
                    context,
                    (
                        late_sites,
                        &typescript_preparation,
                        work,
                        direct_diagnostics,
                    ),
                    &ir_limits,
                    package,
                    cancellation,
                )
                .map(|applied| rewrite = applied);
                account_aliased_import_work(&mut estimate, before, work, outcome, bounded)?;
            }
            let document = canonicalize_after_alias_rewrite(document, &ir_limits, rewrite)?;
            Ok::<_, E>((document, estimate))
        };
        let mut output_budget = OutputRecordBudget::from_document(&document, &ir_limits);

        let mut lookup = CandidateIndex::build_with_source_occurrences(
            &document.files,
            &document.entities,
            &document.provenance,
            &document.extensions,
            &document.coverage_records,
            (
                &document.occurrences,
                &document.relations,
                Some(&typescript_preparation),
            ),
            cancellation,
        )?;
        if let Err(error) = work.consume_many(
            lookup
                .fsharp
                .preparation_work()
                .checked_add(lookup.typescript.preparation_work())
                .ok_or(ResolutionError::CountOverflow)?,
        ) {
            if !bounded {
                return Err(error.into());
            }
            drop(lookup);
            return finish_document(
                document,
                crate::ResolutionWorkEstimate {
                    required: self
                        .limits
                        .work_limit()
                        .checked_add(1)
                        .ok_or(ResolutionError::CountOverflow)?,
                    limit: self.limits.work_limit(),
                },
                Vec::new(),
                typed.package_globals,
                &mut work,
            );
        }
        if !prepare(&mut lookup, &mut work)? {
            drop(lookup);
            return finish_document(
                document,
                crate::ResolutionWorkEstimate {
                    required: self
                        .limits
                        .work_limit()
                        .checked_add(1)
                        .ok_or(ResolutionError::CountOverflow)?,
                    limit: self.limits.work_limit(),
                },
                Vec::new(),
                typed.package_globals,
                &mut work,
            );
        }
        lookup.cxx =
            match crate::cxx::build(&lookup, &document.occurrences, cxx, &mut work, cancellation) {
                Ok(index) => index,
                Err(error) => {
                    if let ResolutionError::WorkLimit { maximum } = error
                        && bounded
                    {
                        drop(lookup);
                        return finish_document(
                            document,
                            crate::ResolutionWorkEstimate {
                                required: maximum
                                    .checked_add(1)
                                    .ok_or(ResolutionError::CountOverflow)?,
                                limit: maximum,
                            },
                            Vec::new(),
                            typed.package_globals,
                            &mut work,
                        );
                    }
                    return Err(error.into());
                }
            };
        lookup.classic = match crate::classic::ClassicIndex::build(
            &lookup,
            &document.coverage_records,
            &document.occurrences,
            &document.extensions,
            sources,
            native,
            cancellation,
            &mut work,
        ) {
            Ok(index) => index,
            Err(ResolutionError::WorkLimit { maximum }) if bounded => {
                // Partial membership cannot establish uniqueness. Preserve the
                // input facts and let the host expose bounded semantic coverage.
                drop(lookup);
                return finish_document(
                    document,
                    crate::ResolutionWorkEstimate {
                        required: maximum
                            .checked_add(1)
                            .ok_or(ResolutionError::CountOverflow)?,
                        limit: maximum,
                    },
                    Vec::new(),
                    typed.package_globals,
                    &mut work,
                );
            }
            Err(error) => return Err(error.into()),
        };
        let mut memo = ResolutionMemo::new(&document.occurrences, &lookup, cancellation)?;
        let mut required = work.consumed();
        let mut sites = Vec::new();
        let mut repeated_groups = BTreeMap::<ResolutionContextKey, (usize, Vec<usize>)>::new();
        for (index, occurrence) in document.occurrences.iter().enumerate() {
            cancellation.check().map_err(ResolutionError::from)?;
            if package_reserved.contains(&occurrence.id) {
                continue;
            }
            let Some(site_work) =
                lookup.occurrence_work(occurrence, ResolutionWorkMode::Document)?
            else {
                continue;
            };
            required = required
                .checked_add(memo.estimated_work(occurrence, &lookup, site_work))
                .ok_or(ResolutionError::CountOverflow)?;
            if let Some(key) = memo.repeated_key(occurrence, &lookup) {
                if let Some(group) = repeated_groups.get_mut(&key) {
                    group.0 = group
                        .0
                        .checked_add(1)
                        .ok_or(ResolutionError::CountOverflow)?;
                    group.1.push(index);
                } else {
                    repeated_groups.insert(key, (site_work, vec![index]));
                }
            } else {
                sites.push((site_work, index));
            }
        }
        required = required
            .checked_add(typed.pending)
            .ok_or(ResolutionError::CountOverflow)?;
        let mut estimate = crate::ResolutionWorkEstimate {
            required,
            limit: self.limits.work_limit(),
        };
        let selected = if estimate.fits() {
            None
        } else if bounded {
            let mut groups = sites
                .into_iter()
                .map(|(site_work, occurrence)| (site_work, vec![occurrence]))
                .collect::<Vec<_>>();
            groups.extend(repeated_groups.into_values());
            for (_, occurrences) in &mut groups {
                occurrences.sort_unstable_by_key(|index| {
                    bounded_occurrence_order(&document.occurrences[*index])
                });
            }
            // Generation-bound fact IDs reshuffle equally costly contexts on rebind.
            // Compare every physical site so the bounded cutoff preserves source selection.
            groups.sort_unstable_by(|(left_cost, left), (right_cost, right)| {
                ((*left_cost as u128) * (right.len() as u128))
                    .cmp(&((*right_cost as u128) * (left.len() as u128)))
                    .then_with(|| bounded_group_order(left, right, &document.occurrences, &lookup))
            });
            let mut remaining = work.remaining();
            let mut selected = BTreeSet::new();
            let mut first = 0;
            while first < groups.len() {
                cancellation.check().map_err(ResolutionError::from)?;
                let mut end = first + 1;
                let mut cohort_work = groups[first].0;
                while end < groups.len()
                    && groups[end].0 == groups[first].0
                    && bounded_group_order(
                        &groups[first].1,
                        &groups[end].1,
                        &document.occurrences,
                        &lookup,
                    )
                    .is_eq()
                {
                    cancellation.check().map_err(ResolutionError::from)?;
                    cohort_work = cohort_work
                        .checked_add(groups[end].0)
                        .ok_or(ResolutionError::CountOverflow)?;
                    end += 1;
                }
                // No generation-independent choice exists inside this evidence tie.
                if cohort_work <= remaining {
                    remaining -= cohort_work;
                    for (_, occurrences) in &groups[first..end] {
                        cancellation.check().map_err(ResolutionError::from)?;
                        selected.extend(
                            occurrences
                                .iter()
                                .map(|index| document.occurrences[*index].id),
                        );
                    }
                }
                first = end;
            }
            Some(selected)
        } else {
            return Err(ResolutionError::WorkLimit {
                maximum: estimate.limit,
            }
            .into());
        };
        let mut known_provenance = document
            .provenance
            .iter()
            .map(|record| record.id)
            .collect::<BTreeSet<_>>();
        let mut new_provenance = Vec::new();
        let mut occurrence_remap = BTreeMap::new();
        let mut project_roots = BTreeMap::new();

        for occurrence in &mut document.occurrences {
            cancellation.check().map_err(ResolutionError::from)?;
            if package_reserved.contains(&occurrence.id)
                || lookup
                    .occurrence_work(occurrence, ResolutionWorkMode::Document)?
                    .is_none()
            {
                continue;
            }
            if selected
                .as_ref()
                .is_some_and(|selected| !selected.contains(&occurrence.id))
            {
                continue;
            }
            let decision = memo.resolve(self, occurrence, &lookup, &mut work, cancellation)?;
            if matches!(decision.outcome, ResolutionOutcome::Unresolved { .. })
                && decision.explanation.rule != ResolutionRule::TypeScriptCompilerAmbientPartial
            {
                continue;
            }
            let project_root = if let Some(proof) = lookup.classic.proof(occurrence) {
                let manifest = proof.context.manifest;
                if let Some(root) = project_roots.get(&manifest) {
                    Some(*root)
                } else {
                    let file = lookup
                        .files
                        .get(&manifest)
                        .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
                    let parent = lookup
                        .provenance
                        .get(&file.provenance)
                        .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
                    let mut template = (**parent).clone();
                    template.producer_kind = ProducerKind::Rule;
                    template.producer = producer.clone();
                    template.binary_digest = context.binary_digest();
                    template.frontend_version = Some(RESOLVER_PROVIDER_VERSION.to_owned());
                    if proof.context.native {
                        template.language = "vba".to_owned();
                    }
                    let root = append_shared_provenance(
                        ProvenanceTree {
                            sources: &proof.context.sources,
                            facts: &proof.context.facts,
                            rule: if proof.context.native {
                                "native-classic-project-membership-v1"
                            } else {
                                "classic-project-membership-v1"
                            },
                        },
                        template,
                        &ir_limits,
                        &mut output_budget,
                        &mut known_provenance,
                        &mut new_provenance,
                        cancellation,
                    )?;
                    project_roots.insert(manifest, root);
                    Some(root)
                }
            } else {
                None
            };
            let provenance = build_provenance(
                &lookup,
                occurrence,
                &decision,
                &producer,
                context,
                project_root,
            )?;
            let provenance_id = provenance.id;
            if known_provenance.insert(provenance_id) {
                output_budget.reserve_provenance()?;
                new_provenance.push(provenance);
            }

            let semantics = relation_semantics(occurrence, &decision, &lookup);
            let old_id = occurrence.id;
            if lookup.classic.is_call(occurrence) {
                // Only a proved invocation establishes a call; a named function,
                // indexed expression or unknown write alone does not.
                occurrence.role = OccurrenceRole::CallSite;
            }
            apply_target(occurrence, &decision);
            occurrence.provenance = provenance_id;
            occurrence.id =
                derive_occurrence_record_id(occurrence).map_err(ResolutionError::FactIdentity)?;
            occurrence_remap.insert(old_id, occurrence.id);
            append_relation_specs(
                occurrence,
                &decision,
                semantics,
                &mut document.relations,
                &mut output_budget,
                cancellation,
            )?;
        }
        if !lookup.classic.automatic_initializers.is_empty() {
            let original_ids: BTreeMap<_, _> = occurrence_remap
                .iter()
                .map(|(old, new)| (*new, *old))
                .collect();
            for occurrence in &document.occurrences {
                cancellation.check().map_err(ResolutionError::from)?;
                let original = original_ids
                    .get(&occurrence.id)
                    .copied()
                    .unwrap_or(occurrence.id);
                let Some(proof) = lookup.classic.automatic_initializers.get(&original) else {
                    continue;
                };
                // A bounded pass may not have applied the type/member proof. Do not
                // publish a lifecycle edge until storage and project identities exist.
                let Some(&project_root) = project_roots.get(&proof.context.manifest) else {
                    continue;
                };
                if occurrence.target
                    != (OccurrenceTarget::Resolved {
                        symbol: proof.variable.id,
                    })
                {
                    continue;
                }
                let provenance = automatic_initializer_provenance(
                    &lookup,
                    occurrence,
                    proof,
                    &producer,
                    context,
                    project_root,
                )?;
                let mut relation = pending_relation(
                    occurrence,
                    proof.initializer.id,
                    RelationPredicate::Calls,
                    occurrence.confidence,
                    ResolutionRule::ClassicProjectConstruction,
                )
                .into_record()?;
                relation.provenance = provenance.id;
                relation.id =
                    derive_relation_record_id(&relation).map_err(ResolutionError::FactIdentity)?;
                if known_provenance.insert(provenance.id) {
                    output_budget.reserve_provenance()?;
                    new_provenance.push(provenance);
                }
                output_budget.reserve_relation()?;
                document.relations.push(relation);
            }
        }
        drop(lookup);
        document.provenance.append(&mut new_provenance);

        let (mut assignments, assignment_work) = remap_resolution_output(
            &mut document,
            &occurrence_remap,
            typed.assignments,
            cancellation,
        )?;
        reconcile_perl_target_gaps(&mut document, cancellation)?;
        reconcile_rust_target_gaps(&mut document, cancellation)?;
        reconcile_fsharp_target_gaps(&mut document, cancellation)?;
        reconcile_groovy_import_gaps(&mut document, cancellation)?;
        reconcile_elm_import_relations(&mut document, cancellation)?;
        reconcile_elm_import_gaps(&mut document, cancellation)?;
        typescript_application::reconcile(&mut document, cancellation)?;
        reconcile_vba_target_gaps_with_selection(
            &mut document,
            &mut work,
            &mut estimate,
            bounded,
            cancellation,
        )?;
        let assignment_required = assignment_work.total()?;
        if assignment_required != 0 {
            estimate.required = estimate
                .required
                .max(work.consumed())
                .checked_add(assignment_required)
                .ok_or(ResolutionError::CountOverflow)?;
            if bounded {
                assignment_work.retain_admitted(&mut assignments, &mut work);
            } else {
                work.consume_many(assignment_required)?;
            }
        }
        finish_document(
            document,
            estimate,
            assignments,
            typed.package_globals,
            &mut work,
        )
    }

    fn invalidate_perl_package_targets(
        &self,
        document: &mut NormalizedIrDocument,
        context: ResolverFactContext,
        cancellation: &Cancellation,
    ) -> Result<(), ResolutionError> {
        if !document
            .extensions
            .iter()
            .any(|record| record.namespace == rootlight_ir::PERL_BINDING_NAMESPACE)
        {
            return Ok(());
        }
        let lookup = CandidateIndex::build(
            &document.files,
            &document.entities,
            &document.provenance,
            &document.extensions,
            &document.coverage_records,
            (&document.occurrences, &document.relations),
            cancellation,
        )?;
        let producer = resolver_producer(self.limits, &self.policy)?;
        let mut invalidations = BTreeMap::new();
        for occurrence in &document.occurrences {
            cancellation.check()?;
            let Some(evidence) = lookup.perl.conflicting_write(occurrence) else {
                continue;
            };
            let mut provenance = (*lookup
                .provenance
                .get(&occurrence.provenance)
                .copied()
                .ok_or(ResolutionError::UnsupportedIdentityRemap)?)
            .clone();
            let mut contexts = Vec::new();
            let mut sources = vec![occurrence.source.clone()];
            let mut parents = Vec::new();
            for envelope in evidence {
                let parent = lookup
                    .provenance
                    .get(&envelope.provenance)
                    .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
                contexts.push(parent.build_context.digest());
                provenance.tier = lower_tier(provenance.tier, parent.tier);
                sources.push(
                    envelope
                        .evidence
                        .source
                        .clone()
                        .ok_or(ResolutionError::UnsupportedIdentityRemap)?,
                );
                parents.push(FactRef::Fact(envelope.id));
            }
            contexts.sort_unstable();
            contexts.dedup();
            let context_bytes: Vec<_> = contexts
                .iter()
                .flat_map(|hash| hash.as_bytes().iter().copied())
                .collect();
            sources.sort_unstable();
            sources.dedup();
            parents.sort_unstable();
            parents.dedup();
            provenance.producer_kind = ProducerKind::Rule;
            provenance.producer = producer.clone();
            provenance.binary_digest = context.binary_digest();
            provenance.frontend_version = Some(RESOLVER_PROVIDER_VERSION.to_owned());
            provenance.build_context = BuildContextIdentity::new(content_hash(&context_bytes));
            provenance.input_sources = sources.clone();
            provenance.evidence_sources = sources;
            provenance.derivation_parents = parents;
            provenance.rule = Some("perl-package-storage-v1.conflicting_write".to_owned());
            provenance.id =
                derive_provenance_record_id(&provenance).map_err(ResolutionError::FactIdentity)?;
            invalidations.insert(occurrence.id, provenance);
        }
        drop(lookup);
        if invalidations.is_empty() {
            return Ok(());
        }

        // Retracting contradicted certainty is mandatory, not a candidate search
        // that can be skipped when the bounded semantic work allowance runs out.
        let limits = IrLimits::default();
        let mut budget = OutputRecordBudget::from_document(document, &limits);
        let mut known_provenance: BTreeSet<_> =
            document.provenance.iter().map(|record| record.id).collect();
        let mut remap = BTreeMap::new();
        for occurrence in &mut document.occurrences {
            cancellation.check()?;
            let Some(provenance) = invalidations.remove(&occurrence.id) else {
                continue;
            };
            if known_provenance.insert(provenance.id) {
                budget.reserve_provenance()?;
                document.provenance.push(provenance.clone());
            }
            let old = occurrence.id;
            if let OccurrenceTarget::Resolved { symbol } = occurrence.target {
                occurrence
                    .evidence
                    .derivation
                    .retain(|parent| *parent != FactRef::Entity(symbol));
            }
            occurrence.target = OccurrenceTarget::Unresolved {
                text_hash: occurrence.syntactic_text_hash,
            };
            occurrence.confidence = Confidence::new(0).expect("zero confidence is valid");
            occurrence.provenance = provenance.id;
            occurrence.id =
                derive_occurrence_record_id(occurrence).map_err(ResolutionError::FactIdentity)?;
            remap.insert(old, occurrence.id);
            budget.reserve_skipped_region(document.skipped_regions.len(), &limits)?;
            let mut gap = rootlight_ir::SkippedRegion {
                id: FactId::from_bytes([0; 20]),
                repository: document.repository,
                generation: document.generation,
                source: occurrence.source.clone(),
                domain: rootlight_ir::FactDomain::Relations,
                reason: rootlight_ir::SkippedRegionReason::UnsupportedConstruct,
                detail: "perl-project-code-storage-write".to_owned(),
                provenance: provenance.id,
                evidence: FactEvidence {
                    source: Some(occurrence.source.clone()),
                    derivation: Vec::new(),
                },
            };
            gap.id = rootlight_ir::derive_skipped_region_id(&gap)
                .map_err(ResolutionError::FactIdentity)?;
            document.skipped_regions.push(gap);
        }
        let mut removed = BTreeMap::new();
        for relation in &document.relations {
            cancellation.check()?;
            if matches!(relation.subject, RelationEndpoint::Occurrence(id) if remap.contains_key(&id))
                && matches!(
                    relation.predicate,
                    RelationPredicate::Calls | RelationPredicate::DispatchCandidate
                )
            {
                removed.insert(relation.id, relation.id);
            }
        }
        document
            .relations
            .retain(|relation| !removed.contains_key(&relation.id));
        ensure_relation_remap_is_safe(document, &removed)?;
        ensure_nonrelation_remap_is_safe(document, &remap)?;
        let relations = remap_existing_relations(&mut document.relations, &remap, cancellation)?;
        ensure_relation_remap_is_safe(document, &relations)?;
        validate_ir_document(document, &limits, &ExtensionSupport::default())
            .map_err(ResolutionError::InvalidDocument)?;
        Ok(())
    }
}

fn bounded_occurrence_order(
    occurrence: &OccurrenceRecord,
) -> (SourceSpan, ContentHash, OccurrenceRole, ContentHash, &str) {
    (
        occurrence.source.span(),
        occurrence.source.content_hash(),
        occurrence.role,
        occurrence.syntactic_text_hash,
        &occurrence.syntax_kind,
    )
}

type BoundedEnclosingOrder<'a> = (
    Option<(SourceSpan, ContentHash)>,
    EntityKind,
    &'a str,
    &'a str,
    &'a str,
);
type BoundedProvenanceOrder<'a> = (&'a str, u8, ContentHash);

fn bounded_context_order<'a>(
    occurrence: &OccurrenceRecord,
    lookup: &CandidateIndex<'a>,
) -> (
    Option<BoundedEnclosingOrder<'a>>,
    Option<BoundedProvenanceOrder<'a>>,
) {
    let enclosing = occurrence
        .enclosing
        .and_then(|id| lookup.entities.get(&id).copied())
        .map(|entity| {
            (
                entity
                    .evidence
                    .source
                    .as_ref()
                    .map(|source| (source.span(), source.content_hash())),
                entity.kind,
                entity.language.as_str(),
                entity.canonical_name.as_str(),
                entity.qualified_name.as_str(),
            )
        });
    let provenance = lookup.provenance.get(&occurrence.provenance).map(|record| {
        (
            record.language.as_str(),
            tier_rank(record.tier),
            record.build_context.digest(),
        )
    });
    (enclosing, provenance)
}

fn bounded_group_order(
    left: &[usize],
    right: &[usize],
    occurrences: &[OccurrenceRecord],
    lookup: &CandidateIndex<'_>,
) -> std::cmp::Ordering {
    left.iter()
        .map(|index| bounded_occurrence_order(&occurrences[*index]))
        .cmp(
            right
                .iter()
                .map(|index| bounded_occurrence_order(&occurrences[*index])),
        )
        .then_with(|| {
            bounded_context_order(&occurrences[left[0]], lookup)
                .cmp(&bounded_context_order(&occurrences[right[0]], lookup))
        })
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct VbaRecoveryOrigin<'a> {
    source: &'a SourceRef,
    syntax_kind: &'a str,
    role: OccurrenceRole,
    target: SymbolId,
    enclosing: Option<SymbolId>,
    rule: Option<&'a str>,
}

type VbaOriginProofs<'a> = BTreeMap<VbaRecoveryOrigin<'a>, BTreeSet<FactId>>;
type VbaResolvedGapProofs<'a> = BTreeMap<(SourceRef, &'a str), VbaOriginProofs<'a>>;
type VbaRecoveryProofs<'a> = BTreeMap<(&'a SourceRef, &'a str), Vec<FactId>>;
type VbaNeutralProofIndex = Option<Result<GenerationNeutralFactIdIndex, NormalizedRebindError>>;

fn record_vba_target_recovery<'a>(
    resolved: &mut VbaResolvedGapProofs<'a>,
    source: SourceRef,
    detail: &'a str,
    site: &'a OccurrenceRecord,
    proof: &'a ProvenanceRecord,
    work: &mut ResolutionWorkBudget,
) -> Result<(), ResolutionError> {
    work.consume()?;
    let OccurrenceTarget::Resolved { symbol } = site.target else {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    };
    if site.provenance != proof.id {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    let origin = VbaRecoveryOrigin {
        source: &site.source,
        syntax_kind: &site.syntax_kind,
        role: site.role,
        target: symbol,
        enclosing: site.enclosing,
        rule: proof.rule.as_deref(),
    };
    resolved
        .entry((source, detail))
        .or_default()
        .entry(origin)
        .or_default()
        .insert(proof.id);
    Ok(())
}

fn ordered_vba_recovery_proofs(
    origins: &VbaOriginProofs<'_>,
    document: &NormalizedIrDocument,
    provenance: &BTreeMap<FactId, &ProvenanceRecord>,
    limits: &IrLimits,
    neutral: &mut VbaNeutralProofIndex,
    work: &mut ResolutionWorkBudget,
    cancellation: &Cancellation,
) -> Result<Option<Vec<FactId>>, ResolutionError> {
    let mut ordered = Vec::new();
    let mut seen = BTreeSet::new();
    for proofs in origins.values() {
        cancellation.check()?;
        work.consume()?;
        if proofs.len() == 1 {
            let &proof = proofs
                .first()
                .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
            if !provenance.contains_key(&proof) {
                return Ok(None);
            }
            if seen.insert(proof) {
                ordered.push(proof);
            }
            continue;
        }
        if proofs.is_empty() {
            return Ok(None);
        }
        // A full source origin can legitimately have independent support
        // chains. Only these ties need the central generation-neutral recipe;
        // raw IDs never choose shard membership or a provenance template.
        if neutral.is_none() {
            let mut interrupted = None;
            let projected = GenerationNeutralFactIdIndex::new(
                document,
                limits,
                &ExtensionSupport::default(),
                || {
                    let checkpoint = cancellation
                        .check()
                        .map_err(ResolutionError::from)
                        .and_then(|()| work.consume());
                    if let Err(error) = checkpoint {
                        interrupted = Some(error);
                        false
                    } else {
                        true
                    }
                },
            );
            if let Some(error) = interrupted {
                return Err(error);
            }
            *neutral = Some(projected);
        }
        let Some(Ok(index)) = neutral.as_ref() else {
            // Unsupported or unrepresentable neutral evidence leaves this
            // whole gap intact, without disabling independently ordered gaps.
            return Ok(None);
        };
        let mut ties = BTreeMap::new();
        for &proof in proofs {
            cancellation.check()?;
            work.consume()?;
            let Some(identity) = index.get(proof).filter(|_| provenance.contains_key(&proof))
            else {
                return Ok(None);
            };
            if ties.insert(identity, proof).is_some() {
                // Distinct admitted IDs can share one neutral identity. They
                // are not contradictory, but cannot be safely tie-broken.
                return Ok(None);
            }
        }
        for proof in ties.into_values() {
            cancellation.check()?;
            work.consume()?;
            if seen.insert(proof) {
                ordered.push(proof);
            }
        }
    }
    Ok(Some(ordered))
}

fn reconcile_vba_target_gaps_with_selection(
    document: &mut NormalizedIrDocument,
    work: &mut ResolutionWorkBudget,
    estimate: &mut crate::ResolutionWorkEstimate,
    bounded: bool,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    match reconcile_vba_target_gaps(document, work, cancellation) {
        Err(ResolutionError::WorkLimit { maximum }) if bounded => {
            // Recovery charges before mutation. Preserve resolved semantic facts
            // and every original gap when this optional phase cannot finish.
            estimate.required = estimate.required.max(
                maximum
                    .checked_add(1)
                    .ok_or(ResolutionError::CountOverflow)?,
            );
            Ok(())
        }
        result => result,
    }
}

fn reconcile_vba_target_gaps(
    document: &mut NormalizedIrDocument,
    work: &mut ResolutionWorkBudget,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    use rootlight_ir::{CoverageScope, CoverageStatus, FactDomain, SkippedRegionReason};

    let mut producers = BTreeMap::new();
    for record in &document.provenance {
        cancellation.check()?;
        let selection: (&[&str], &str) = match record.rule.as_deref() {
            Some("classic-project-type-v1.indexed_snapshot")
            | Some("vba-collection-type-v1.indexed_snapshot") => (
                &[
                    "vba.direct_type_identifier.reference",
                    "vba.implemented_type.reference",
                    "vba.type_identifier.reference",
                    "vba.automatic_type_identifier.reference",
                    "vba.constructed_type_identifier.reference",
                    "vba.tested_type_identifier.reference",
                ],
                "vba-type-target-unavailable",
            ),
            Some("classic-project-default-member-v1.indexed_snapshot") => (
                &["vba.application.reference"],
                "vba-call-or-index-target-unavailable",
            ),
            Some("classic-project-construction-v1.indexed_snapshot")
            | Some("vba-collection-construction-v1.indexed_snapshot") => (
                &["vba.construction.reference"],
                "vba-construction-semantics-unavailable",
            ),
            Some("classic-project-member-v1.indexed_snapshot") => (
                &[
                    "vba.member.reference",
                    "vba.invoked_member.reference",
                    "vba.get_member.reference",
                    "vba.let_member.reference",
                    "vba.set_member.reference",
                    "vba.invoked_get_member.reference",
                    "vba.invoked_let_member.reference",
                    "vba.invoked_set_member.reference",
                ],
                "vba-member-target-unavailable",
            ),
            Some("vba-standard-constant-v1.indexed_snapshot")
            | Some("vba-standard-namespace-v1.indexed_snapshot") => (
                &["vba.member.reference", "vba.get_member.reference"],
                "vba-member-target-unavailable",
            ),
            Some("vba-standard-function-v1.indexed_snapshot")
            | Some("vba-collection-member-v1.indexed_snapshot") => (
                &[
                    "vba.member.reference",
                    "vba.get_member.reference",
                    "vba.invoked_member.reference",
                    "vba.invoked_get_member.reference",
                ],
                "vba-member-target-unavailable",
            ),
            Some("vba-err-instance-v1.indexed_snapshot") => (
                &["vba.member.reference", "vba.get_member.reference"],
                "vba-member-target-unavailable",
            ),
            Some("vba-err-property-v1.indexed_snapshot") => (
                &["vba.get_member.reference", "vba.let_member.reference"],
                "vba-member-target-unavailable",
            ),
            Some("vba-collection-call-v1.indexed_snapshot") => (
                &["vba.get_member.reference"],
                "vba-member-target-unavailable",
            ),
            Some("vba-err-method-v1.indexed_snapshot") => (
                &["vba.invoked_member.reference"],
                "vba-member-target-unavailable",
            ),
            Some("vba-standard-call-v1.indexed_snapshot")
            | Some("vba-err-call-v1.indexed_snapshot") => (
                &["vba.application.reference"],
                "vba-call-or-index-target-unavailable",
            ),
            Some("classic-project-pointer-v1.indexed_snapshot") => (
                &[
                    "vba.procedure_pointer.reference",
                    "vba.qualified_procedure_pointer.reference",
                ],
                "vba-procedure-pointer-target-unavailable",
            ),
            Some("classic-project-argument-v1.indexed_snapshot") => (
                &["vba.nonvalue_identifier.reference"],
                "vba-nonvalue-target-unavailable",
            ),
            _ => continue,
        };
        producers.insert(record.id, (selection, record));
    }
    if producers.is_empty() && !document.files.iter().any(|file| file.language == "vba") {
        return Ok(());
    }
    let mut resolved = BTreeMap::new();
    let mut default_receivers = BTreeSet::new();
    if producers.values().any(|(_, record)| {
        matches!(
            record.rule.as_deref(),
            Some(
                "classic-project-default-member-v1.indexed_snapshot"
                    | "vba-collection-call-v1.indexed_snapshot"
            )
        )
    }) {
        for site in &document.occurrences {
            cancellation.check()?;
            if matches!(
                site.syntax_kind.as_str(),
                "vba.invoked_get_identifier.reference"
                    | "vba.invoked_let_identifier.reference"
                    | "vba.invoked_set_identifier.reference"
                    | "vba.invoked_identifier.reference"
            ) && matches!(site.target, OccurrenceTarget::Resolved { .. })
            {
                default_receivers.insert(&site.source);
            }
        }
    }
    let mut value_source_counts = BTreeMap::new();
    for site in &document.occurrences {
        cancellation.check()?;
        if site.syntax_kind == "vba.application.reference"
            && matches!(site.target, OccurrenceTarget::Resolved { .. })
            && let Some((_, record)) = producers.get(&site.provenance)
            && matches!(
                record.rule.as_deref(),
                Some(
                    "classic-project-default-member-v1.indexed_snapshot"
                        | "vba-collection-call-v1.indexed_snapshot"
                )
            )
        {
            // The receiver keeps its lexical variable identity. Only its
            // dispatch gap is discharged by the enclosing default-member proof.
            for source in &record.evidence_sources {
                cancellation.check()?;
                if source.span().file() == site.file
                    && source.span().start_byte() == site.source.span().start_byte()
                    && source.span().end_byte() < site.source.span().end_byte()
                    && default_receivers.contains(source)
                {
                    record_vba_target_recovery(
                        &mut resolved,
                        source.clone(),
                        "vba-call-or-index-target-unavailable",
                        site,
                        record,
                        work,
                    )?;
                }
            }
        }
        if site.syntax_kind == "vba.application.reference"
            && matches!(site.target, OccurrenceTarget::Resolved { .. })
            && let Some((_, record)) = producers.get(&site.provenance)
            && matches!(
                record.rule.as_deref(),
                Some(
                    "classic-project-member-v1.indexed_snapshot"
                        | "vba-collection-call-v1.indexed_snapshot"
                )
            )
        {
            record_vba_target_recovery(
                &mut resolved,
                site.source.clone(),
                "vba-call-or-index-target-unavailable",
                site,
                record,
                work,
            )?;
        }
        if let Some(((syntax, detail), record)) = producers.get(&site.provenance)
            && syntax.contains(&site.syntax_kind.as_str())
            && matches!(site.target, OccurrenceTarget::Resolved { .. })
        {
            record_vba_target_recovery(
                &mut resolved,
                site.source.clone(),
                detail,
                site,
                record,
                work,
            )?;
        }
        if site.syntax_kind == "vba.value_identifier.reference" {
            let count = value_source_counts.entry(&site.source).or_insert(0_u8);
            *count = count.saturating_add(1).min(2);
        }
    }
    let mut binding_gap_counts = BTreeMap::new();
    for gap in &document.skipped_regions {
        cancellation.check()?;
        if gap.domain == FactDomain::Relations && gap.detail == "vba-binding-target-unavailable" {
            let count = binding_gap_counts.entry(&gap.source).or_insert(0_u8);
            *count = count.saturating_add(1).min(2);
        }
    }
    let value_sites: BTreeMap<_, _> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.syntax_kind == "vba.value_identifier.reference"
                && site.role == OccurrenceRole::Reference
                && matches!(site.target, OccurrenceTarget::Resolved { .. })
                && value_source_counts.get(&site.source) == Some(&1)
                && binding_gap_counts.get(&site.source) == Some(&1)
        })
        .map(|site| (site.id, site))
        .collect();
    if resolved.is_empty() && value_sites.is_empty() {
        return Ok(());
    }
    let provenance: BTreeMap<_, _> = document
        .provenance
        .iter()
        .map(|record| (record.id, record))
        .collect();
    // A resolved target alone is insufficient; the exact source relation must
    // already exist before retiring its missing-target gap.
    for relation in &document.relations {
        cancellation.check()?;
        if relation.predicate != RelationPredicate::RefersTo {
            continue;
        }
        let RelationEndpoint::Occurrence(site_id) = relation.subject else {
            continue;
        };
        let Some(site) = value_sites.get(&site_id) else {
            continue;
        };
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            continue;
        };
        if relation.object == RelationEndpoint::Entity(symbol)
            && relation.evidence.source.as_ref() == Some(&site.source)
            && relation.provenance == site.provenance
        {
            record_vba_target_recovery(
                &mut resolved,
                site.source.clone(),
                "vba-binding-target-unavailable",
                site,
                provenance
                    .get(&site.provenance)
                    .copied()
                    .ok_or(ResolutionError::UnsupportedIdentityRemap)?,
                work,
            )?;
        }
    }
    if resolved.is_empty() {
        return Ok(());
    }
    let files: BTreeMap<_, _> = document.files.iter().map(|file| (file.id, file)).collect();
    let limits = IrLimits::default();
    let mut neutral = None;
    let mut removed = BTreeMap::new();
    let mut source_gap_counts = BTreeMap::<_, u64>::new();
    let mut recovered = BTreeMap::<_, (u64, VbaRecoveryProofs<'_>)>::new();
    for gap in &document.skipped_regions {
        cancellation.check()?;
        let Some(file) = files.get(&gap.source.span().file()) else {
            continue;
        };
        if gap.domain != FactDomain::Relations || gap.provenance != file.provenance {
            continue;
        }
        let count = source_gap_counts.entry(file.id).or_default();
        *count = count.checked_add(1).ok_or(ResolutionError::CountOverflow)?;
        if gap.reason != SkippedRegionReason::UnsupportedConstruct {
            continue;
        }
        if let Some(origins) = resolved.get(&(gap.source.clone(), gap.detail.as_str()))
            && let Some(ordered) = ordered_vba_recovery_proofs(
                origins,
                document,
                &provenance,
                &limits,
                &mut neutral,
                work,
                cancellation,
            )?
        {
            removed.insert(gap.id, gap.id);
            let (count, proofs) = recovered.entry(file.id).or_default();
            *count = count.checked_add(1).ok_or(ResolutionError::CountOverflow)?;
            proofs.insert((&gap.source, gap.detail.as_str()), ordered);
        }
    }
    if removed.is_empty() {
        return Ok(());
    }
    // All budget failures precede document mutation, including the later
    // flattening walk. Bounded callers can therefore retain original gaps.
    let flattening = recovered.values().try_fold(0_usize, |total, (_, proofs)| {
        cancellation.check()?;
        proofs.values().try_fold(total, |total, ids| {
            cancellation.check()?;
            total
                .checked_add(ids.len())
                .ok_or(ResolutionError::CountOverflow)
        })
    })?;
    work.consume_many(flattening)?;
    let mut budget = OutputRecordBudget::from_document(document, &limits);
    let mut known = document.provenance.iter().map(|p| p.id).collect();
    let mut added = Vec::new();
    let mut updated_files = BTreeSet::new();
    for coverage in &mut document.coverage_records {
        cancellation.check()?;
        let CoverageScope::File(file_id) = coverage.scope else {
            continue;
        };
        if coverage.domain != FactDomain::Relations {
            continue;
        }
        let Some((count, proofs)) = recovered.get(&file_id) else {
            continue;
        };
        let file = files
            .get(&file_id)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        if coverage.provenance != file.provenance
            || coverage.evidence.source != file.evidence.source
            || coverage.status != CoverageStatus::Bounded
            || source_gap_counts.get(&file_id) != Some(&coverage.skipped)
            || !updated_files.insert(file_id)
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        // Exact gap witnesses order both the template and shard inputs. All
        // witnesses share this document's generation, unlike their hashed IDs.
        let proof = proofs
            .values()
            .next()
            .and_then(|ids| ids.first())
            .and_then(|id| provenance.get(id).copied())
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        let mut seen = BTreeSet::new();
        let mut facts = Vec::new();
        for ids in proofs.values() {
            for id in ids {
                cancellation.check()?;
                if seen.insert(*id) {
                    facts.push(FactRef::Fact(*id));
                }
            }
        }
        if seen.insert(file.provenance) {
            facts.push(FactRef::Fact(file.provenance));
        }
        let sources: Vec<_> = file.evidence.source.iter().cloned().collect();
        let root = append_shared_provenance(
            ProvenanceTree {
                sources: &sources,
                facts: &facts,
                rule: "vba-target-coverage-v1",
            },
            proof.clone(),
            &limits,
            &mut budget,
            &mut known,
            &mut added,
            cancellation,
        )?;
        let old = coverage.id;
        // One native target gap represents one absent role-specific relation.
        // Recover that unit without changing the discovered-unit denominator.
        coverage.skipped = coverage
            .skipped
            .checked_sub(*count)
            .ok_or(ResolutionError::CountOverflow)?;
        coverage.indexed = coverage
            .indexed
            .checked_add(*count)
            .ok_or(ResolutionError::CountOverflow)?;
        if coverage.skipped == 0 {
            coverage.status = CoverageStatus::Complete;
        }
        coverage.provenance = root;
        coverage.evidence.derivation.push(FactRef::Fact(root));
        coverage.evidence.derivation.sort_unstable();
        coverage.evidence.derivation.dedup();
        coverage.id = rootlight_ir::derive_coverage_record_id(coverage)
            .map_err(ResolutionError::FactIdentity)?;
        removed.insert(old, coverage.id);
    }
    if updated_files.len() != recovered.len() {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    document.provenance.extend(added);
    ensure_relation_remap_is_safe(document, &removed)?;
    document
        .skipped_regions
        .retain(|gap| !removed.contains_key(&gap.id));
    Ok(())
}

fn reconcile_rust_target_gaps(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    let producers = document
        .provenance
        .iter()
        .filter(|record| record.rule.as_deref() == Some("rust-direct-function-v1.written_module"))
        .map(|record| record.id)
        .collect::<BTreeSet<_>>();
    if producers.is_empty() {
        return Ok(());
    }
    let mut sources = BTreeMap::new();
    for occurrence in &document.occurrences {
        cancellation.check()?;
        if occurrence.role == OccurrenceRole::CallSite
            && occurrence.syntax_kind == "rust.direct_call.call"
            && producers.contains(&occurrence.provenance)
            && matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
        {
            sources.insert(occurrence.source.clone(), occurrence.provenance);
        }
    }
    let mut remap = BTreeMap::new();
    for gap in &mut document.skipped_regions {
        cancellation.check()?;
        if gap.detail == "rust-call-dispatch-target-unavailable"
            && let Some(&provenance) = sources.get(&gap.source)
        {
            let old = gap.id;
            // Naming a written function does not prove type checking or its
            // generic instantiation. Preserve that distinct semantic gap.
            gap.detail = "rust-call-typecheck-and-instantiation-unverified".to_owned();
            gap.provenance = provenance;
            gap.id = rootlight_ir::derive_skipped_region_id(gap)
                .map_err(ResolutionError::FactIdentity)?;
            remap.insert(old, gap.id);
        }
    }
    ensure_nonrelation_remap_is_safe(document, &remap)?;
    if document
        .relations
        .iter()
        .any(|relation| contains_remapped_fact(&relation.evidence.derivation, &remap))
    {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    Ok(())
}

fn reconcile_perl_target_gaps(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    let mut producers = BTreeSet::new();
    for provenance in &document.provenance {
        cancellation.check()?;
        if provenance.rule.as_deref() == Some("perl-package-storage-v1.indexed_snapshot") {
            producers.insert(provenance.id);
        }
    }
    if producers.is_empty() {
        return Ok(());
    }
    let mut sources = BTreeMap::new();
    for occurrence in &document.occurrences {
        cancellation.check()?;
        if producers.contains(&occurrence.provenance)
            && matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
        {
            sources.insert(occurrence.source.clone(), occurrence.provenance);
        }
    }
    let mut remap = BTreeMap::new();
    for gap in &mut document.skipped_regions {
        cancellation.check()?;
        if gap.detail == "perl-function-target-unavailable"
            && let Some(&provenance) = sources.get(&gap.source)
        {
            let old = gap.id;
            // The declaration is now known, but static package matching did not
            // execute the loader or establish its runtime CODE value.
            gap.detail = "perl-runtime-code-value-unverified".to_owned();
            gap.provenance = provenance;
            gap.id = rootlight_ir::derive_skipped_region_id(gap)
                .map_err(ResolutionError::FactIdentity)?;
            remap.insert(old, gap.id);
        }
    }
    ensure_nonrelation_remap_is_safe(document, &remap)?;
    if document
        .relations
        .iter()
        .any(|relation| contains_remapped_fact(&relation.evidence.derivation, &remap))
    {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    Ok(())
}

fn reconcile_fsharp_target_gaps(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    let mut producers = BTreeSet::new();
    let mut opened_producers = BTreeSet::new();
    for provenance in &document.provenance {
        cancellation.check()?;
        if provenance.rule.as_deref()
            == Some("fsharp-opened-value-v6.owned_open_source_declared_project")
        {
            opened_producers.insert(provenance.id);
        }
        if matches!(
            provenance.rule.as_deref(),
            Some(
                "fsharp-qualified-module-v1.source_declared_project"
                    | "fsharp-qualified-module-v2.owned_open_source_declared_project"
                    | "fsharp-qualified-module-v3.signature_mask_source_declared_project"
                    | "fsharp-qualified-module-v4.record_signature_mask_source_declared_project"
                    | "fsharp-qualified-module-v5.alias_signature_mask_source_declared_project"
            )
        ) {
            producers.insert(provenance.id);
        }
    }
    let mut sources = BTreeMap::new();
    let mut opened_sources = BTreeMap::new();
    for occurrence in &document.occurrences {
        cancellation.check()?;
        if producers.contains(&occurrence.provenance)
            && matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
        {
            sources.insert(occurrence.source.clone(), occurrence.provenance);
        }
        if opened_producers.contains(&occurrence.provenance)
            && matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
            && matches!(
                (occurrence.role, occurrence.syntax_kind.as_str()),
                (
                    OccurrenceRole::Reference,
                    "fsharp.simple_function_body_read.reference"
                ) | (OccurrenceRole::CallSite, "fsharp.application.call")
            )
        {
            opened_sources.insert(
                (occurrence.source.clone(), occurrence.role),
                occurrence.provenance,
            );
        }
    }
    let mut remap = BTreeMap::new();
    for gap in &mut document.skipped_regions {
        cancellation.check()?;
        let qualified = matches!(
            gap.detail.as_str(),
            "fsharp-qualified-target-unavailable" | "fsharp-direct-call-target-unavailable"
        )
        .then(|| sources.get(&gap.source))
        .flatten()
        .copied();
        let opened_role = if gap.domain == rootlight_ir::FactDomain::Relations {
            match gap.detail.as_str() {
                "fsharp-formal-binding-target-unavailable" => Some(OccurrenceRole::Reference),
                "fsharp-direct-call-target-unavailable" => Some(OccurrenceRole::CallSite),
                _ => None,
            }
        } else {
            None
        };
        let opened = opened_role
            .and_then(|role| opened_sources.get(&(gap.source.clone(), role)))
            .copied();
        if let Some(provenance) = qualified.or(opened) {
            let old = gap.id;
            // The authored static target is exact; evaluated project closure is
            // a separate uncertainty, not an unsupported relationship.
            gap.detail = "fsharp-project-build-closure-unverified".to_owned();
            gap.reason = rootlight_ir::SkippedRegionReason::MissingBuildContext;
            gap.provenance = provenance;
            gap.id = rootlight_ir::derive_skipped_region_id(gap)
                .map_err(ResolutionError::FactIdentity)?;
            remap.insert(old, gap.id);
        }
    }
    ensure_nonrelation_remap_is_safe(document, &remap)?;
    ensure_relation_remap_is_safe(document, &remap)?;
    Ok(())
}

fn reconcile_groovy_import_gaps(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    let mut producers = BTreeSet::new();
    for provenance in &document.provenance {
        cancellation.check()?;
        if matches!(
            provenance.rule.as_deref(),
            Some(
                "groovy-type-import-v1.indexed_snapshot"
                    | "groovy-static-import-v1.indexed_snapshot"
            )
        ) {
            producers.insert(provenance.id);
        }
    }
    if producers.is_empty() {
        return Ok(());
    }
    let mut files = BTreeMap::new();
    for file in &document.files {
        cancellation.check()?;
        if file.language == "groovy" {
            files.insert(file.id, file.provenance);
        }
    }
    let mut sources = BTreeMap::new();
    for occurrence in &document.occurrences {
        cancellation.check()?;
        if matches!(
            occurrence.syntax_kind.as_str(),
            "groovy.type_import.reference"
                | "groovy.static_import.reference"
                | "groovy.static_star_import.reference"
        ) && occurrence.role == OccurrenceRole::ImportUse
            && producers.contains(&occurrence.provenance)
        {
            let detail = match &occurrence.target {
                OccurrenceTarget::Resolved { .. } => "groovy-import-build-context-unverified",
                OccurrenceTarget::Candidates { total_count, .. }
                    if occurrence.syntax_kind == "groovy.static_import.reference"
                        && *total_count > 1 =>
                {
                    "groovy-import-candidates-build-context-unverified"
                }
                _ => continue,
            };
            sources
                .entry((occurrence.file, occurrence.source.span().start_byte()))
                .and_modify(|prior| *prior = None)
                .or_insert(Some((&occurrence.source, occurrence.provenance, detail)));
        }
    }
    let mut remap = BTreeMap::new();
    for gap in &mut document.skipped_regions {
        cancellation.check()?;
        let span = gap.source.span();
        let native_gap = gap.detail == "unresolved-import-target"
            && files.get(&span.file()) == Some(&gap.provenance);
        let derived_gap = matches!(
            gap.detail.as_str(),
            "groovy-import-build-context-unverified"
                | "groovy-import-candidates-build-context-unverified"
        ) && producers.contains(&gap.provenance);
        if gap.domain != rootlight_ir::FactDomain::Relations || !(native_gap || derived_gap) {
            continue;
        }
        // Import gaps cover the statement, while target proofs cover only its name.
        // At most two lookups detect ambiguity without scanning overlapping ranges.
        let mut enclosed =
            sources.range((span.file(), span.start_byte())..=(span.file(), span.end_byte()));
        let Some((source, provenance, detail)) = enclosed.next().and_then(|(_, entry)| *entry)
        else {
            continue;
        };
        if enclosed.next().is_some()
            || source.span().end_byte() > span.end_byte()
            || source.content_hash() != gap.source.content_hash()
        {
            continue;
        }
        let old = gap.id;
        gap.detail = detail.to_owned();
        gap.reason = rootlight_ir::SkippedRegionReason::MissingBuildContext;
        gap.provenance = provenance;
        gap.id =
            rootlight_ir::derive_skipped_region_id(gap).map_err(ResolutionError::FactIdentity)?;
        if old != gap.id {
            remap.insert(old, gap.id);
        }
    }
    ensure_relation_remap_is_safe(document, &remap)
}

fn reconcile_elm_import_gaps(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    let producers = document
        .provenance
        .iter()
        .filter(|record| record.rule.as_deref() == Some("elm-module-import-v1.indexed_snapshot"))
        .map(|record| record.id)
        .collect::<BTreeSet<_>>();
    if producers.is_empty() {
        return Ok(());
    }
    let native_files = document
        .files
        .iter()
        .filter(|file| file.language == "elm")
        .map(|file| (file.id, file.provenance))
        .collect::<BTreeMap<_, _>>();
    let mut imports = BTreeMap::new();
    for occurrence in &document.occurrences {
        cancellation.check()?;
        if occurrence.syntax_kind != "elm.import"
            || occurrence.role != OccurrenceRole::ImportUse
            || !matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
            || !producers.contains(&occurrence.provenance)
        {
            continue;
        }
        let span = occurrence.source.span();
        imports
            .entry((span.file(), span.start_byte(), span.end_byte()))
            .and_modify(|prior| *prior = None)
            .or_insert(Some((&occurrence.source, occurrence.provenance)));
    }
    let mut remap = BTreeMap::new();
    for gap in &mut document.skipped_regions {
        cancellation.check()?;
        let span = gap.source.span();
        if gap.domain != rootlight_ir::FactDomain::Relations
            || gap.detail != "unresolved-import-target"
            || native_files.get(&span.file()) != Some(&gap.provenance)
        {
            continue;
        }
        // Elm import facts and their native gaps share the module-name span.
        let Some(Some((source, provenance))) =
            imports.get(&(span.file(), span.start_byte(), span.end_byte()))
        else {
            continue;
        };
        if *source != &gap.source {
            continue;
        }
        let old = gap.id;
        gap.detail = "elm-import-build-context-unverified".to_owned();
        gap.reason = rootlight_ir::SkippedRegionReason::MissingBuildContext;
        gap.provenance = *provenance;
        gap.id =
            rootlight_ir::derive_skipped_region_id(gap).map_err(ResolutionError::FactIdentity)?;
        if old != gap.id {
            remap.insert(old, gap.id);
        }
    }
    ensure_relation_remap_is_safe(document, &remap)
}

fn reconcile_elm_import_relations(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    let producers = document
        .provenance
        .iter()
        .filter(|record| record.rule.as_deref() == Some("elm-module-import-v1.indexed_snapshot"))
        .map(|record| record.id)
        .collect::<BTreeSet<_>>();
    if producers.is_empty() {
        return Ok(());
    }
    let elm_files = document
        .files
        .iter()
        .filter(|file| file.language == "elm")
        .map(|file| file.id)
        .collect::<BTreeSet<_>>();
    let mut module_by_file = BTreeMap::new();
    for entity in &document.entities {
        cancellation.check()?;
        let Some(file) = entity
            .evidence
            .source
            .as_ref()
            .map(|source| source.span().file())
        else {
            continue;
        };
        if entity.language != "elm"
            || entity.kind != EntityKind::Module
            || entity.flags.contains(&EntityFlag::Synthetic)
            || entity.container != Some(ContainerRef::File(file))
            || !elm_files.contains(&file)
        {
            continue;
        }
        module_by_file
            .entry(file)
            .and_modify(|prior| *prior = None)
            .or_insert(Some(entity.id));
    }
    let imports = document
        .occurrences
        .iter()
        .filter_map(|occurrence| {
            if occurrence.syntax_kind != "elm.import"
                || occurrence.role != OccurrenceRole::ImportUse
                || !producers.contains(&occurrence.provenance)
            {
                return None;
            }
            let OccurrenceTarget::Resolved { symbol } = occurrence.target else {
                return None;
            };
            Some((
                occurrence.id,
                (
                    occurrence.file,
                    symbol,
                    &occurrence.source,
                    occurrence.provenance,
                ),
            ))
        })
        .collect::<BTreeMap<_, _>>();
    let mut remap = BTreeMap::new();
    for relation in &mut document.relations {
        cancellation.check()?;
        let RelationEndpoint::Occurrence(occurrence) = relation.subject else {
            continue;
        };
        let Some((file, target, source, provenance)) = imports.get(&occurrence) else {
            continue;
        };
        let Some(Some(owner)) = module_by_file.get(file) else {
            continue;
        };
        if relation.predicate != RelationPredicate::Imports
            || relation.object != RelationEndpoint::Entity(*target)
            || relation.provenance != *provenance
            || relation.evidence.source.as_ref() != Some(source)
        {
            continue;
        }
        // The unique authored module owns this source-bound import statement.
        let old = relation.id;
        relation.subject = RelationEndpoint::Entity(*owner);
        for parent in &mut relation.evidence.derivation {
            if *parent == FactRef::Fact(occurrence) {
                *parent = FactRef::Entity(*owner);
            }
        }
        relation.evidence.derivation.sort_unstable();
        relation.evidence.derivation.dedup();
        relation.id = derive_relation_record_id(relation).map_err(ResolutionError::FactIdentity)?;
        if old != relation.id {
            remap.insert(old, relation.id);
        }
    }
    ensure_relation_remap_is_safe(document, &remap)
}

#[derive(Clone)]
struct PendingRelation {
    repository: rootlight_ids::RepositoryId,
    generation: rootlight_ids::GenerationId,
    occurrence: FactId,
    subject: RelationEndpoint,
    target: SymbolId,
    predicate: RelationPredicate,
    confidence: Confidence,
    provenance: FactId,
    source: SourceRef,
}

impl PendingRelation {
    fn into_record(self) -> Result<RelationRecord, ResolutionError> {
        let mut derivation = vec![FactRef::Fact(self.occurrence), FactRef::Entity(self.target)];
        if let RelationEndpoint::Entity(subject) = self.subject {
            derivation.push(FactRef::Entity(subject));
        }
        derivation.sort_unstable();
        derivation.dedup();
        let mut record = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository: self.repository,
            generation: self.generation,
            subject: self.subject,
            predicate: self.predicate,
            object: RelationEndpoint::Entity(self.target),
            confidence: self.confidence,
            evidence_kind: EvidenceKind::Derived,
            provenance: self.provenance,
            evidence: FactEvidence {
                source: Some(self.source),
                derivation,
            },
        };
        record.id = derive_relation_record_id(&record).map_err(ResolutionError::FactIdentity)?;
        Ok(record)
    }
}

struct OutputRecordBudget {
    relations: usize,
    provenance: usize,
    total_records: usize,
    max_relations: usize,
    max_provenance: usize,
    max_total_records: usize,
}

impl OutputRecordBudget {
    fn from_document(document: &NormalizedIrDocument, limits: &IrLimits) -> Self {
        let total_records = [
            document.files.len(),
            document.entities.len(),
            document.occurrences.len(),
            document.relations.len(),
            document.provenance.len(),
            document.source_mappings.len(),
            document.coverage_records.len(),
            document.skipped_regions.len(),
            document.diagnostics.len(),
            document.extensions.len(),
        ]
        .into_iter()
        .fold(0usize, usize::saturating_add);
        Self {
            relations: document.relations.len(),
            provenance: document.provenance.len(),
            total_records,
            max_relations: limits.max_relations,
            max_provenance: limits.max_provenance_records,
            max_total_records: limits.max_total_records,
        }
    }

    fn reserve_provenance(&mut self) -> Result<(), ResolutionError> {
        let provenance = self.provenance.saturating_add(1);
        if provenance > self.max_provenance {
            return Err(ResolutionError::InvalidDocument(
                IrDocumentValidationError::CollectionLimit {
                    collection: "provenance",
                    observed: provenance,
                    limit: self.max_provenance,
                },
            ));
        }
        let total_records = self.reserve_total()?;
        self.provenance = provenance;
        self.total_records = total_records;
        Ok(())
    }

    fn reserve_relation(&mut self) -> Result<(), ResolutionError> {
        let relations = self.relations.saturating_add(1);
        if relations > self.max_relations {
            return Err(ResolutionError::InvalidDocument(
                IrDocumentValidationError::CollectionLimit {
                    collection: "relations",
                    observed: relations,
                    limit: self.max_relations,
                },
            ));
        }
        let total_records = self.reserve_total()?;
        self.relations = relations;
        self.total_records = total_records;
        Ok(())
    }

    fn reserve_skipped_region(
        &mut self,
        current: usize,
        limits: &IrLimits,
    ) -> Result<(), ResolutionError> {
        let observed = current.saturating_add(1);
        if observed > limits.max_skipped_regions {
            return Err(ResolutionError::InvalidDocument(
                IrDocumentValidationError::CollectionLimit {
                    collection: "skipped_regions",
                    observed,
                    limit: limits.max_skipped_regions,
                },
            ));
        }
        self.total_records = self.reserve_total()?;
        Ok(())
    }

    fn reserve_total(&self) -> Result<usize, ResolutionError> {
        let total_records = self.total_records.saturating_add(1);
        if total_records > self.max_total_records {
            return Err(ResolutionError::InvalidDocument(
                IrDocumentValidationError::TotalRecordLimit {
                    observed: total_records,
                    limit: self.max_total_records,
                },
            ));
        }
        Ok(total_records)
    }
}

fn resolver_producer(
    limits: crate::ResolutionLimits,
    policy: &crate::ResolutionPolicy,
) -> Result<ProducerIdentity, ResolutionError> {
    let mut configuration = Vec::with_capacity(RESOLVER_PROVIDER_VERSION.len() + 16);
    configuration.extend_from_slice(RESOLVER_PROVIDER_VERSION.as_bytes());
    let candidate_limit =
        u64::try_from(limits.candidate_limit()).map_err(|_| ResolutionError::CountOverflow)?;
    configuration.extend_from_slice(&candidate_limit.to_be_bytes());
    let work_limit =
        u64::try_from(limits.work_limit()).map_err(|_| ResolutionError::CountOverflow)?;
    configuration.extend_from_slice(&work_limit.to_be_bytes());
    policy.append_configuration(&mut configuration);
    ProducerIdentity::new(
        RESOLVER_PROVIDER_NAME,
        env!("CARGO_PKG_VERSION"),
        content_hash(&configuration),
    )
    .map_err(ResolutionError::InvalidProducer)
}

struct ProvenanceTree<'a> {
    sources: &'a [SourceRef],
    facts: &'a [FactRef],
    rule: &'static str,
}

fn append_shared_provenance(
    evidence: ProvenanceTree<'_>,
    mut template: ProvenanceRecord,
    limits: &IrLimits,
    budget: &mut OutputRecordBudget,
    known: &mut BTreeSet<FactId>,
    output: &mut Vec<ProvenanceRecord>,
    cancellation: &Cancellation,
) -> Result<FactId, ResolutionError> {
    let width = limits.max_nested_items_per_record;
    if width < 2 {
        return Err(ResolutionError::InvalidDocument(
            IrDocumentValidationError::CollectionLimit {
                collection: "provenance.derivation_parents",
                observed: 2,
                limit: width,
            },
        ));
    }
    template.input_sources.clear();
    template.evidence_sources.clear();
    template.derivation_parents.clear();
    template.rule = Some(format!("{}.leaf", evidence.rule));
    let count = evidence
        .sources
        .len()
        .max(evidence.facts.len())
        .div_ceil(width);
    let mut level = Vec::new();
    for index in 0..count {
        cancellation.check()?;
        // The inventory is shared across all uses. Sharding retains the entire
        // proof without raising IR limits or copying the inventory per reference.
        let mut record = template.clone();
        let start = index
            .checked_mul(width)
            .ok_or(ResolutionError::CountOverflow)?;
        record.input_sources = evidence
            .sources
            .iter()
            .skip(start)
            .take(width)
            .cloned()
            .collect();
        record.input_sources.sort_unstable();
        record.input_sources.dedup();
        record.evidence_sources = record.input_sources.clone();
        record.derivation_parents = evidence
            .facts
            .iter()
            .skip(start)
            .take(width)
            .copied()
            .collect();
        record.derivation_parents.sort_unstable();
        record.derivation_parents.dedup();
        record.id = derive_provenance_record_id(&record).map_err(ResolutionError::FactIdentity)?;
        level.push(FactRef::Fact(record.id));
        if known.insert(record.id) {
            budget.reserve_provenance()?;
            output.push(record);
        }
    }
    template.rule = Some(format!("{}.branch", evidence.rule));
    while level.len() > 1 {
        cancellation.check()?;
        // Generation-bound IDs canonicalize each record, never shard membership.
        // Preserve the caller's semantic order through every construction level.
        let mut seen = BTreeSet::new();
        let mut unique = Vec::with_capacity(level.len());
        for parent in level {
            cancellation.check()?;
            if seen.insert(parent) {
                unique.push(parent);
            }
        }
        let mut next = Vec::new();
        for chunk in unique.chunks(width) {
            cancellation.check()?;
            let mut record = template.clone();
            record.derivation_parents = chunk.to_vec();
            record.derivation_parents.sort_unstable();
            record.derivation_parents.dedup();
            record.id =
                derive_provenance_record_id(&record).map_err(ResolutionError::FactIdentity)?;
            next.push(FactRef::Fact(record.id));
            if known.insert(record.id) {
                budget.reserve_provenance()?;
                output.push(record);
            }
        }
        level = next;
    }
    match level.first() {
        Some(FactRef::Fact(id)) => Ok(*id),
        _ => Err(ResolutionError::UnsupportedIdentityRemap),
    }
}

fn build_provenance(
    lookup: &CandidateIndex<'_>,
    occurrence: &OccurrenceRecord,
    decision: &ResolutionDecision,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    project_root: Option<FactId>,
) -> Result<ProvenanceRecord, ResolutionError> {
    // Candidate imports are selected again from immutable native evidence. Using
    // a prior resolver context here would nest its digest on every repeated pass.
    let parent_id = if decision.explanation.rule == ResolutionRule::RustDirectFunctionCall {
        lookup
            .rust
            .proof(occurrence)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?
            .envelope
            .provenance
    } else if matches!(
        decision.explanation.rule,
        ResolutionRule::GroovyStaticImport
            | ResolutionRule::CppWrittenInclude
            | ResolutionRule::TypeScriptRelativeModule
            | ResolutionRule::TypeScriptConfiguredModule
            | ResolutionRule::TypeScriptCompilerModule
            | ResolutionRule::TypeScriptCompilerAmbientPartial
            | ResolutionRule::TypeScriptCompilerKey
    ) {
        lookup
            .files
            .get(&occurrence.file)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?
            .provenance
    } else {
        occurrence.provenance
    };
    let parent = lookup
        .provenance
        .get(&parent_id)
        .copied()
        .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
    let mut sources = vec![occurrence.source.clone()];
    let mut derivation_parents = Vec::new();
    let mut context_digests = vec![parent.build_context.digest()];
    let mut tier = parent.tier;

    if decision.explanation.rule == ResolutionRule::TypeScriptCompilerAmbientPartial {
        let partial = lookup
            .typescript
            .ambient_partial(occurrence)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        let envelope = lookup
            .typescript
            .native_envelope(occurrence)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        let (parents, context) = lookup.typescript.ambient_capture();
        derivation_parents.push(FactRef::Fact(envelope.id));
        derivation_parents.extend_from_slice(parents);
        context_digests.extend_from_slice(context);
        for source in partial.configurations.iter().chain(&partial.observed) {
            derivation_parents.push(FactRef::File(source.span().file()));
            sources.push(source.clone());
        }
        if let Some(shell) = &partial.candidate {
            derivation_parents.extend([
                FactRef::Entity(shell.entity.id),
                FactRef::Fact(shell.definition),
            ]);
            if let Some(producers) = shell.split_producers {
                derivation_parents.extend(producers.map(FactRef::Fact));
            }
            sources.push(shell.name.clone());
            sources.extend(shell.entity.evidence.source.iter().cloned());
        }
    }

    if decision.explanation.rule == ResolutionRule::TypeScriptCompilerKey {
        let proof = lookup
            .typescript
            .key_proof(occurrence)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        let certificate = &proof.certificate;
        let module = rootlight_ir::decode_typescript_compiler_module_envelope(proof.module)
            .map_err(|_| ResolutionError::UnsupportedIdentityRemap)?;
        derivation_parents.extend([
            FactRef::Fact(proof.envelope.id),
            FactRef::Fact(proof.module.id),
            FactRef::Fact(proof.native_import.id),
            FactRef::Fact(proof.definition.id),
            FactRef::Fact(proof.target_definition.id),
            FactRef::Entity(proof.field.id),
            FactRef::Entity(proof.target.id),
            FactRef::File(certificate.declaration.span().file()),
        ]);
        derivation_parents.extend(proof.envelope.evidence.derivation.iter().copied());
        derivation_parents.extend(proof.module.evidence.derivation.iter().copied());
        sources.extend([
            proof
                .envelope
                .evidence
                .source
                .clone()
                .ok_or(ResolutionError::UnsupportedIdentityRemap)?,
            certificate.import_statement.clone(),
            certificate.import_specifier.clone(),
            certificate.import_local_name.clone(),
            certificate.imported_name_span.clone(),
            certificate.declaration.clone(),
            certificate.declaration_name.clone(),
            certificate.unique_symbol_annotation.clone(),
            module.target,
        ]);
        context_digests.extend([module.context, module.bundle, module.inventory]);
        for profile in module.profiles {
            context_digests.push(profile.effective_options);
            for source in profile.configuration_sources.into_iter().chain(
                profile
                    .lookups
                    .into_iter()
                    .filter_map(|lookup| lookup.source),
            ) {
                derivation_parents.push(FactRef::File(source.span().file()));
                sources.push(source);
            }
        }
    }

    if matches!(
        decision.explanation.rule,
        ResolutionRule::TypeScriptRelativeModule
            | ResolutionRule::TypeScriptConfiguredModule
            | ResolutionRule::TypeScriptCompilerModule
    ) {
        let proof = lookup
            .typescript
            .proof(occurrence)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        derivation_parents.push(FactRef::Fact(proof.envelope.id));
        derivation_parents.push(FactRef::File(proof.target_file.id));
        sources.extend(proof.target_file.evidence.source.iter().cloned());
        let import = rootlight_ir::decode_typescript_module_import_envelope(proof.envelope)
            .map_err(|_| ResolutionError::UnsupportedIdentityRemap)?;
        sources.push(SourceRef::new(
            occurrence.repository,
            occurrence.generation,
            import.literal,
            occurrence.source.content_hash(),
            None,
        ));
        context_digests.push(lookup.typescript.context_digest());
        if let Some(configuration) = proof.configuration {
            derivation_parents.push(FactRef::File(configuration.source.span().file()));
            sources.push(configuration.source);
            for source in configuration.ancestors {
                derivation_parents.push(FactRef::File(source.span().file()));
                sources.push(source);
            }
            context_digests.push(configuration.context);
        }
        if let Some(compiler) = proof.compiler {
            let certificate =
                rootlight_ir::decode_typescript_compiler_module_envelope(compiler.envelope)
                    .map_err(|_| ResolutionError::UnsupportedIdentityRemap)?;
            derivation_parents.push(FactRef::Fact(compiler.envelope.id));
            derivation_parents.push(FactRef::Entity(proof.target.id));
            derivation_parents.extend(compiler.envelope.evidence.derivation.iter().copied());
            context_digests.extend([
                certificate.context,
                certificate.bundle,
                certificate.inventory,
            ]);
            for profile in certificate.profiles {
                context_digests.push(profile.effective_options);
                for source in profile.configuration_sources.into_iter().chain(
                    profile
                        .lookups
                        .into_iter()
                        .filter_map(|lookup| lookup.source),
                ) {
                    derivation_parents.push(FactRef::File(source.span().file()));
                    sources.push(source);
                }
            }
        }
    }

    if decision.explanation.rule == ResolutionRule::CppWrittenInclude {
        let proof = lookup
            .cxx
            .proof(occurrence)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        sources.extend(proof.sources.iter().cloned());
        sources.push(proof.definition.clone());
        derivation_parents.push(FactRef::Fact(proof.definition_id));
        derivation_parents.extend(proof.owners.iter().copied().map(FactRef::Entity));
    }

    if decision.explanation.rule == ResolutionRule::RustDirectFunctionCall {
        let proof = lookup
            .rust
            .proof(occurrence)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        derivation_parents.push(FactRef::Fact(proof.envelope.id));
        derivation_parents.push(FactRef::Fact(proof.definition_id));
        sources.push(proof.definition.clone());
        if let Some((example, witness)) = proof.example {
            derivation_parents.push(FactRef::Entity(example.id));
            derivation_parents.push(FactRef::Fact(witness));
            sources.extend(example.evidence.source.iter().cloned());
        }
        if let Some(module) = proof.module {
            derivation_parents.push(FactRef::Entity(module.id));
            sources.extend(module.evidence.source.iter().cloned());
        } else {
            let file = lookup
                .files
                .get(&occurrence.file)
                .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
            derivation_parents.push(FactRef::File(file.id));
            sources.extend(file.evidence.source.iter().cloned());
        }
    }

    if matches!(
        decision.explanation.rule,
        ResolutionRule::ClassicProjectType
            | ResolutionRule::ClassicReferencedType
            | ResolutionRule::ClassicProjectConstruction
            | ResolutionRule::ClassicProjectMember
            | ResolutionRule::ClassicProjectDefaultMember
            | ResolutionRule::ClassicProjectArgument
            | ResolutionRule::ClassicProjectPointer
            | ResolutionRule::ClassicProjectModule
            | ResolutionRule::ClassicProjectEnum
            | ResolutionRule::VbaStandardNamespace
            | ResolutionRule::VbaStandardConstant
            | ResolutionRule::VbaStandardImplicitConstant
            | ResolutionRule::VbaStandardFunction
            | ResolutionRule::VbaStandardCall
            | ResolutionRule::VbaErrInstance
            | ResolutionRule::VbaErrProperty
            | ResolutionRule::VbaErrMethod
            | ResolutionRule::VbaErrCall
            | ResolutionRule::VbaCollectionType
            | ResolutionRule::VbaCollectionConstruction
            | ResolutionRule::VbaCollectionMember
            | ResolutionRule::VbaCollectionCall
    ) {
        let proof = lookup
            .classic
            .proof(occurrence)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        derivation_parents.push(FactRef::Fact(
            project_root.ok_or(ResolutionError::UnsupportedIdentityRemap)?,
        ));
        if let Some((owner, source)) = &proof.receiver {
            derivation_parents.push(FactRef::Entity(owner.id));
            sources.push(source.clone());
        }
        for parameter in lookup.classic.application_parameters(occurrence) {
            derivation_parents.push(FactRef::Entity(parameter.id));
            sources.extend(parameter.evidence.source.iter().cloned());
            tier = lower_tier(tier, parameter.tier);
            let provenance = lookup
                .provenance
                .get(&parameter.provenance)
                .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
            context_digests.push(provenance.build_context.digest());
        }
        sources.extend(lookup.classic.receiver_sources(occurrence).iter().cloned());
        if let Some(initializer) = lookup.classic.initializer(occurrence) {
            derivation_parents.push(FactRef::Entity(initializer.id));
            sources.extend(initializer.evidence.source.iter().cloned());
            tier = lower_tier(tier, initializer.tier);
            let provenance = lookup
                .provenance
                .get(&initializer.provenance)
                .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
            context_digests.push(provenance.build_context.digest());
        }
    }

    for candidate in &decision.explanation.candidates {
        let entity = lookup
            .entities
            .get(&candidate.symbol)
            .copied()
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        derivation_parents.push(FactRef::Entity(entity.id));
        tier = lower_tier(tier, entity.tier);
        if let Some(source) = &entity.evidence.source
            && !sources.contains(source)
        {
            sources.push(source.clone());
        }
        let entity_provenance = lookup
            .provenance
            .get(&entity.provenance)
            .copied()
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        context_digests.push(entity_provenance.build_context.digest());
    }
    if matches!(
        decision.explanation.rule,
        ResolutionRule::PerlPackageStorage
    ) {
        for envelope in lookup
            .perl
            .evidence(occurrence)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?
        {
            derivation_parents.push(FactRef::Fact(envelope.id));
            if let Some(source) = &envelope.evidence.source {
                sources.push(source.clone());
            }
        }
    }
    if decision.explanation.rule == ResolutionRule::FSharpQualifiedModule {
        for envelope in lookup
            .fsharp
            .evidence(occurrence)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?
        {
            derivation_parents.push(FactRef::Fact(envelope.id));
            if let Some(source) = &envelope.evidence.source {
                sources.push(source.clone());
            }
        }
        for entity in lookup
            .fsharp
            .entity_evidence(occurrence)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?
        {
            derivation_parents
                .extend([FactRef::Entity(entity.id), FactRef::Fact(entity.provenance)]);
            tier = lower_tier(tier, entity.tier);
            let entity_provenance = lookup
                .provenance
                .get(&entity.provenance)
                .copied()
                .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
            tier = lower_tier(tier, entity_provenance.tier);
            context_digests.push(entity_provenance.build_context.digest());
            if let Some(source) = &entity.evidence.source {
                sources.push(source.clone());
            }
        }
    }
    if matches!(
        decision.explanation.rule,
        ResolutionRule::GroovyInheritedType | ResolutionRule::GroovyStaticImport
    ) {
        let entry = lookup
            .groovy
            .inherited_entry(occurrence)
            .or_else(|| lookup.groovy.static_import_entry(occurrence))
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        sources.extend(entry.selection.sources.iter().cloned());
        derivation_parents.extend(entry.selection.facts.iter().copied());
        derivation_parents.push(FactRef::Fact(entry.envelope.id));
        if let Some(source) = &entry.envelope.evidence.source {
            sources.push(source.clone());
        }
    }
    if matches!(
        decision.explanation.rule,
        ResolutionRule::GroovyTypeImport | ResolutionRule::GroovyQualifiedHeader
    ) {
        let proof = lookup
            .groovy
            .proof(occurrence)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        if let Some((envelope, owner)) = proof.qualified_header {
            derivation_parents.push(FactRef::Fact(envelope.id));
            derivation_parents.push(FactRef::Entity(owner.id));
            sources.extend(envelope.evidence.source.iter().cloned());
            sources.extend(owner.evidence.source.iter().cloned());
        }
        for entity in proof.owners {
            derivation_parents.push(FactRef::Entity(entity.id));
            if let Some(source) = &entity.evidence.source {
                sources.push(source.clone());
            }
        }
        if let Some(binding) = proof.binding {
            derivation_parents.push(FactRef::Fact(binding.id));
            if let Some(source) = &binding.evidence.source {
                sources.push(source.clone());
                let selection = rootlight_ir::decode_groovy_binding_envelope(binding)
                    .map_err(|_| ResolutionError::UnsupportedIdentityRemap)?;
                sources.push(rootlight_ir::SourceRef::new(
                    source.repository(),
                    source.generation(),
                    selection.import,
                    source.content_hash(),
                    None,
                ));
            }
        }
        for coverage in proof.coverage {
            derivation_parents.push(FactRef::Fact(coverage.id));
            if let Some(source) = &coverage.evidence.source {
                sources.push(source.clone());
            }
        }
    }
    sources.sort_unstable();
    sources.dedup();
    derivation_parents.sort_unstable();
    derivation_parents.dedup();
    context_digests.sort_unstable();
    context_digests.dedup();

    let mut context_bytes = Vec::with_capacity(context_digests.len().saturating_mul(32));
    for digest in context_digests {
        context_bytes.extend_from_slice(digest.as_bytes());
    }
    let language = lookup
        .files
        .get(&occurrence.file)
        .map(|file| file.language.clone())
        .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
    let rule = match decision.explanation.rule {
        ResolutionRule::MatlabPrimaryFunctionCandidate => {
            "matlab-primary-function-v1.indexed_snapshot"
        }
        ResolutionRule::ClassicProjectType => "classic-project-type-v1.indexed_snapshot",
        ResolutionRule::ClassicReferencedType => "classic-referenced-type-v1.indexed_snapshot",
        ResolutionRule::ClassicProjectConstruction => {
            "classic-project-construction-v1.indexed_snapshot"
        }
        ResolutionRule::ClassicProjectModule => "classic-project-module-v1.indexed_snapshot",
        ResolutionRule::ClassicProjectEnum => "classic-project-enum-v1.indexed_snapshot",
        ResolutionRule::VbaStandardNamespace => "vba-standard-namespace-v1.indexed_snapshot",
        ResolutionRule::VbaStandardConstant => "vba-standard-constant-v1.indexed_snapshot",
        ResolutionRule::VbaStandardImplicitConstant => {
            "vba-standard-implicit-constant-v1.indexed_snapshot"
        }
        ResolutionRule::VbaStandardFunction => "vba-standard-function-v1.indexed_snapshot",
        ResolutionRule::VbaStandardCall => "vba-standard-call-v1.indexed_snapshot",
        ResolutionRule::VbaErrInstance => "vba-err-instance-v1.indexed_snapshot",
        ResolutionRule::VbaErrProperty => "vba-err-property-v1.indexed_snapshot",
        ResolutionRule::VbaErrMethod => "vba-err-method-v1.indexed_snapshot",
        ResolutionRule::VbaErrCall => "vba-err-call-v1.indexed_snapshot",
        ResolutionRule::VbaCollectionType => "vba-collection-type-v1.indexed_snapshot",
        ResolutionRule::VbaCollectionConstruction => {
            "vba-collection-construction-v1.indexed_snapshot"
        }
        ResolutionRule::VbaCollectionMember => "vba-collection-member-v1.indexed_snapshot",
        ResolutionRule::VbaCollectionCall => "vba-collection-call-v1.indexed_snapshot",
        ResolutionRule::TypeScriptRelativeModule => crate::typescript::RULE,
        ResolutionRule::TypeScriptConfiguredModule => crate::typescript::CONFIGURED_RULE,
        ResolutionRule::TypeScriptCompilerModule => crate::typescript::COMPILER_RULE,
        ResolutionRule::TypeScriptCompilerAmbientPartial => crate::typescript::AMBIENT_PARTIAL_RULE,
        ResolutionRule::TypeScriptCompilerKey => crate::typescript::COMPILER_KEY_RULE,
        ResolutionRule::TypeScriptCompilerJsx => crate::typescript::jsx::RULE,
        ResolutionRule::TypeScriptCompilerProperty => crate::typescript::property::RULE,
        ResolutionRule::TypeScriptCompilerUmdType => crate::typescript::umd::RULE,
        ResolutionRule::TypeScriptCompilerUmdConstructorAlias => {
            crate::typescript::umd_constructor_alias::RULE
        }
        ResolutionRule::TypeScriptCompilerExportEquals => crate::typescript::export_equals::RULE,
        ResolutionRule::TypeScriptCompilerPackageGlobal => package_globals::RULE,
        ResolutionRule::TypeScriptCompilerLocalKey => crate::typescript::local_keys::RULE,
        ResolutionRule::MarkdownSiblingDocument => "markdown-sibling-document-v1.indexed_snapshot",
        ResolutionRule::ElmModuleImport => "elm-module-import-v1.indexed_snapshot",
        ResolutionRule::ElmLocalType => "elm-local-type-v1.indexed_snapshot",
        ResolutionRule::ClassicProjectMember => "classic-project-member-v1.indexed_snapshot",
        ResolutionRule::ClassicProjectDefaultMember => {
            "classic-project-default-member-v1.indexed_snapshot"
        }
        ResolutionRule::ClassicProjectArgument => "classic-project-argument-v1.indexed_snapshot",
        ResolutionRule::ClassicProjectPointer => "classic-project-pointer-v1.indexed_snapshot",
        ResolutionRule::GroovyStaticImport => "groovy-static-import-v1.indexed_snapshot",
        ResolutionRule::GroovyInheritedType => "groovy-inherited-type-v1.indexed_snapshot",
        ResolutionRule::GroovyQualifiedHeader => "groovy-qualified-header-v1.indexed_snapshot",
        ResolutionRule::GroovyTypeImport => "groovy-type-import-v1.indexed_snapshot",
        ResolutionRule::PerlPackageStorage => "perl-package-storage-v1.indexed_snapshot",
        ResolutionRule::RustDirectFunctionCall => "rust-direct-function-v1.written_module",
        ResolutionRule::CppWrittenInclude => {
            "cpp-written-include-v1.partial-indexed-namespace-no-compiler-overload-adl-preprocessor-sdk-closure"
        }
        ResolutionRule::FSharpQualifiedModule => lookup
            .fsharp
            .rule(occurrence)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?,
        ResolutionRule::LexicalScope => "scope-v1.lexical_scope",
        ResolutionRule::Import => "scope-v1.import",
    };
    let mut record = ProvenanceRecord {
        id: FactId::from_bytes([0; 20]),
        repository: occurrence.repository,
        generation: occurrence.generation,
        producer_kind: ProducerKind::Rule,
        producer: producer.clone(),
        binary_digest: context.binary_digest(),
        frontend_version: Some(RESOLVER_PROVIDER_VERSION.to_owned()),
        language,
        tier,
        build_context: BuildContextIdentity::new(content_hash(&context_bytes)),
        input_sources: sources.clone(),
        evidence_sources: sources,
        derivation_parents,
        rule: Some(rule.to_owned()),
    };
    record.id = derive_provenance_record_id(&record).map_err(ResolutionError::FactIdentity)?;
    Ok(record)
}

fn automatic_initializer_provenance(
    lookup: &CandidateIndex<'_>,
    occurrence: &OccurrenceRecord,
    proof: &crate::classic::AutomaticInitialization<'_>,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    project_root: FactId,
) -> Result<ProvenanceRecord, ResolutionError> {
    let file = lookup
        .files
        .get(&occurrence.file)
        .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
    let parent = lookup
        .provenance
        .get(&file.provenance)
        .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
    let mut record = (**parent).clone();
    record.producer_kind = ProducerKind::Rule;
    record.producer = producer.clone();
    record.binary_digest = context.binary_digest();
    record.frontend_version = Some(RESOLVER_PROVIDER_VERSION.to_owned());
    record.language = "vba".to_owned();
    record.input_sources = vec![occurrence.source.clone(), proof.type_source.clone()];
    record
        .input_sources
        .extend(proof.read_sources.iter().cloned());
    record.derivation_parents = vec![FactRef::Fact(project_root), FactRef::Fact(occurrence.id)];
    let mut contexts = vec![parent.build_context.digest()];
    for entity in [proof.variable, proof.class, proof.initializer] {
        record
            .input_sources
            .extend(entity.evidence.source.iter().cloned());
        record.derivation_parents.push(FactRef::Entity(entity.id));
        record.tier = lower_tier(record.tier, entity.tier);
        let provenance = lookup
            .provenance
            .get(&entity.provenance)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        contexts.push(provenance.build_context.digest());
    }
    contexts.sort_unstable();
    contexts.dedup();
    let bytes: Vec<_> = contexts
        .iter()
        .flat_map(|hash| hash.as_bytes().iter().copied())
        .collect();
    record.build_context = BuildContextIdentity::new(content_hash(&bytes));
    record.input_sources.sort_unstable();
    record.input_sources.dedup();
    record.evidence_sources = record.input_sources.clone();
    record.derivation_parents.sort_unstable();
    record.derivation_parents.dedup();
    // Calls describes a possible static dependency, not an unconditional runtime
    // event. Keep the Nothing guard explicit and preserve the storage target.
    record.rule = Some("classic-automatic-initialization-v1.when_nothing".to_owned());
    record.id = derive_provenance_record_id(&record).map_err(ResolutionError::FactIdentity)?;
    Ok(record)
}

fn invalidate_typescript_spelling_candidates(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<BindingSites, ResolutionError> {
    let mut class_names = BTreeSet::new();
    let mut alias_fields = BTreeSet::new();
    let mut local_aliases = BTreeSet::new();
    let mut computed_methods = BTreeSet::new();
    let mut binding_sites = BindingSites::default();
    for occurrence in &document.occurrences {
        cancellation.check()?;
        binding_sites.observe(occurrence);
        if occurrence.role == OccurrenceRole::Definition
            && let OccurrenceTarget::Resolved { symbol } = occurrence.target
        {
            match occurrence.syntax_kind.as_str() {
                "typescript.computed_source_method.definition" => {
                    computed_methods.insert(symbol);
                }
                "typescript.class_expression.type_identifier.definition" => {
                    class_names.insert(symbol);
                }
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
                | "typescript.computed_source_field.definition" => {
                    alias_fields.insert(symbol);
                }
                "typescript.local_type_alias.type_identifier.definition" => {
                    local_aliases.insert(symbol);
                }
                _ => {}
            }
        }
    }
    if class_names.is_empty()
        && alias_fields.is_empty()
        && local_aliases.is_empty()
        && computed_methods.is_empty()
    {
        return Ok(binding_sites);
    }
    let mut restricted = BTreeSet::new();
    for entity in &document.entities {
        cancellation.check()?;
        if entity.language == "typescript"
            && ((entity.kind == EntityKind::Class && class_names.contains(&entity.id))
                || (entity.kind == EntityKind::Field && alias_fields.contains(&entity.id))
                || (entity.kind == EntityKind::Method
                    && computed_methods.contains(&entity.id)
                    && entity.canonical_name == "<computed-method>"
                    && entity.flags.contains(&EntityFlag::Synthetic))
                || (entity.kind == EntityKind::TypeAlias && local_aliases.contains(&entity.id)))
        {
            restricted.insert(entity.id);
        }
    }
    if restricted.is_empty() {
        return Ok(binding_sites);
    }
    let mut files = BTreeSet::new();
    for file in &document.files {
        cancellation.check()?;
        if file.language == "typescript" {
            files.insert(file.id);
        }
    }
    let mut remap = BTreeMap::new();
    let mut roles = BTreeMap::new();
    for occurrence in &mut document.occurrences {
        cancellation.check()?;
        if !files.contains(&occurrence.file) || !crate::engine::resolvable_occurrence(occurrence) {
            continue;
        }
        let OccurrenceTarget::Candidates {
            symbols,
            total_count,
            ..
        } = &mut occurrence.target
        else {
            continue;
        };
        let previous = symbols.len();
        symbols.retain(|symbol| !restricted.contains(symbol));
        let removed = previous - symbols.len();
        if removed == 0 {
            continue;
        }
        *total_count = total_count
            .checked_sub(u64::try_from(removed).map_err(|_| ResolutionError::CountOverflow)?)
            .ok_or(ResolutionError::CountOverflow)?;
        if symbols.is_empty() {
            occurrence.target = OccurrenceTarget::Unresolved {
                text_hash: occurrence.syntactic_text_hash,
            };
        }
        occurrence.confidence = Confidence::new(0).expect("zero confidence is valid");
        let old = occurrence.id;
        occurrence.id =
            derive_occurrence_record_id(occurrence).map_err(ResolutionError::FactIdentity)?;
        remap.insert(old, occurrence.id);
        roles.insert(old, occurrence.role);
    }
    if remap.is_empty() {
        return Ok(binding_sites);
    }
    let mut removed = BTreeMap::new();
    for relation in &document.relations {
        cancellation.check()?;
        let RelationEndpoint::Occurrence(subject) = relation.subject else {
            continue;
        };
        if roles.get(&subject).is_some_and(|role| {
            relation_predicate(*role) == Some(relation.predicate)
                // Project TypeUse observations retain RefersTo; resolver-owned
                // type selections use UsesType. Both lose the refused binding.
                || (*role == OccurrenceRole::TypeUse
                    && relation.predicate == RelationPredicate::RefersTo)
                || (*role == OccurrenceRole::CallSite
                    && relation.predicate == RelationPredicate::DispatchCandidate)
        }) && matches!(relation.object, RelationEndpoint::Entity(symbol) if restricted.contains(&symbol))
        {
            removed.insert(relation.id, relation.id);
        }
    }
    document
        .relations
        .retain(|relation| !removed.contains_key(&relation.id));
    ensure_relation_remap_is_safe(document, &removed)?;
    ensure_nonrelation_remap_is_safe(document, &remap)?;
    let relations = remap_existing_relations(&mut document.relations, &remap, cancellation)?;
    ensure_relation_remap_is_safe(document, &relations)?;
    Ok(binding_sites)
}

fn apply_target(occurrence: &mut OccurrenceRecord, decision: &ResolutionDecision) {
    match &decision.outcome {
        ResolutionOutcome::Resolved { symbol, confidence } => {
            occurrence.target = OccurrenceTarget::Resolved { symbol: *symbol };
            occurrence.confidence = *confidence;
        }
        ResolutionOutcome::Candidates {
            symbols,
            total_count,
            completeness,
            confidence,
        } => {
            let mut symbols = symbols.clone();
            symbols.sort_unstable();
            symbols.dedup();
            occurrence.target = OccurrenceTarget::Candidates {
                symbols,
                total_count: *total_count,
                completeness: *completeness,
            };
            occurrence.confidence = *confidence;
        }
        ResolutionOutcome::Unresolved { .. } => {}
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RelationSemantics {
    RoleOnly,
    RetainedInvocation,
    ImplicitAccessor,
    Initializer(SymbolId),
}

fn relation_semantics(
    occurrence: &OccurrenceRecord,
    decision: &ResolutionDecision,
    lookup: &CandidateIndex<'_>,
) -> RelationSemantics {
    let ResolutionOutcome::Resolved { symbol, .. } = decision.outcome else {
        return RelationSemantics::RoleOnly;
    };
    if decision.explanation.rule == ResolutionRule::Import
        && lookup.retains_python_import_call(occurrence.id, symbol)
    {
        return RelationSemantics::RetainedInvocation;
    }
    if occurrence.id == decision.occurrence
        && decision.explanation.rule == ResolutionRule::ClassicProjectConstruction
        && let Some(initializer) = lookup.classic.initializer(occurrence)
    {
        return RelationSemantics::Initializer(initializer.id);
    }
    // Selection belongs to the original occurrence identity, before application
    // remaps it. A method name or a common-IR target alone cannot prove a call.
    if occurrence.id == decision.occurrence
        && occurrence.role == OccurrenceRole::Reference
        && occurrence.syntax_kind == "groovy.identifier.reference"
        && decision.explanation.rule == ResolutionRule::GroovyStaticImport
        && lookup
            .groovy
            .static_import_entry(occurrence)
            .is_some_and(|entry| {
                entry.envelope.namespace == rootlight_ir::GROOVY_VALUE_LOOKUP_NAMESPACE
                    && entry.envelope.evidence.source.as_ref() == Some(&occurrence.source)
                    && entry.selection.target.is_some_and(|target| {
                        target.id == symbol && target.kind == rootlight_ir::EntityKind::Method
                    })
            })
    {
        RelationSemantics::ImplicitAccessor
    } else {
        RelationSemantics::RoleOnly
    }
}

fn append_relation_specs(
    occurrence: &OccurrenceRecord,
    decision: &ResolutionDecision,
    semantics: RelationSemantics,
    relations: &mut Vec<RelationRecord>,
    budget: &mut OutputRecordBudget,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    let mut append = |relation: PendingRelation| -> Result<(), ResolutionError> {
        cancellation.check()?;
        budget.reserve_relation()?;
        relations.push(relation.into_record()?);
        Ok(())
    };
    match &decision.outcome {
        ResolutionOutcome::Resolved { symbol, confidence } => {
            if semantics != RelationSemantics::RetainedInvocation
                && let Some(predicate) = relation_predicate(occurrence.role)
            {
                append(pending_relation(
                    occurrence,
                    *symbol,
                    predicate,
                    *confidence,
                    decision.explanation.rule,
                ))?;
            }
            if semantics == RelationSemantics::ImplicitAccessor {
                append(pending_relation(
                    occurrence,
                    *symbol,
                    RelationPredicate::Calls,
                    *confidence,
                    decision.explanation.rule,
                ))?;
            }
            if let RelationSemantics::Initializer(initializer) = semantics {
                append(pending_relation(
                    occurrence,
                    initializer,
                    RelationPredicate::Calls,
                    *confidence,
                    decision.explanation.rule,
                ))?;
            }
        }
        ResolutionOutcome::Candidates { symbols, .. }
            if occurrence.role == OccurrenceRole::CallSite =>
        {
            for symbol in symbols {
                let confidence = decision
                    .explanation
                    .candidates
                    .iter()
                    .find(|candidate| candidate.symbol == *symbol)
                    .map_or(occurrence.confidence, |candidate| candidate.score);
                append(pending_relation(
                    occurrence,
                    *symbol,
                    RelationPredicate::DispatchCandidate,
                    confidence,
                    decision.explanation.rule,
                ))?;
            }
        }
        ResolutionOutcome::Candidates { .. } | ResolutionOutcome::Unresolved { .. } => {}
    }
    Ok(())
}

fn pending_relation(
    occurrence: &OccurrenceRecord,
    target: SymbolId,
    predicate: RelationPredicate,
    confidence: Confidence,
    rule: ResolutionRule,
) -> PendingRelation {
    PendingRelation {
        repository: occurrence.repository,
        generation: occurrence.generation,
        occurrence: occurrence.id,
        subject: relation_subject(occurrence, predicate, rule),
        target,
        predicate,
        confidence,
        provenance: occurrence.provenance,
        source: occurrence.source.clone(),
    }
}

fn relation_subject(
    occurrence: &OccurrenceRecord,
    predicate: RelationPredicate,
    rule: ResolutionRule,
) -> RelationEndpoint {
    // These native selections retain the enclosing owner used by their
    // same-file adapters. Other calls keep occurrence-based endpoints.
    let proven_call_owner = matches!(
        rule,
        ResolutionRule::GroovyStaticImport | ResolutionRule::FSharpQualifiedModule
    ) && predicate == RelationPredicate::Calls;
    if (proven_call_owner
        || matches!(
            predicate,
            RelationPredicate::Extends
                | RelationPredicate::Implements
                | RelationPredicate::Satisfies
                | RelationPredicate::Embeds
                | RelationPredicate::MixesIn
                | RelationPredicate::Overrides
        ))
        && let Some(enclosing) = occurrence.enclosing
    {
        RelationEndpoint::Entity(enclosing)
    } else {
        RelationEndpoint::Occurrence(occurrence.id)
    }
}

fn relation_predicate(role: OccurrenceRole) -> Option<RelationPredicate> {
    match role {
        OccurrenceRole::Reference | OccurrenceRole::DecoratorUse | OccurrenceRole::MacroUse => {
            Some(RelationPredicate::RefersTo)
        }
        OccurrenceRole::CallSite => Some(RelationPredicate::Calls),
        OccurrenceRole::TypeUse => Some(RelationPredicate::UsesType),
        OccurrenceRole::ImportUse => Some(RelationPredicate::Imports),
        OccurrenceRole::InheritanceUse => Some(RelationPredicate::Extends),
        OccurrenceRole::ImplementationUse => Some(RelationPredicate::Implements),
        OccurrenceRole::RouteUse => Some(RelationPredicate::CallsRoute),
        OccurrenceRole::TestUse => Some(RelationPredicate::Tests),
        OccurrenceRole::Read => Some(RelationPredicate::Reads),
        OccurrenceRole::Write => Some(RelationPredicate::Writes),
        OccurrenceRole::Definition
        | OccurrenceRole::Declaration
        | OccurrenceRole::Documentation
        | OccurrenceRole::StringEvidence => None,
    }
}

fn remap_resolution_output(
    document: &mut NormalizedIrDocument,
    occurrence_remap: &BTreeMap<FactId, FactId>,
    mut assignments: Vec<typescript_property::SelectedAssignment>,
    cancellation: &Cancellation,
) -> Result<
    (
        Vec<typescript_property::SelectedAssignment>,
        typescript_property::AssignmentWork,
    ),
    ResolutionError,
> {
    let assignment_work = typescript_property::AssignmentWork::measure(&assignments)?;
    let relation_remap = if assignments.is_empty() {
        ensure_nonrelation_remap_is_safe(document, occurrence_remap)?;
        remap_existing_relations(&mut document.relations, occurrence_remap, cancellation)?
    } else {
        let expected = assignments
            .iter()
            .map(|assignment| (assignment.witness.gap.id, &assignment.witness.gap))
            .collect::<BTreeMap<_, _>>();
        let effects = assignments
            .iter()
            .flat_map(|assignment| {
                std::iter::once(assignment.witness.write.id)
                    .chain(assignment.witness.read.as_ref().map(|(_, read)| read.id))
            })
            .collect::<BTreeSet<_>>();
        let mut gaps = BTreeSet::new();
        let mut used = BTreeSet::new();
        // The ordinary remap already visits these records. Collect exact
        // assignment witnesses while those existing traversals are in progress.
        ensure_nonrelation_remap_with_observers(
            document,
            occurrence_remap,
            |gap| {
                if expected
                    .get(&gap.id)
                    .is_some_and(|expected| *expected == gap)
                {
                    gaps.insert(gap.id);
                }
            },
            |parents| observe_assignment_dependencies(parents, &effects, &mut used),
            |_, _| (false, false),
            None,
        )?;
        let relation_remap = remap_relations_and_observe(
            &mut document.relations,
            occurrence_remap,
            |relation| {
                for endpoint in [relation.subject, relation.object] {
                    if let RelationEndpoint::Occurrence(id) = endpoint
                        && effects.contains(&id)
                    {
                        used.insert(id);
                    }
                }
                observe_assignment_dependencies(&relation.evidence.derivation, &effects, &mut used);
            },
            |_, _| {},
            |id| occurrence_remap.get(&id).copied(),
            cancellation,
        )?;
        assignments.retain(|assignment| {
            gaps.contains(&assignment.witness.gap.id)
                && !used.contains(&assignment.witness.write.id)
                && assignment
                    .witness
                    .read
                    .as_ref()
                    .is_none_or(|(_, read)| !used.contains(&read.id))
        });
        relation_remap
    };
    ensure_relation_remap_is_safe(document, &relation_remap)?;
    Ok((assignments, assignment_work))
}

fn observe_assignment_dependencies(
    parents: &[FactRef],
    effects: &BTreeSet<FactId>,
    used: &mut BTreeSet<FactId>,
) {
    for parent in parents {
        if let FactRef::Fact(id) = parent
            && effects.contains(id)
        {
            used.insert(*id);
        }
    }
}

fn remap_existing_relations(
    relations: &mut [RelationRecord],
    occurrence_remap: &BTreeMap<FactId, FactId>,
    cancellation: &Cancellation,
) -> Result<BTreeMap<FactId, FactId>, ResolutionError> {
    remap_relations_and_observe(
        relations,
        occurrence_remap,
        |_| {},
        |_, _| {},
        |id| occurrence_remap.get(&id).copied(),
        cancellation,
    )
}

fn remap_relations_and_observe(
    relations: &mut [RelationRecord],
    occurrence_remap: &BTreeMap<FactId, FactId>,
    mut observe_before: impl FnMut(&RelationRecord),
    mut observe_after: impl FnMut(usize, &RelationRecord),
    mut remap_parent: impl FnMut(FactId) -> Option<FactId>,
    cancellation: &Cancellation,
) -> Result<BTreeMap<FactId, FactId>, ResolutionError> {
    let mut relation_remap = BTreeMap::new();
    for (ordinal, relation) in relations.iter_mut().enumerate() {
        cancellation.check()?;
        observe_before(relation);
        let old_id = relation.id;
        let mut changed = remap_endpoint(&mut relation.subject, occurrence_remap);
        changed |= remap_endpoint(&mut relation.object, occurrence_remap);
        changed |= remap_fact_refs(&mut relation.evidence.derivation, &mut remap_parent);
        if changed {
            relation.id =
                derive_relation_record_id(relation).map_err(ResolutionError::FactIdentity)?;
            relation_remap.insert(old_id, relation.id);
        }
        observe_after(ordinal, relation);
    }
    Ok(relation_remap)
}

fn remap_endpoint(
    endpoint: &mut RelationEndpoint,
    occurrence_remap: &BTreeMap<FactId, FactId>,
) -> bool {
    let RelationEndpoint::Occurrence(id) = endpoint else {
        return false;
    };
    let Some(replacement) = occurrence_remap.get(id) else {
        return false;
    };
    *id = *replacement;
    true
}

fn remap_fact_refs(
    references: &mut [FactRef],
    remap: &mut impl FnMut(FactId) -> Option<FactId>,
) -> bool {
    let mut changed = false;
    for reference in references {
        if let FactRef::Fact(id) = reference
            && let Some(replacement) = remap(*id)
        {
            *id = replacement;
            changed = true;
        }
    }
    changed
}

fn ensure_nonrelation_remap_is_safe(
    document: &NormalizedIrDocument,
    occurrence_remap: &BTreeMap<FactId, FactId>,
) -> Result<(), ResolutionError> {
    ensure_nonrelation_remap_with_observers(
        document,
        occurrence_remap,
        |_| {},
        |_| {},
        |_, _| (false, false),
        None,
    )
}

fn ensure_nonrelation_remap_with_observers(
    document: &NormalizedIrDocument,
    occurrence_remap: &BTreeMap<FactId, FactId>,
    mut observe_gap: impl FnMut(&rootlight_ir::SkippedRegion),
    mut observe_parents: impl FnMut(&[FactRef]),
    mut observe_occurrence: impl FnMut(usize, &OccurrenceRecord) -> (bool, bool),
    package: Option<(
        &mut typescript_aliased_imports::ParentProbe,
        &mut crate::typescript::CaptureCensus,
    )>,
) -> Result<(), ResolutionError> {
    let (mut alias_parents, mut capture) = package.unzip();
    let mut evidence_unsafe =
        |parents: &[FactRef], probe: &mut Option<&mut typescript_aliased_imports::ParentProbe>| {
            observe_parents(parents);
            if let Some(probe) = probe {
                probe.check_evidence(parents, occurrence_remap)
            } else {
                contains_remapped_fact(parents, occurrence_remap)
            }
        };
    let unsafe_occurrence = document
        .occurrences
        .iter()
        .enumerate()
        .any(|(ordinal, site)| {
            let (legacy, direct) = observe_occurrence(ordinal, site);
            if let Some(probe) = &mut alias_parents {
                if legacy {
                    probe.watch(site);
                }
                if direct {
                    probe.watch_direct(site);
                }
            }
            evidence_unsafe(&site.evidence.derivation, &mut alias_parents)
        });
    if !unsafe_occurrence && let Some(probe) = &mut alias_parents {
        probe.finish_occurrences(occurrence_remap);
    }
    let unsafe_evidence = unsafe_occurrence
        || document
            .files
            .iter()
            .map(|record| &record.evidence)
            .chain(document.entities.iter().map(|record| &record.evidence))
            .chain(
                document
                    .source_mappings
                    .iter()
                    .map(|record| &record.evidence),
            )
            .chain(
                document
                    .coverage_records
                    .iter()
                    .map(|record| &record.evidence),
            )
            .chain(
                document
                    .skipped_regions
                    .iter()
                    .inspect(|region| observe_gap(region))
                    .map(|record| &record.evidence),
            )
            .chain(document.diagnostics.iter().map(|record| &record.evidence))
            .chain(
                document
                    .extensions
                    .iter()
                    .inspect(|extension| {
                        if let Some(capture) = &mut capture {
                            capture.observe(extension);
                        }
                    })
                    .map(|record| &record.evidence),
            )
            .any(|evidence| evidence_unsafe(&evidence.derivation, &mut alias_parents));
    let unsafe_reference = unsafe_evidence
        || document
            .provenance
            .iter()
            .enumerate()
            .any(|(ordinal, record)| {
                observe_parents(&record.derivation_parents);
                if let Some(probe) = &mut alias_parents {
                    probe.observe_native_provenance(ordinal, record);
                }
                if let Some(capture) = &mut capture {
                    capture.observe_producer(ordinal, record);
                }
                alias_parents
                    .as_deref_mut()
                    .and_then(|probe| probe.check(&record.derivation_parents))
                    .unwrap_or_else(|| {
                        contains_remapped_fact(&record.derivation_parents, occurrence_remap)
                    })
            });
    if unsafe_reference {
        Err(ResolutionError::UnsupportedIdentityRemap)
    } else {
        Ok(())
    }
}

fn ensure_relation_remap_is_safe(
    document: &NormalizedIrDocument,
    relation_remap: &BTreeMap<FactId, FactId>,
) -> Result<(), ResolutionError> {
    if relation_remap.is_empty() {
        return Ok(());
    }
    let relation_dependency = document
        .relations
        .iter()
        .any(|record| contains_remapped_fact(&record.evidence.derivation, relation_remap));
    if relation_dependency {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    ensure_nonrelation_remap_is_safe(document, relation_remap)
}

fn contains_remapped_fact(references: &[FactRef], remap: &BTreeMap<FactId, FactId>) -> bool {
    references
        .iter()
        .any(|reference| matches!(reference, FactRef::Fact(id) if remap.contains_key(id)))
}

fn lower_tier(left: AnalysisTier, right: AnalysisTier) -> AnalysisTier {
    if tier_rank(left) <= tier_rank(right) {
        left
    } else {
        right
    }
}

fn tier_rank(tier: AnalysisTier) -> u8 {
    match tier {
        AnalysisTier::TierA => 4,
        AnalysisTier::TierB => 3,
        AnalysisTier::TierC => 2,
        AnalysisTier::TierD => 1,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use rootlight_cancel::Cancellation;
    use rootlight_ids::{FactId, FileId, GenerationId, RepositoryId, SymbolId, content_hash};
    use rootlight_ir::{
        Confidence, CoverageStatus, FactEvidence, IrDocumentValidationError, OccurrenceRecord,
        OccurrenceRole, OccurrenceTarget, SourceRef, SourceSpan,
    };

    use crate::{CompletenessAssumption, ResolutionError, ResolutionExplanation};

    use super::{
        OutputRecordBudget, RESOLVER_PROVIDER_NAME, RESOLVER_PROVIDER_VERSION, ResolutionDecision,
        ResolutionOutcome, ResolutionRule, append_relation_specs, apply_target,
    };

    fn vba_recovery_fixture(
        generation: GenerationId,
    ) -> (rootlight_ir::NormalizedIrDocument, Vec<OccurrenceRecord>) {
        use rootlight_ir::{FactRef, derive_provenance_record_id};

        let fixture = sharded_provenance_fixture(generation);
        let mut document = fixture.document;
        let source = SourceRef::new(
            document.repository,
            generation,
            SourceSpan::new(document.files[0].id, 0, 1).unwrap(),
            document.files[0].content_hash,
            None,
        );
        let mut sites = Vec::new();
        for parent in fixture.proofs {
            let mut proof = document
                .provenance
                .iter()
                .find(|record| record.id == parent)
                .unwrap()
                .clone();
            proof.input_sources = vec![source.clone()];
            proof.evidence_sources = vec![source.clone()];
            proof.derivation_parents = vec![FactRef::Fact(parent)];
            proof.rule = Some("vba-standard-call-v1.indexed_snapshot".to_owned());
            proof.id = derive_provenance_record_id(&proof).unwrap();
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([0; 20]),
                repository: document.repository,
                generation,
                file: source.span().file(),
                source: source.clone(),
                role: OccurrenceRole::Reference,
                enclosing: None,
                target: OccurrenceTarget::Resolved {
                    symbol: SymbolId::from_bytes([42; 20]),
                },
                syntactic_text_hash: content_hash(b"a"),
                syntax_kind: "vba.application.reference".to_owned(),
                provenance: proof.id,
                confidence: Confidence::new(1_000).unwrap(),
                evidence: FactEvidence {
                    source: Some(source.clone()),
                    derivation: vec![FactRef::Fact(proof.id)],
                },
            };
            site.id = rootlight_ir::derive_occurrence_record_id(&site).unwrap();
            // Sites are collector inputs, not facts of the projection document;
            // the authored support DAG needs no invented target declaration.
            sites.push(site);
            document.provenance.push(proof);
        }
        (document, sites)
    }

    fn vba_recovery_origins<'a>(
        document: &'a rootlight_ir::NormalizedIrDocument,
        sites: &'a [OccurrenceRecord],
    ) -> super::VbaOriginProofs<'a> {
        let mut resolved = super::VbaResolvedGapProofs::new();
        let mut work = crate::engine::ResolutionWorkBudget::new(1_000);
        for site in sites.iter().rev().chain(sites.first()) {
            let proof = document
                .provenance
                .iter()
                .find(|record| record.id == site.provenance)
                .unwrap();
            super::record_vba_target_recovery(
                &mut resolved,
                sites[0].source.clone(),
                "vba-call-or-index-target-unavailable",
                site,
                proof,
                &mut work,
            )
            .unwrap();
        }
        assert_eq!(work.consumed(), sites.len() + 1);
        assert_eq!(resolved.len(), 1, "support multiplicity is not a gap count");
        resolved.pop_first().unwrap().1
    }

    fn vba_recovery_document_fixture(
        generation: GenerationId,
    ) -> rootlight_ir::NormalizedIrDocument {
        use rootlight_ir::{
            AnalysisTier, ContainerRef, CoverageRecord, CoverageScope, EntityKind, EntityRecord,
            EntityVisibility, FactDomain, SkippedRegion, SkippedRegionReason,
        };

        let (mut document, sites) = vba_recovery_fixture(generation);
        let file = &document.files[0];
        let file_source = file.evidence.source.clone().unwrap();
        document.entities.push(EntityRecord {
            id: SymbolId::from_bytes([42; 20]),
            repository: document.repository,
            generation,
            kind: EntityKind::Function,
            language: file.language.clone(),
            tier: AnalysisTier::TierB,
            canonical_name: "authored_target".to_owned(),
            display_name: "AuthoredTarget".to_owned(),
            qualified_name: "Module.AuthoredTarget".to_owned(),
            container: Some(ContainerRef::File(file.id)),
            visibility: EntityVisibility::Public,
            flags: Vec::new(),
            provenance: file.provenance,
            evidence: FactEvidence {
                source: Some(file_source.clone()),
                derivation: Vec::new(),
            },
        });
        let mut gap = SkippedRegion {
            id: FactId::from_bytes([0; 20]),
            repository: document.repository,
            generation,
            source: sites[0].source.clone(),
            domain: FactDomain::Relations,
            reason: SkippedRegionReason::UnsupportedConstruct,
            detail: "vba-call-or-index-target-unavailable".to_owned(),
            provenance: file.provenance,
            evidence: FactEvidence {
                source: Some(sites[0].source.clone()),
                derivation: Vec::new(),
            },
        };
        gap.id = rootlight_ir::derive_skipped_region_id(&gap).unwrap();
        let mut coverage = CoverageRecord {
            id: FactId::from_bytes([0; 20]),
            repository: document.repository,
            generation,
            scope: CoverageScope::File(file.id),
            domain: FactDomain::Relations,
            tier: AnalysisTier::TierB,
            status: CoverageStatus::Bounded,
            discovered: 1,
            indexed: 0,
            skipped: 1,
            provenance: file.provenance,
            evidence: FactEvidence {
                source: Some(file_source),
                derivation: Vec::new(),
            },
        };
        coverage.id = rootlight_ir::derive_coverage_record_id(&coverage).unwrap();
        document.occurrences = sites;
        document.skipped_regions.push(gap);
        document.coverage_records.push(coverage);
        rootlight_ir::canonicalize_ir_document(
            document,
            &rootlight_ir::IrLimits::default(),
            &rootlight_ir::ExtensionSupport::default(),
        )
        .unwrap()
    }

    fn vba_provenance_closure(
        document: &rootlight_ir::NormalizedIrDocument,
        root: FactId,
    ) -> std::collections::BTreeSet<FactId> {
        let records: std::collections::BTreeMap<_, _> = document
            .provenance
            .iter()
            .map(|record| (record.id, record))
            .collect();
        let mut pending = vec![root];
        let mut visited = std::collections::BTreeSet::new();
        while let Some(id) = pending.pop() {
            if !visited.insert(id) {
                continue;
            }
            for parent in &records[&id].derivation_parents {
                if let rootlight_ir::FactRef::Fact(parent) = parent {
                    pending.push(*parent);
                }
            }
        }
        visited
    }

    #[test]
    fn vba_recovery_counts_one_gap_and_retains_every_independent_support() {
        let mut document = vba_recovery_document_fixture(GenerationId::from_bytes([2; 20]));
        let original_occurrences = document.occurrences.clone();
        let supports: std::collections::BTreeSet<_> = original_occurrences
            .iter()
            .map(|site| site.provenance)
            .collect();
        assert_eq!(supports.len(), 9);
        let mut expected = supports.clone();
        for &proof in &supports {
            expected.extend(vba_provenance_closure(&document, proof));
        }
        let mut work = crate::engine::ResolutionWorkBudget::new(100_000);
        super::reconcile_vba_target_gaps(&mut document, &mut work, &Cancellation::new()).unwrap();
        assert!(document.skipped_regions.is_empty());
        assert_eq!(document.occurrences, original_occurrences);
        let coverage = &document.coverage_records[0];
        assert_eq!(
            (coverage.discovered, coverage.indexed, coverage.skipped),
            (1, 1, 0)
        );
        assert_eq!(coverage.status, CoverageStatus::Complete);
        let mut actual = vba_provenance_closure(&document, coverage.provenance);
        actual.remove(&coverage.provenance);
        assert_eq!(actual, expected);
        let canonical = rootlight_ir::canonicalize_ir_document(
            document.clone(),
            &rootlight_ir::IrLimits::default(),
            &rootlight_ir::ExtensionSupport::default(),
        )
        .unwrap();
        assert_eq!(canonical.coverage_records, document.coverage_records);
        assert_eq!(canonical.occurrences, original_occurrences);
    }

    #[test]
    fn vba_recovery_bounded_exhaustion_preserves_semantic_facts_and_original_gaps() {
        let original = vba_recovery_document_fixture(GenerationId::from_bytes([2; 20]));
        let mut complete = original.clone();
        let mut complete_work = crate::engine::ResolutionWorkBudget::new(100_000);
        super::reconcile_vba_target_gaps(&mut complete, &mut complete_work, &Cancellation::new())
            .unwrap();
        let required = complete_work.consumed();
        assert!(required > original.occurrences.len());
        // Exhaustion includes construction, the lazy neutral traversal, and
        // the final flattening precharge immediately before coverage mutation.
        for maximum in [0, original.occurrences.len(), required - 1] {
            let mut bounded = original.clone();
            let mut work = crate::engine::ResolutionWorkBudget::new(maximum);
            let mut estimate = crate::ResolutionWorkEstimate {
                required: maximum,
                limit: maximum,
            };
            super::reconcile_vba_target_gaps_with_selection(
                &mut bounded,
                &mut work,
                &mut estimate,
                true,
                &Cancellation::new(),
            )
            .unwrap();
            assert_eq!(bounded, original);
            assert!(!estimate.fits());
            assert_eq!(estimate.required, maximum + 1);
            let canonical = rootlight_ir::canonicalize_ir_document(
                bounded.clone(),
                &rootlight_ir::IrLimits::default(),
                &rootlight_ir::ExtensionSupport::default(),
            )
            .unwrap();
            assert_eq!(bounded, canonical);
            let mut strict = original.clone();
            let mut work = crate::engine::ResolutionWorkBudget::new(maximum);
            assert!(matches!(
                super::reconcile_vba_target_gaps_with_selection(
                    &mut strict,
                    &mut work,
                    &mut estimate,
                    false,
                    &Cancellation::new(),
                ),
                Err(ResolutionError::WorkLimit { maximum: actual }) if actual == maximum
            ));
            assert_eq!(strict, original);
        }
        let mut document = original.clone();
        let mut work = crate::engine::ResolutionWorkBudget::new(100_000);
        let mut estimate = crate::ResolutionWorkEstimate {
            required: 0,
            limit: 100_000,
        };
        let deadline = Cancellation::with_deadline(std::time::Instant::now());
        assert!(matches!(
            super::reconcile_vba_target_gaps_with_selection(
                &mut document,
                &mut work,
                &mut estimate,
                true,
                &deadline,
            ),
            Err(ResolutionError::Cancelled(_))
        ));
        assert_eq!(document, original);
    }

    #[test]
    fn vba_recovery_distinct_nested_origins_do_not_build_neutral_projection() {
        let (mut document, mut sites) = vba_recovery_fixture(GenerationId::from_bytes([2; 20]));
        sites.truncate(2);
        sites[1].source = SourceRef::new(
            document.repository,
            document.generation,
            SourceSpan::new(sites[1].file, 0, 4).unwrap(),
            sites[1].source.content_hash(),
            None,
        );
        sites[1].target = OccurrenceTarget::Resolved {
            symbol: SymbolId::from_bytes([43; 20]),
        };
        // Untied origins remain usable even with unrelated preserved IR that
        // has no supported neutral identity recipe.
        document.extensions[0].namespace = "dev.rootlight.opaque".to_owned();
        let provenance = document
            .provenance
            .iter()
            .map(|record| (record.id, record))
            .collect();
        let origins = vba_recovery_origins(&document, &sites);
        assert_eq!(origins.len(), 2);
        assert!(origins.values().all(|proofs| proofs.len() == 1));
        let mut neutral = None;
        let mut work = crate::engine::ResolutionWorkBudget::new(2);
        let ordered = super::ordered_vba_recovery_proofs(
            &origins,
            &document,
            &provenance,
            &rootlight_ir::IrLimits::default(),
            &mut neutral,
            &mut work,
            &Cancellation::new(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            ordered,
            sites.iter().map(|site| site.provenance).collect::<Vec<_>>()
        );
        assert!(neutral.is_none());
        assert_eq!(work.consumed(), 2);
    }

    #[test]
    fn vba_recovery_tied_origins_charge_one_cached_neutral_projection() {
        use rootlight_ir::{ExtensionSupport, GenerationNeutralFactIdIndex, IrLimits};

        let (document, sites) = vba_recovery_fixture(GenerationId::from_bytes([2; 20]));
        let provenance = document
            .provenance
            .iter()
            .map(|record| (record.id, record))
            .collect();
        let origins = vba_recovery_origins(&document, &sites);
        assert_eq!(origins.len(), 1);
        assert_eq!(origins.values().next().unwrap().len(), 9);
        let mut callbacks = 0;
        let index = GenerationNeutralFactIdIndex::new(
            &document,
            &IrLimits::default(),
            &ExtensionSupport::default(),
            || {
                callbacks += 1;
                true
            },
        )
        .unwrap();
        assert!(callbacks > document.provenance.len());
        let mut expected: Vec<_> = sites.iter().map(|site| site.provenance).collect();
        expected.sort_unstable_by_key(|id| index.get(*id).unwrap());
        let mut neutral = None;
        let mut work = crate::engine::ResolutionWorkBudget::new(100_000);
        for attempt in 0..2 {
            let before = work.consumed();
            let ordered = super::ordered_vba_recovery_proofs(
                &origins,
                &document,
                &provenance,
                &IrLimits::default(),
                &mut neutral,
                &mut work,
                &Cancellation::new(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(ordered, expected);
            assert_eq!(
                work.consumed() - before,
                1 + sites.len() * 2 + if attempt == 0 { callbacks } else { 0 }
            );
        }
        assert!(matches!(neutral, Some(Ok(_))));
        let mut failed = None;
        let mut work = crate::engine::ResolutionWorkBudget::new(1 + callbacks - 1);
        assert!(matches!(
            super::ordered_vba_recovery_proofs(
                &origins,
                &document,
                &provenance,
                &IrLimits::default(),
                &mut failed,
                &mut work,
                &Cancellation::new(),
            ),
            Err(ResolutionError::WorkLimit { .. })
        ));
        assert!(failed.is_none());
    }

    #[test]
    fn vba_recovery_unorderable_tie_preserves_the_whole_gap_and_other_origins() {
        use rootlight_ir::IrLimits;

        let (mut document, mut sites) = vba_recovery_fixture(GenerationId::from_bytes([2; 20]));
        sites.truncate(2);
        let mut alias = document
            .provenance
            .iter()
            .find(|record| record.id == sites[0].provenance)
            .unwrap()
            .clone();
        alias.id = FactId::from_bytes([240; 20]);
        assert!(
            document
                .provenance
                .iter()
                .all(|record| record.id != alias.id)
        );
        let mut alias_site = sites[0].clone();
        alias_site.provenance = alias.id;
        sites.push(alias_site);
        document.provenance.push(alias);
        let provenance = document
            .provenance
            .iter()
            .map(|record| (record.id, record))
            .collect();
        let before = document.clone();
        let origins = vba_recovery_origins(&document, &sites);
        let mut neutral = None;
        let mut work = crate::engine::ResolutionWorkBudget::new(100_000);
        assert!(
            super::ordered_vba_recovery_proofs(
                &origins,
                &document,
                &provenance,
                &IrLimits::default(),
                &mut neutral,
                &mut work,
                &Cancellation::new(),
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(document, before);
        let untied = vba_recovery_origins(&document, &sites[..1]);
        assert_eq!(
            super::ordered_vba_recovery_proofs(
                &untied,
                &document,
                &provenance,
                &IrLimits::default(),
                &mut neutral,
                &mut work,
                &Cancellation::new(),
            )
            .unwrap(),
            Some(vec![sites[0].provenance])
        );

        let mut missing = untied.clone();
        missing
            .values_mut()
            .next()
            .unwrap()
            .insert(FactId::from_bytes([241; 20]));
        assert!(
            super::ordered_vba_recovery_proofs(
                &missing,
                &document,
                &provenance,
                &IrLimits::default(),
                &mut neutral,
                &mut work,
                &Cancellation::new(),
            )
            .unwrap()
            .is_none()
        );
        let cancelled = Cancellation::new();
        cancelled.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        assert!(matches!(
            super::ordered_vba_recovery_proofs(
                &origins,
                &document,
                &provenance,
                &IrLimits::default(),
                &mut neutral,
                &mut work,
                &cancelled,
            ),
            Err(ResolutionError::Cancelled(_))
        ));
        let mut missing_singleton = untied.clone();
        let proofs = missing_singleton.values_mut().next().unwrap();
        proofs.clear();
        proofs.insert(FactId::from_bytes([241; 20]));
        assert!(
            super::ordered_vba_recovery_proofs(
                &missing_singleton,
                &document,
                &provenance,
                &IrLimits::default(),
                &mut neutral,
                &mut work,
                &Cancellation::new(),
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn vba_recovery_unsupported_projection_keeps_ties_without_disabling_untied_gaps() {
        use rootlight_ir::IrLimits;

        let (mut document, sites) = vba_recovery_fixture(GenerationId::from_bytes([2; 20]));
        document.extensions[0].namespace = "dev.rootlight.opaque".to_owned();
        let provenance = document
            .provenance
            .iter()
            .map(|record| (record.id, record))
            .collect();
        let origins = vba_recovery_origins(&document, &sites);
        let mut neutral = None;
        let mut work = crate::engine::ResolutionWorkBudget::new(100_000);
        assert!(
            super::ordered_vba_recovery_proofs(
                &origins,
                &document,
                &provenance,
                &IrLimits::default(),
                &mut neutral,
                &mut work,
                &Cancellation::new(),
            )
            .unwrap()
            .is_none()
        );
        assert!(matches!(
            neutral,
            Some(Err(
                rootlight_ir::NormalizedRebindError::UnsupportedExtension
            ))
        ));
        let before = work.consumed();
        let untied = vba_recovery_origins(&document, &sites[..1]);
        assert_eq!(
            super::ordered_vba_recovery_proofs(
                &untied,
                &document,
                &provenance,
                &IrLimits::default(),
                &mut neutral,
                &mut work,
                &Cancellation::new(),
            )
            .unwrap(),
            Some(vec![sites[0].provenance])
        );
        assert_eq!(work.consumed() - before, 1);
    }

    #[test]
    fn vba_recovery_neutral_collision_keeps_original_gap_counts_and_all_support_facts() {
        let mut document = vba_recovery_document_fixture(GenerationId::from_bytes([2; 20]));
        let mut site = document.occurrences[0].clone();
        let mut alias = document
            .provenance
            .iter()
            .find(|record| record.id == site.provenance)
            .unwrap()
            .clone();
        alias.id = FactId::from_bytes([240; 20]);
        assert!(
            document
                .provenance
                .iter()
                .all(|record| record.id != alias.id)
        );
        site.provenance = alias.id;
        site.evidence.derivation = vec![rootlight_ir::FactRef::Fact(alias.id)];
        site.id = rootlight_ir::derive_occurrence_record_id(&site).unwrap();
        document.provenance.push(alias);
        document.occurrences.push(site);
        let before = document.clone();
        let mut work = crate::engine::ResolutionWorkBudget::new(100_000);
        super::reconcile_vba_target_gaps(&mut document, &mut work, &Cancellation::new()).unwrap();
        assert_eq!(document, before);
        let coverage = &document.coverage_records[0];
        assert_eq!(
            (coverage.discovered, coverage.indexed, coverage.skipped),
            (1, 0, 1)
        );
        assert_eq!(coverage.status, CoverageStatus::Bounded);
        assert_eq!(document.skipped_regions.len(), 1);
        rootlight_ir::canonicalize_ir_document(
            document,
            &rootlight_ir::IrLimits::default(),
            &rootlight_ir::ExtensionSupport::default(),
        )
        .unwrap();
    }

    fn vba_recovery_tied_shard_fixture(
        generation: GenerationId,
        reverse_input: bool,
    ) -> (rootlight_ir::NormalizedIrDocument, Vec<usize>, Vec<usize>) {
        use rootlight_ir::{FactRef, IrLimits};

        let (mut document, sites) = vba_recovery_fixture(generation);
        if reverse_input {
            document.provenance.reverse();
        }
        let origins = vba_recovery_origins(&document, &sites);
        let provenance = document
            .provenance
            .iter()
            .map(|record| (record.id, record))
            .collect();
        let mut limits = IrLimits::default();
        limits.max_nested_items_per_record = 2;
        let mut neutral = None;
        let mut work = crate::engine::ResolutionWorkBudget::new(100_000);
        let ordered = super::ordered_vba_recovery_proofs(
            &origins,
            &document,
            &provenance,
            &limits,
            &mut neutral,
            &mut work,
            &Cancellation::new(),
        )
        .unwrap()
        .unwrap();
        let semantic_order: Vec<_> = ordered
            .iter()
            .map(|id| {
                sites
                    .iter()
                    .position(|site| site.provenance == *id)
                    .unwrap()
            })
            .collect();
        let mut raw_order: Vec<_> = sites
            .iter()
            .enumerate()
            .map(|(index, site)| (site.provenance, index))
            .collect();
        raw_order.sort_unstable();
        let raw_order = raw_order.into_iter().map(|(_, index)| index).collect();
        let template = document
            .provenance
            .iter()
            .find(|record| record.id == ordered[0])
            .unwrap()
            .clone();
        let mut expected = std::collections::BTreeSet::new();
        for &proof in &ordered {
            expected.extend(vba_provenance_closure(&document, proof));
        }
        let mut facts: Vec<_> = ordered.into_iter().map(FactRef::Fact).collect();
        facts.push(FactRef::Fact(document.files[0].provenance));
        let source = document.files[0].evidence.source.clone().unwrap();
        let mut budget = OutputRecordBudget::from_document(&document, &limits);
        let mut known = document.provenance.iter().map(|record| record.id).collect();
        let mut output = Vec::new();
        let root = super::append_shared_provenance(
            super::ProvenanceTree {
                sources: &[source],
                facts: &facts,
                rule: "vba-target-coverage-v1.tied",
            },
            template,
            &limits,
            &mut budget,
            &mut known,
            &mut output,
            &Cancellation::new(),
        )
        .unwrap();
        let output_ids: std::collections::BTreeSet<_> =
            output.iter().map(|record| record.id).collect();
        assert!(
            output
                .iter()
                .filter(
                    |record| record.rule.as_deref() == Some("vba-target-coverage-v1.tied.branch")
                )
                .count()
                > 1
        );
        document.provenance.extend(output);
        let actual = vba_provenance_closure(&document, root);
        assert!(output_ids.is_subset(&actual));
        assert_eq!(
            actual
                .difference(&output_ids)
                .copied()
                .collect::<std::collections::BTreeSet<_>>(),
            expected
        );
        let document = rootlight_ir::canonicalize_ir_document(
            document,
            &limits,
            &rootlight_ir::ExtensionSupport::default(),
        )
        .unwrap();
        (document, semantic_order, raw_order)
    }

    #[test]
    fn vba_recovery_tied_supports_keep_multilevel_shards_across_generation_order_flips() {
        let original = vba_recovery_tied_shard_fixture(GenerationId::from_bytes([2; 20]), false);
        let flipped = (3..=u8::MAX)
            .map(|value| {
                vba_recovery_tied_shard_fixture(GenerationId::from_bytes([value; 20]), true)
            })
            .find(|candidate| candidate.2 != original.2)
            .expect("authored support IDs flip order across generations");
        assert_eq!(original.1, flipped.1);
        let mut limits = rootlight_ir::IrLimits::default();
        limits.max_nested_items_per_record = 2;
        assert_eq!(
            rootlight_ir::canonical_generation_neutral_digests(
                &original.0,
                &limits,
                &rootlight_ir::ExtensionSupport::default(),
                || true
            )
            .unwrap(),
            rootlight_ir::canonical_generation_neutral_digests(
                &flipped.0,
                &limits,
                &rootlight_ir::ExtensionSupport::default(),
                || true
            )
            .unwrap(),
        );
    }

    struct ShardedProvenanceFixture {
        document: rootlight_ir::NormalizedIrDocument,
        root: FactId,
        proofs: Vec<FactId>,
        raw_leaf_partition: Vec<Vec<usize>>,
    }

    fn sharded_provenance_fixture(generation: GenerationId) -> ShardedProvenanceFixture {
        use rootlight_ir::{
            AnalysisTier, BuildContextIdentity, ExtensionSupport, FactRef, FileIdentityClaim,
            FileRecord, IrLimits, NormalizedIrDocument, ProducerIdentity, ProducerKind,
            ProvenanceRecord, canonicalize_ir_document, derive_provenance_record_id,
            new_file_identity_claim_envelope,
        };
        use std::collections::BTreeSet;

        let repository = RepositoryId::from_bytes([1; 16]);
        let mut claim = FileIdentityClaim {
            file: FileId::from_bytes([0; 20]),
            repository,
            path: "module.bas".to_owned(),
            path_identity: b"module.bas".to_vec(),
            content_hash: content_hash(b"abcdefghi"),
            byte_length: 9,
        };
        claim.file = claim.derived_file();
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(claim.file, 0, claim.byte_length).unwrap(),
            claim.content_hash,
            None,
        );
        let mut parser = ProvenanceRecord {
            id: FactId::from_bytes([0; 20]),
            repository,
            generation,
            producer_kind: ProducerKind::Parser,
            producer: ProducerIdentity::new("authored-parser", "1", content_hash(b"config"))
                .unwrap(),
            binary_digest: content_hash(b"binary"),
            frontend_version: Some("1".to_owned()),
            language: "visual-basic-classic".to_owned(),
            tier: AnalysisTier::TierB,
            build_context: BuildContextIdentity::new(content_hash(b"context")),
            input_sources: vec![source.clone()],
            evidence_sources: vec![source.clone()],
            derivation_parents: Vec::new(),
            rule: None,
        };
        parser.id = derive_provenance_record_id(&parser).unwrap();
        let mut document = NormalizedIrDocument::empty(repository, generation);
        document.files.push(FileRecord {
            id: claim.file,
            repository,
            generation,
            path: claim.path.clone(),
            path_locator: None,
            content_hash: claim.content_hash,
            byte_length: claim.byte_length,
            language: parser.language.clone(),
            encoding: "utf-8".to_owned(),
            generated: false,
            provenance: parser.id,
            evidence: FactEvidence {
                source: Some(source.clone()),
                derivation: Vec::new(),
            },
        });
        document.extensions.push(
            new_file_identity_claim_envelope(&claim, generation, parser.id, source.clone())
                .unwrap(),
        );
        document.provenance.push(parser.clone());
        let mut proofs = Vec::new();
        for offset in 0..9_u64 {
            let exact_source = SourceRef::new(
                repository,
                generation,
                SourceSpan::new(claim.file, offset, offset + 1).unwrap(),
                claim.content_hash,
                None,
            );
            let mut proof = parser.clone();
            proof.producer_kind = ProducerKind::Rule;
            proof.input_sources = vec![exact_source.clone()];
            proof.evidence_sources = vec![exact_source];
            proof.derivation_parents = vec![FactRef::Fact(parser.id)];
            proof.rule = Some(format!("authored-target-{offset}"));
            proof.build_context = BuildContextIdentity::new(content_hash(&offset.to_be_bytes()));
            proof.id = derive_provenance_record_id(&proof).unwrap();
            proofs.push(proof.id);
            document.provenance.push(proof);
        }
        let mut limits = IrLimits::default();
        limits.max_nested_items_per_record = 2;
        let mut facts: Vec<_> = proofs.iter().copied().map(FactRef::Fact).collect();
        facts.push(FactRef::Fact(parser.id));
        let mut budget = OutputRecordBudget::from_document(&document, &limits);
        let mut known = document.provenance.iter().map(|record| record.id).collect();
        let mut output = Vec::new();
        let root = super::append_shared_provenance(
            super::ProvenanceTree {
                sources: &[source],
                facts: &facts,
                rule: "vba-target-coverage-v1",
            },
            document.provenance[1].clone(),
            &limits,
            &mut budget,
            &mut known,
            &mut output,
            &Cancellation::new(),
        )
        .unwrap();
        assert_eq!(budget.provenance, document.provenance.len() + output.len());
        let mut raw_leaf_order: Vec<_> = output
            .iter()
            .filter(|record| record.rule.as_deref() == Some("vba-target-coverage-v1.leaf"))
            .enumerate()
            .map(|(index, record)| (record.id, index))
            .collect();
        raw_leaf_order.sort_unstable();
        let mut raw_leaf_partition: Vec<Vec<_>> = raw_leaf_order
            .chunks(2)
            .map(|chunk| {
                let mut indices: Vec<_> = chunk.iter().map(|(_, index)| *index).collect();
                indices.sort_unstable();
                indices
            })
            .collect();
        raw_leaf_partition.sort_unstable();
        document.provenance.extend(output);
        let records: std::collections::BTreeMap<_, _> = document
            .provenance
            .iter()
            .map(|record| (record.id, record))
            .collect();
        let mut pending = vec![(root, 0_usize)];
        let mut visited = BTreeSet::new();
        let mut maximum_depth = 0;
        while let Some((id, depth)) = pending.pop() {
            maximum_depth = maximum_depth.max(depth);
            if !visited.insert(id) {
                continue;
            }
            let record = records[&id];
            assert_eq!(record.id, derive_provenance_record_id(record).unwrap());
            assert!(
                record
                    .derivation_parents
                    .windows(2)
                    .all(|pair| pair[0] < pair[1])
            );
            assert!(
                record
                    .input_sources
                    .windows(2)
                    .all(|pair| pair[0] < pair[1])
            );
            assert_eq!(record.evidence_sources, record.input_sources);
            for parent in &record.derivation_parents {
                let FactRef::Fact(parent) = parent else {
                    panic!("the authored fixture has only provenance parents");
                };
                pending.push((*parent, depth + 1));
            }
        }
        assert!(maximum_depth >= 4);
        assert_eq!(visited, records.keys().copied().collect());
        assert!(proofs.iter().all(|id| visited.contains(id)));
        let document =
            canonicalize_ir_document(document, &limits, &ExtensionSupport::default()).unwrap();
        ShardedProvenanceFixture {
            document,
            root,
            proofs,
            raw_leaf_partition,
        }
    }

    #[test]
    fn shared_provenance_keeps_multilevel_membership_across_generation_id_order_flips() {
        use rootlight_ir::{
            CanonicalNormalizedIrDocument, ExtensionSupport, IrLimits,
            canonical_generation_neutral_digests,
        };

        let original = sharded_provenance_fixture(GenerationId::from_bytes([2; 20]));
        let sorted_proof_indices = |proofs: &[FactId]| {
            let mut order: Vec<_> = proofs.iter().copied().zip(0..proofs.len()).collect();
            order.sort_unstable();
            order
                .into_iter()
                .map(|(_, index)| index)
                .collect::<Vec<_>>()
        };
        let original_order = sorted_proof_indices(&original.proofs);
        let flipped = (3..=u8::MAX)
            .map(|discriminator| {
                sharded_provenance_fixture(GenerationId::from_bytes([discriminator; 20]))
            })
            .find(|candidate| {
                original_order != sorted_proof_indices(&candidate.proofs)
                    && original.raw_leaf_partition != candidate.raw_leaf_partition
            })
            .expect("a generation flips both proof order and raw-ID leaf partition membership");
        assert_ne!(original.root, flipped.root);
        let mut limits = IrLimits::default();
        limits.max_nested_items_per_record = 2;
        let support = ExtensionSupport::default();
        for fixture in [&original, &flipped] {
            let canonical =
                CanonicalNormalizedIrDocument::new(fixture.document.clone(), &limits, &support)
                    .unwrap();
            assert_eq!(canonical.document(), &fixture.document);
        }
        assert_eq!(
            canonical_generation_neutral_digests(&original.document, &limits, &support, || true)
                .unwrap(),
            canonical_generation_neutral_digests(&flipped.document, &limits, &support, || true)
                .unwrap()
        );
    }

    #[test]
    fn shared_provenance_shards_preserve_all_inputs_and_reuse_identity() {
        use rootlight_ir::{
            AnalysisTier, BuildContextIdentity, FactRef, IrLimits, NormalizedIrDocument,
            ProducerIdentity, ProducerKind, ProvenanceRecord,
        };
        use std::collections::BTreeSet;

        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let mut limits = IrLimits::default();
        limits.max_nested_items_per_record = 2;
        let sources: Vec<_> = (0..9_u8)
            .map(|index| {
                SourceRef::new(
                    repository,
                    generation,
                    SourceSpan::new(FileId::from_bytes([index; 20]), 0, 1).unwrap(),
                    content_hash(b"x"),
                    None,
                )
            })
            .collect();
        let facts: Vec<_> = sources
            .iter()
            .map(|source| FactRef::File(source.span().file()))
            .collect();
        let template = ProvenanceRecord {
            id: FactId::from_bytes([0; 20]),
            repository,
            generation,
            producer_kind: ProducerKind::Rule,
            producer: ProducerIdentity::new("rootlight-resolve", "1", content_hash(b"config"))
                .unwrap(),
            binary_digest: content_hash(b"binary"),
            frontend_version: None,
            language: "visual-basic-classic".to_owned(),
            tier: AnalysisTier::TierB,
            build_context: BuildContextIdentity::new(content_hash(b"context")),
            input_sources: Vec::new(),
            evidence_sources: Vec::new(),
            derivation_parents: Vec::new(),
            rule: None,
        };
        let document = NormalizedIrDocument::empty(repository, generation);
        let mut budget = OutputRecordBudget::from_document(&document, &limits);
        let mut known = BTreeSet::new();
        let mut output = Vec::new();
        let mut roots = Vec::new();
        for _ in 0..2 {
            roots.push(
                super::append_shared_provenance(
                    super::ProvenanceTree {
                        sources: &sources,
                        facts: &facts,
                        rule: "classic-project-membership-v1",
                    },
                    template.clone(),
                    &limits,
                    &mut budget,
                    &mut known,
                    &mut output,
                    &Cancellation::new(),
                )
                .unwrap(),
            );
        }
        assert_eq!(roots[0], roots[1]);
        assert_eq!(budget.provenance, output.len());
        let records: std::collections::BTreeMap<_, _> = output.iter().map(|p| (p.id, p)).collect();
        let mut pending = vec![roots[0]];
        let mut visited = BTreeSet::new();
        let mut recovered_sources = BTreeSet::new();
        let mut recovered_facts = BTreeSet::new();
        while let Some(id) = pending.pop() {
            assert!(visited.insert(id));
            let record = records[&id];
            assert_eq!(
                record.id,
                rootlight_ir::derive_provenance_record_id(record).unwrap()
            );
            assert!(record.input_sources.len() <= 2);
            assert!(record.evidence_sources.len() <= 2);
            assert!(record.derivation_parents.len() <= 2);
            recovered_sources.extend(record.input_sources.iter().cloned());
            for parent in &record.derivation_parents {
                if let FactRef::Fact(id) = parent {
                    pending.push(*id);
                } else {
                    recovered_facts.insert(*parent);
                }
            }
        }
        assert_eq!(visited.len(), output.len());
        assert_eq!(recovered_sources, sources.into_iter().collect());
        assert_eq!(recovered_facts, facts.into_iter().collect());
        let mut exhausted_limits = limits.clone();
        exhausted_limits.max_provenance_records = 0;
        let mut exhausted = OutputRecordBudget::from_document(&document, &exhausted_limits);
        let cancelled = Cancellation::new();
        cancelled.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        let mut cancelled_output = Vec::new();
        let error = super::append_shared_provenance(
            super::ProvenanceTree {
                sources: &[],
                facts: &[FactRef::File(FileId::from_bytes([1; 20]))],
                rule: "classic-project-membership-v1",
            },
            template.clone(),
            &limits,
            &mut budget,
            &mut BTreeSet::new(),
            &mut cancelled_output,
            &cancelled,
        )
        .unwrap_err();
        assert!(matches!(error, ResolutionError::Cancelled(_)));
        assert!(cancelled_output.is_empty());
        let error = super::append_shared_provenance(
            super::ProvenanceTree {
                sources: &[],
                facts: &[FactRef::File(FileId::from_bytes([1; 20]))],
                rule: "classic-project-membership-v1",
            },
            template,
            &limits,
            &mut exhausted,
            &mut BTreeSet::new(),
            &mut Vec::new(),
            &Cancellation::new(),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            ResolutionError::InvalidDocument(IrDocumentValidationError::CollectionLimit {
                collection: "provenance",
                observed: 1,
                limit: 0,
            })
        ));
    }

    #[test]
    fn candidate_targets_are_canonical_before_identity_derivation() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let spelling = content_hash(b"candidate");
        let mut occurrence = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 0, 1).expect("source span is valid"),
                content_hash(b"x"),
                None,
            ),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved {
                text_hash: spelling,
            },
            syntactic_text_hash: spelling,
            syntax_kind: "identifier".to_owned(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(0).expect("confidence is valid"),
            evidence: FactEvidence {
                source: None,
                derivation: Vec::new(),
            },
        };
        let lower = SymbolId::from_bytes([6; 20]);
        let higher = SymbolId::from_bytes([7; 20]);
        let decision = ResolutionDecision {
            occurrence: occurrence.id,
            outcome: ResolutionOutcome::Candidates {
                symbols: vec![higher, lower],
                total_count: 2,
                completeness: CoverageStatus::Complete,
                confidence: Confidence::new(800).expect("confidence is valid"),
            },
            explanation: ResolutionExplanation {
                rule: ResolutionRule::LexicalScope,
                provider_name: RESOLVER_PROVIDER_NAME,
                provider_version: RESOLVER_PROVIDER_VERSION,
                candidates: Vec::new(),
                rejected_candidates: Vec::new(),
                rejected_total: 0,
                completeness_assumptions: vec![CompletenessAssumption::ValidatedNormalizedDocument],
            },
        };

        apply_target(&mut occurrence, &decision);

        assert_eq!(
            occurrence.target,
            OccurrenceTarget::Candidates {
                symbols: vec![lower, higher],
                total_count: 2,
                completeness: CoverageStatus::Complete,
            }
        );
    }

    #[test]
    fn relation_fanout_stops_at_collection_and_total_limits() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let spelling = content_hash(b"candidate");
        let occurrence = OccurrenceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            file,
            source: SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, 0, 1).expect("source span is valid"),
                content_hash(b"x"),
                None,
            ),
            role: OccurrenceRole::CallSite,
            enclosing: None,
            target: OccurrenceTarget::Unresolved {
                text_hash: spelling,
            },
            syntactic_text_hash: spelling,
            syntax_kind: "call".to_owned(),
            provenance: FactId::from_bytes([5; 20]),
            confidence: Confidence::new(800).expect("confidence is valid"),
            evidence: FactEvidence {
                source: None,
                derivation: Vec::new(),
            },
        };
        let decision = ResolutionDecision {
            occurrence: occurrence.id,
            outcome: ResolutionOutcome::Candidates {
                symbols: vec![
                    SymbolId::from_bytes([6; 20]),
                    SymbolId::from_bytes([7; 20]),
                    SymbolId::from_bytes([8; 20]),
                ],
                total_count: 3,
                completeness: CoverageStatus::Complete,
                confidence: Confidence::new(800).expect("confidence is valid"),
            },
            explanation: ResolutionExplanation {
                rule: ResolutionRule::LexicalScope,
                provider_name: RESOLVER_PROVIDER_NAME,
                provider_version: RESOLVER_PROVIDER_VERSION,
                candidates: Vec::new(),
                rejected_candidates: Vec::new(),
                rejected_total: 0,
                completeness_assumptions: vec![CompletenessAssumption::ValidatedNormalizedDocument],
            },
        };
        let mut relations = Vec::new();
        let mut relation_budget = OutputRecordBudget {
            relations: 0,
            provenance: 0,
            total_records: 0,
            max_relations: 2,
            max_provenance: 0,
            max_total_records: 10,
        };

        let cancellation = Cancellation::new();
        let relation_error = append_relation_specs(
            &occurrence,
            &decision,
            super::RelationSemantics::RoleOnly,
            &mut relations,
            &mut relation_budget,
            &cancellation,
        )
        .expect_err("third candidate exceeds the relation limit");
        assert_eq!(relations.len(), 2);
        assert!(matches!(
            relation_error,
            ResolutionError::InvalidDocument(IrDocumentValidationError::CollectionLimit {
                collection: "relations",
                observed: 3,
                limit: 2,
            })
        ));

        relations.clear();
        let mut total_budget = OutputRecordBudget {
            relations: 0,
            provenance: 0,
            total_records: 0,
            max_relations: 10,
            max_provenance: 0,
            max_total_records: 1,
        };
        let total_error = append_relation_specs(
            &occurrence,
            &decision,
            super::RelationSemantics::RoleOnly,
            &mut relations,
            &mut total_budget,
            &cancellation,
        )
        .expect_err("second candidate exceeds the total record limit");
        assert_eq!(relations.len(), 1);
        assert!(matches!(
            total_error,
            ResolutionError::InvalidDocument(IrDocumentValidationError::TotalRecordLimit {
                observed: 2,
                limit: 1,
            })
        ));

        let mut read = occurrence;
        read.role = OccurrenceRole::Reference;
        let mut getter = decision;
        getter.outcome = ResolutionOutcome::Resolved {
            symbol: SymbolId::from_bytes([6; 20]),
            confidence: read.confidence,
        };
        getter.explanation.rule = ResolutionRule::GroovyStaticImport;
        for (max_relations, max_total_records) in [(1, 10), (10, 1)] {
            relations.clear();
            let mut budget = OutputRecordBudget {
                relations: 0,
                provenance: 0,
                total_records: 0,
                max_relations,
                max_provenance: 0,
                max_total_records,
            };
            let error = append_relation_specs(
                &read,
                &getter,
                super::RelationSemantics::ImplicitAccessor,
                &mut relations,
                &mut budget,
                &cancellation,
            )
            .expect_err("implicit call must reserve its own output record");
            assert_eq!(relations.len(), 1);
            assert_eq!(
                relations[0].predicate,
                rootlight_ir::RelationPredicate::RefersTo
            );
            if max_relations == 1 {
                assert!(matches!(
                    error,
                    ResolutionError::InvalidDocument(IrDocumentValidationError::CollectionLimit {
                        collection: "relations",
                        observed: 2,
                        limit: 1,
                    })
                ));
            } else {
                assert!(matches!(
                    error,
                    ResolutionError::InvalidDocument(IrDocumentValidationError::TotalRecordLimit {
                        observed: 2,
                        limit: 1
                    })
                ));
            }
        }
    }
}

#[cfg(test)]
mod typescript_source_shape_tests {
    use super::*;
    use rootlight_ids::{FileId, GenerationId, RepositoryId};
    use rootlight_ir::{CoverageStatus, EntityFlag, EntityRecord, EntityVisibility, FileRecord};

    #[test]
    fn source_shape_fields_stay_out_of_bare_candidates_and_cleanup_preserves_other_targets() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let provenance_id = FactId::from_bytes([4; 20]);
        let hash = content_hash(
            b"slot slot slot slot slot slot slot slot slot slot slot slot slot slot slot slot",
        );
        let at = |start, end| {
            SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, start, end).unwrap(),
                hash,
                None,
            )
        };
        let evidence = |source| FactEvidence {
            source: Some(source),
            derivation: Vec::new(),
        };
        let symbol = |ordinal| SymbolId::from_bytes([ordinal; 20]);
        let mut document = NormalizedIrDocument::empty(repository, generation);
        document.files.push(FileRecord {
            id: file,
            repository,
            generation,
            path: "src/shapes.ts".to_owned(),
            path_locator: None,
            content_hash: hash,
            byte_length: 79,
            language: "typescript".to_owned(),
            encoding: "utf-8".to_owned(),
            generated: false,
            provenance: provenance_id,
            evidence: evidence(at(0, 79)),
        });
        document.provenance.push(ProvenanceRecord {
            id: provenance_id,
            repository,
            generation,
            producer_kind: ProducerKind::Parser,
            producer: ProducerIdentity::new("source-shape-test", "1", hash).unwrap(),
            binary_digest: hash,
            frontend_version: None,
            language: "typescript".to_owned(),
            tier: AnalysisTier::TierD,
            build_context: BuildContextIdentity::new(hash),
            input_sources: vec![at(0, 79)],
            evidence_sources: vec![at(0, 79)],
            derivation_parents: Vec::new(),
            rule: None,
        });
        let occurrence = |role, label: &str, start, target| {
            let source = at(start, start + 4);
            let mut site = OccurrenceRecord {
                id: FactId::from_bytes([0; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role,
                enclosing: None,
                target,
                syntactic_text_hash: content_hash(b"slot"),
                syntax_kind: label.to_owned(),
                provenance: provenance_id,
                confidence: Confidence::new(399).unwrap(),
                evidence: evidence(source),
            };
            site.id = derive_occurrence_record_id(&site).unwrap();
            site
        };
        for (ordinal, kind, marker) in [
            (
                10,
                EntityKind::Field,
                "typescript.source_shape.property_identifier.definition",
            ),
            (
                11,
                EntityKind::Field,
                "typescript.source_shape.string.definition",
            ),
            (
                12,
                EntityKind::Field,
                "typescript.parameter_field.property_identifier.definition",
            ),
            (
                13,
                EntityKind::Variable,
                "typescript.source_shape.property_identifier.definition",
            ),
            (14, EntityKind::Variable, "typescript.identifier.definition"),
            (
                15,
                EntityKind::Field,
                "typescript.property_identifier.definition",
            ),
            (
                16,
                EntityKind::Field,
                "typescript.computed_source_field.definition",
            ),
            (
                17,
                EntityKind::Variable,
                "typescript.computed_source_field.definition",
            ),
            (
                18,
                EntityKind::Field,
                "typescript.property_identifier.definition",
            ),
        ] {
            document.entities.push(EntityRecord {
                id: symbol(ordinal),
                repository,
                generation,
                kind,
                language: "typescript".to_owned(),
                tier: AnalysisTier::TierD,
                canonical_name: "slot".to_owned(),
                display_name: "slot".to_owned(),
                qualified_name: format!("source::{ordinal}::slot"),
                container: Some(ContainerRef::File(file)),
                visibility: EntityVisibility::Private,
                flags: if matches!(ordinal, 16 | 18) {
                    vec![EntityFlag::Synthetic]
                } else {
                    Vec::new()
                },
                provenance: provenance_id,
                evidence: evidence(at(
                    u64::from(ordinal - 10) * 5,
                    u64::from(ordinal - 10) * 5 + 4,
                )),
            });
            document.occurrences.push(occurrence(
                OccurrenceRole::Definition,
                marker,
                u64::from(ordinal - 10) * 5,
                OccurrenceTarget::Resolved {
                    symbol: symbol(ordinal),
                },
            ));
        }
        let reference = occurrence(
            OccurrenceRole::Reference,
            "typescript.identifier.reference",
            35,
            OccurrenceTarget::Unresolved {
                text_hash: content_hash(b"slot"),
            },
        );
        let cancellation = Cancellation::new();
        let index = CandidateIndex::build(
            &document.files,
            &document.entities,
            &document.provenance,
            &document.extensions,
            &document.coverage_records,
            (&document.occurrences, &document.relations),
            &cancellation,
        )
        .unwrap();
        let decision = ResolutionEngine::default()
            .resolve_occurrence(
                &reference,
                &index,
                &mut ResolutionWorkBudget::new(100),
                &cancellation,
            )
            .unwrap();
        assert_eq!(decision.explanation.rejected_total, 4);
        for id in [10, 11, 12, 16] {
            assert!(
                decision
                    .explanation
                    .rejected_candidates
                    .iter()
                    .any(|candidate| candidate.symbol == symbol(id)
                        && candidate.reason == crate::RejectionReason::MissingLexicalEvidence)
            );
        }
        let compatible = decision
            .explanation
            .candidates
            .iter()
            .map(|candidate| candidate.symbol)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            compatible,
            [symbol(13), symbol(14), symbol(15), symbol(17), symbol(18)]
                .into_iter()
                .collect(),
            "wrong-kind markers and ordinary Fields, including Synthetic Fields without the exact marker, keep their existing policy"
        );
        drop(index);
        let all = (10..=18).map(symbol).collect::<Vec<_>>();
        let mut original_sites = Vec::new();
        for (role, label, start) in [
            (
                OccurrenceRole::Reference,
                "typescript.identifier.reference",
                35,
            ),
            (
                OccurrenceRole::TypeUse,
                "typescript.type_identifier.reference",
                40,
            ),
            (OccurrenceRole::CallSite, "typescript.identifier.call", 45),
        ] {
            let site = occurrence(
                role,
                label,
                start,
                OccurrenceTarget::Candidates {
                    symbols: all.clone(),
                    total_count: 9,
                    completeness: CoverageStatus::Complete,
                },
            );
            for target in &all {
                let mut relation = RelationRecord {
                    id: FactId::from_bytes([0; 20]),
                    repository,
                    generation,
                    subject: RelationEndpoint::Occurrence(site.id),
                    predicate: if role == OccurrenceRole::CallSite {
                        RelationPredicate::DispatchCandidate
                    } else if role == OccurrenceRole::TypeUse {
                        RelationPredicate::UsesType
                    } else {
                        RelationPredicate::RefersTo
                    },
                    object: RelationEndpoint::Entity(*target),
                    confidence: Confidence::new(399).unwrap(),
                    evidence_kind: EvidenceKind::Derived,
                    provenance: provenance_id,
                    evidence: evidence(site.source.clone()),
                };
                relation.id = derive_relation_record_id(&relation).unwrap();
                document.relations.push(relation);
            }
            original_sites.push(site.clone());
            document.occurrences.push(site);
        }
        let resolved = occurrence(
            OccurrenceRole::Reference,
            "typescript.identifier.reference",
            50,
            OccurrenceTarget::Resolved { symbol: symbol(16) },
        );
        let qualified = occurrence(
            OccurrenceRole::Reference,
            "typescript.member_name.reference",
            55,
            OccurrenceTarget::Candidates {
                symbols: vec![symbol(16)],
                total_count: 1,
                completeness: CoverageStatus::Complete,
            },
        );
        document
            .occurrences
            .extend([resolved.clone(), qualified.clone()]);
        let definitions = document.occurrences[..9].to_vec();
        invalidate_typescript_spelling_candidates(&mut document, &cancellation).unwrap();
        assert_eq!(&document.occurrences[..9], definitions.as_slice());
        assert!(document.occurrences.contains(&resolved));
        assert!(document.occurrences.contains(&qualified));
        assert_eq!(document.relations.len(), 15);
        for original in original_sites {
            let retained = document
                .occurrences
                .iter()
                .find(|site| site.role == original.role && site.source == original.source)
                .unwrap();
            assert_ne!(retained.id, original.id);
            assert_eq!(
                retained.target,
                OccurrenceTarget::Candidates {
                    symbols: vec![symbol(13), symbol(14), symbol(15), symbol(17), symbol(18)],
                    total_count: 5,
                    completeness: CoverageStatus::Complete
                }
            );
            assert_eq!(retained.confidence.get(), 0);
            let relations = document
                .relations
                .iter()
                .filter(|edge| edge.subject == RelationEndpoint::Occurrence(retained.id))
                .collect::<Vec<_>>();
            assert_eq!(relations.len(), 5);
            assert!(relations.iter().all(|edge| matches!(edge.object, RelationEndpoint::Entity(target) if [symbol(13), symbol(14), symbol(15), symbol(17), symbol(18)].contains(&target))));
        }
    }
}
