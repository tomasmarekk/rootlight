//! Applies a compiler-selected value to a reversible Project export assignment.
//! The Rule retains the two authored declaration identities needed to restore
//! the prior Project candidates when compiler authority is missing or deferred.

use super::*;
use crate::typescript::export_equals::{Proof, RULE, USE};
use rootlight_ir::{
    CoverageStatus, EntityRecord, FileRecord, IrDocumentUsage, IrDocumentUsageError,
};

const UNSUPPORTED: ResolutionError = ResolutionError::UnsupportedIdentityRemap;

struct Replacement {
    ordinal: usize,
    occurrence: OccurrenceRecord,
    relations: Vec<RelationRecord>,
}

#[derive(Clone, Copy, Default)]
enum IncidentEdges<'a> {
    #[default]
    None,
    One(&'a RelationRecord),
    Two(&'a RelationRecord, &'a RelationRecord),
    Excess,
}

fn incident_edges<'a>(
    relations: &'a [RelationRecord],
    sites: &BTreeSet<FactId>,
    cancellation: &Cancellation,
) -> Result<BTreeMap<FactId, IncidentEdges<'a>>, ResolutionError> {
    let mut indexed = BTreeMap::<FactId, IncidentEdges<'a>>::new();
    for edge in relations {
        cancellation.check()?;
        for endpoint in [edge.subject, edge.object] {
            if let RelationEndpoint::Occurrence(site) = endpoint
                && sites.contains(&site)
            {
                let incidence = indexed.entry(site).or_default();
                *incidence = match *incidence {
                    IncidentEdges::None => IncidentEdges::One(edge),
                    IncidentEdges::One(first) => IncidentEdges::Two(first, edge),
                    IncidentEdges::Two(..) | IncidentEdges::Excess => IncidentEdges::Excess,
                };
            }
        }
    }
    Ok(indexed)
}

fn project_origin(
    occurrence: &OccurrenceRecord,
    provenance: &ProvenanceRecord,
    file: &FileRecord,
) -> bool {
    let Some(whole) = file.evidence.source.as_ref() else {
        return false;
    };
    occurrence.role == OccurrenceRole::Reference
        && occurrence.syntax_kind == USE
        && occurrence.evidence.source.as_ref() == Some(&occurrence.source)
        && occurrence.evidence.derivation.is_empty()
        && source_within(&occurrence.source, whole)
        && whole.span().file() == file.id
        && whole.span().start_byte() == 0
        && whole.span().end_byte() == file.byte_length
        && whole.content_hash() == file.content_hash
        && whole.repository() == file.repository
        && whole.generation() == file.generation
        && provenance.repository == file.repository
        && provenance.generation == file.generation
        && provenance.producer_kind == ProducerKind::Derivation
        && provenance.producer.name() == "rootlight-project-semantics"
        && provenance.frontend_version.as_deref() == Some("rootlight-project-structural-v1")
        && provenance.rule.as_deref() == Some("rootlight.project-structural.v1")
        && provenance.tier == AnalysisTier::TierB
        && provenance.language == "typescript"
        && provenance.input_sources.as_slice() == std::slice::from_ref(whole)
        && provenance.evidence_sources.as_slice() == std::slice::from_ref(whole)
        && provenance.derivation_parents.is_empty()
}

fn project_module(
    occurrence: &OccurrenceRecord,
    origin: FactId,
    module: &EntityRecord,
    whole: &SourceRef,
) -> bool {
    occurrence.enclosing == Some(module.id)
        && module.kind == EntityKind::Module
        && module.language == "typescript"
        && module.provenance == origin
        && module.container == Some(ContainerRef::File(occurrence.file))
        && module.evidence.source.as_ref() == Some(whole)
}

fn source_within(source: &SourceRef, outer: &SourceRef) -> bool {
    source.repository() == outer.repository()
        && source.generation() == outer.generation()
        && source.content_hash() == outer.content_hash()
        && source.span().file() == outer.span().file()
        && source.span().start_byte() >= outer.span().start_byte()
        && source.span().end_byte() <= outer.span().end_byte()
}

fn pair(class: SymbolId, namespace: SymbolId) -> OccurrenceTarget {
    let mut symbols = vec![class, namespace];
    symbols.sort_unstable();
    OccurrenceTarget::Candidates {
        symbols,
        total_count: 2,
        completeness: CoverageStatus::Complete,
    }
}

fn refers_to(
    occurrence: &OccurrenceRecord,
    symbol: SymbolId,
    derivation: Vec<FactRef>,
) -> Result<RelationRecord, ResolutionError> {
    let mut edge = RelationRecord {
        id: FactId::from_bytes([0; 20]),
        repository: occurrence.repository,
        generation: occurrence.generation,
        subject: RelationEndpoint::Occurrence(occurrence.id),
        predicate: RelationPredicate::RefersTo,
        object: RelationEndpoint::Entity(symbol),
        confidence: occurrence.confidence,
        evidence_kind: EvidenceKind::Derived,
        provenance: occurrence.provenance,
        evidence: FactEvidence {
            source: Some(occurrence.source.clone()),
            derivation,
        },
    };
    edge.id = derive_relation_record_id(&edge).map_err(ResolutionError::FactIdentity)?;
    Ok(edge)
}

fn compiler_edge(
    occurrence: &OccurrenceRecord,
    symbol: SymbolId,
) -> Result<RelationRecord, ResolutionError> {
    let mut derivation = vec![FactRef::Entity(symbol), FactRef::Fact(occurrence.id)];
    derivation.sort_unstable();
    refers_to(occurrence, symbol, derivation)
}

fn quota_delta(
    usage: &IrDocumentUsage,
    before: &Replacement,
    removed_provenance: Option<&ProvenanceRecord>,
    after: &Replacement,
    added_provenance: Option<&ProvenanceRecord>,
    limits: &IrLimits,
) -> Result<IrDocumentUsage, IrDocumentUsageError> {
    let measure = |change: &Replacement, provenance: Option<&ProvenanceRecord>| {
        let mut delta =
            NormalizedIrDocument::empty(change.occurrence.repository, change.occurrence.generation);
        delta.occurrences.push(change.occurrence.clone());
        delta.relations.clone_from(&change.relations);
        delta.provenance.extend(provenance.cloned());
        IrDocumentUsage::measure(&delta, limits)
    };
    usage
        .clone()
        .checked_sub(measure(before, removed_provenance)?)?
        .checked_add(measure(after, added_provenance)?, limits)
}

fn decision(occurrence: &OccurrenceRecord, symbol: SymbolId) -> ResolutionDecision {
    ResolutionDecision {
        occurrence: occurrence.id,
        outcome: ResolutionOutcome::Resolved {
            symbol,
            confidence: occurrence.confidence,
        },
        explanation: crate::ResolutionExplanation {
            rule: ResolutionRule::TypeScriptCompilerExportEquals,
            provider_name: RESOLVER_PROVIDER_NAME,
            provider_version: RESOLVER_PROVIDER_VERSION,
            candidates: vec![crate::CandidateExplanation {
                symbol,
                score: occurrence.confidence,
                positive_signals: vec![crate::ResolutionSignal::TypeScriptCompilerExportEquals],
                penalties: Vec::new(),
            }],
            rejected_candidates: Vec::new(),
            rejected_total: 0,
            completeness_assumptions: vec![
                crate::CompletenessAssumption::ValidatedNormalizedDocument,
                crate::CompletenessAssumption::SingleGeneration,
                crate::CompletenessAssumption::HostSelectedCompilerPrograms,
                crate::CompletenessAssumption::NoRepositoryExecution,
            ],
        },
    }
}

/// Refines only the two exact Project candidate edges whose identities can be restored.
///
/// # Errors
/// Propagates cancellation, allocation and canonical identity failures.
pub(super) fn apply_selected(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    proofs: Vec<Proof>,
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<Vec<ResolutionDecision>, ResolutionError> {
    if proofs.is_empty() {
        return Ok(Vec::new());
    }
    let sites = proofs
        .iter()
        .map(|proof| proof.occurrence.id)
        .collect::<BTreeSet<_>>();
    if sites.len() != proofs.len() {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    let edges = incident_edges(&document.relations, &sites, cancellation)?;
    let files = document
        .files
        .iter()
        .map(|file| (file.id, file))
        .collect::<BTreeMap<_, _>>();
    let origins = document
        .provenance
        .iter()
        .map(|record| (record.id, record))
        .collect::<BTreeMap<_, _>>();
    let entities = document
        .entities
        .iter()
        .map(|entity| (entity.id, entity))
        .collect::<BTreeMap<_, _>>();
    let mut usage =
        IrDocumentUsage::measure(document, limits).map_err(typescript_property::usage_error)?;
    let mut removed = BTreeMap::new();
    let mut removed_edges = BTreeSet::new();
    let mut changes = Vec::new();
    let mut decisions = Vec::new();
    for proof in proofs {
        cancellation.check()?;
        let old = &proof.occurrence;
        if document.occurrences.get(proof.ordinal) != Some(old) {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        let (Some(file), Some(origin), Some(IncidentEdges::Two(first, second))) = (
            files.get(&old.file),
            origins.get(&old.provenance),
            edges.get(&old.id),
        ) else {
            continue;
        };
        let (Some(whole), Some(module)) = (
            file.evidence.source.as_ref(),
            old.enclosing.and_then(|id| entities.get(&id)),
        ) else {
            continue;
        };
        if !project_origin(old, origin, file)
            || !project_module(old, origin.id, module, whole)
            || proof.target.kind != EntityKind::Class
            || proof.namespace.kind != EntityKind::Namespace
            || !owned_facet(
                old,
                whole,
                origin.id,
                &proof.target,
                &proof.target_definition,
            )
            || !owned_facet(
                old,
                whole,
                origin.id,
                &proof.namespace,
                &proof.namespace_definition,
            )
            || !source_within(&proof.full, whole)
            || !source_within(&old.source, &proof.full)
            || proof.full.span().start_byte() >= old.source.span().start_byte()
            || old.target != pair(proof.target.id, proof.namespace.id)
            || derive_occurrence_record_id(old).map_err(ResolutionError::FactIdentity)? != old.id
        {
            continue;
        }
        let class_edge = refers_to(old, proof.target.id, Vec::new())?;
        let namespace_edge = refers_to(old, proof.namespace.id, Vec::new())?;
        if !((**first == class_edge && **second == namespace_edge)
            || (**first == namespace_edge && **second == class_edge))
        {
            continue;
        }
        if proof.parents.iter().any(|parent| match parent {
            FactRef::Entity(id) => *id != proof.target.id && *id != proof.namespace.id,
            FactRef::Fact(id) => [old.id, class_edge.id, namespace_edge.id].contains(id),
            _ => false,
        }) {
            continue;
        }
        let before = Replacement {
            ordinal: proof.ordinal,
            occurrence: old.clone(),
            relations: vec![class_edge, namespace_edge],
        };
        let mut parents = proof.parents;
        parents.extend([
            FactRef::Fact(old.provenance),
            FactRef::Entity(proof.target.id),
            FactRef::Fact(proof.target_definition.id),
            FactRef::Entity(proof.namespace.id),
            FactRef::Fact(proof.namespace_definition.id),
        ]);
        parents.sort_unstable();
        parents.dedup();
        let mut sources = proof.sources;
        sources.extend([
            proof.full.clone(),
            old.source.clone(),
            proof.target_definition.source,
            proof.namespace_definition.source,
        ]);
        sources.sort_unstable();
        sources.dedup();
        let mut provenance = ProvenanceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: old.repository,
            generation: old.generation,
            producer_kind: ProducerKind::Rule,
            producer: producer.clone(),
            binary_digest: context.binary_digest(),
            frontend_version: Some(RESOLVER_PROVIDER_VERSION.to_owned()),
            language: "typescript".to_owned(),
            tier: lower_tier(proof.target.tier, proof.compiler.tier),
            build_context: proof.compiler.build_context,
            input_sources: sources,
            evidence_sources: vec![proof.full],
            derivation_parents: parents,
            rule: Some(RULE.to_owned()),
        };
        provenance.id =
            derive_provenance_record_id(&provenance).map_err(ResolutionError::FactIdentity)?;
        let symbol = proof.target.id;
        let mut occurrence = proof.occurrence;
        occurrence.target = OccurrenceTarget::Resolved { symbol };
        occurrence.provenance = provenance.id;
        occurrence.id =
            derive_occurrence_record_id(&occurrence).map_err(ResolutionError::FactIdentity)?;
        let relation = compiler_edge(&occurrence, symbol)?;
        let after = Replacement {
            ordinal: proof.ordinal,
            occurrence,
            relations: vec![relation],
        };
        usage = match quota_delta(&usage, &before, None, &after, Some(&provenance), limits) {
            Ok(next) => next,
            Err(IrDocumentUsageError::Validation(_)) => continue,
            Err(error) => return Err(typescript_property::usage_error(error)),
        };
        removed.insert(before.occurrence.id, after.occurrence.id);
        for edge in before.relations {
            removed.insert(edge.id, edge.id);
            removed_edges.insert(edge.id);
        }
        decisions.push(decision(&after.occurrence, symbol));
        changes.push((after, provenance));
    }
    // Discard the plans together if any foreign proof depends on a replaced ID.
    if ensure_relation_remap_is_safe(document, &removed).is_err() {
        return Ok(Vec::new());
    }
    cancellation.check()?;
    document
        .provenance
        .try_reserve(changes.len())
        .map_err(|_| ResolutionError::CountOverflow)?;
    document
        .relations
        .retain(|edge| !removed_edges.contains(&edge.id));
    for (change, provenance) in changes {
        *document
            .occurrences
            .get_mut(change.ordinal)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)? = change.occurrence;
        document.relations.extend(change.relations);
        document.provenance.push(provenance);
    }
    Ok(decisions)
}

fn facet_definition(
    occurrence: &OccurrenceRecord,
    whole: &SourceRef,
    origin: FactId,
    facet: &EntityRecord,
    parent_facts: &[FactRef],
    definitions: &BTreeMap<FactId, &OccurrenceRecord>,
) -> bool {
    let mut matches = parent_facts.iter().filter_map(|parent| {
        let FactRef::Fact(id) = parent else {
            return None;
        };
        let definition = definitions.get(id).copied()?;
        (definition.target == OccurrenceTarget::Resolved { symbol: facet.id }).then_some(definition)
    });
    let Some(definition) = matches.next() else {
        return false;
    };
    matches.next().is_none() && owned_facet(occurrence, whole, origin, facet, definition)
}

fn owned_facet(
    occurrence: &OccurrenceRecord,
    whole: &SourceRef,
    origin: FactId,
    facet: &EntityRecord,
    definition: &OccurrenceRecord,
) -> bool {
    let Some(declaration) = facet.evidence.source.as_ref() else {
        return false;
    };
    definition.role == OccurrenceRole::Definition
        && definition.target == (OccurrenceTarget::Resolved { symbol: facet.id })
        && facet.provenance == origin
        && facet.container == occurrence.enclosing.map(ContainerRef::Entity)
        && facet.language == "typescript"
        && !facet.flags.contains(&EntityFlag::Synthetic)
        && source_within(declaration, whole)
        && source_within(&definition.source, declaration)
        && definition.provenance == origin
        && ((definition.evidence.source.as_ref(), definition.enclosing)
            == (Some(&definition.source), Some(facet.id))
            || (definition.evidence.source.as_ref(), definition.enclosing)
                == (Some(declaration), occurrence.enclosing))
        && definition.syntactic_text_hash == occurrence.syntactic_text_hash
        && content_hash(facet.canonical_name.as_bytes()) == occurrence.syntactic_text_hash
}

fn has_foreign_provenance_use(
    document: &NormalizedIrDocument,
    owned: &BTreeSet<FactId>,
    sites: &BTreeSet<FactId>,
    edges: &BTreeSet<FactId>,
) -> bool {
    document
        .files
        .iter()
        .map(|record| record.provenance)
        .chain(document.entities.iter().map(|record| record.provenance))
        .chain(
            document
                .source_mappings
                .iter()
                .map(|record| record.provenance),
        )
        .chain(
            document
                .coverage_records
                .iter()
                .map(|record| record.provenance),
        )
        .chain(
            document
                .skipped_regions
                .iter()
                .map(|record| record.provenance),
        )
        .chain(document.diagnostics.iter().map(|record| record.provenance))
        .chain(document.extensions.iter().map(|record| record.provenance))
        .chain(
            document
                .occurrences
                .iter()
                .filter(|record| !sites.contains(&record.id))
                .map(|record| record.provenance),
        )
        .chain(
            document
                .relations
                .iter()
                .filter(|record| !edges.contains(&record.id))
                .map(|record| record.provenance),
        )
        .any(|id| owned.contains(&id))
}

/// Restores the exact Project pair before a compiler capture or budget is considered.
///
/// # Errors
/// Refuses foreign dependencies, invalid rollback evidence, or exceeded IR bounds.
pub(super) fn invalidate(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<bool, ResolutionError> {
    let mut owned = BTreeMap::new();
    let mut owns_aliased_import = false;
    for producer in &document.provenance {
        cancellation.check()?;
        owns_aliased_import |= typescript_aliased_imports::owns(producer);
        if producer.producer_kind == ProducerKind::Rule && producer.rule.as_deref() == Some(RULE) {
            owned.insert(producer.id, producer);
        }
    }
    if owned.is_empty() {
        return Ok(owns_aliased_import);
    }
    let mut sites = BTreeSet::new();
    let mut definitions = BTreeMap::new();
    for occurrence in &document.occurrences {
        cancellation.check()?;
        if owned.contains_key(&occurrence.provenance) {
            sites.insert(occurrence.id);
        }
        if occurrence.role == OccurrenceRole::Definition {
            definitions.insert(occurrence.id, occurrence);
        }
    }
    let edges = incident_edges(&document.relations, &sites, cancellation)?;
    let files = document
        .files
        .iter()
        .map(|file| (file.id, file))
        .collect::<BTreeMap<_, _>>();
    let entities = document
        .entities
        .iter()
        .map(|entity| (entity.id, entity))
        .collect::<BTreeMap<_, _>>();
    let origins = document
        .provenance
        .iter()
        .map(|record| (record.id, record))
        .collect::<BTreeMap<_, _>>();
    let limits = &IrLimits::default();
    let mut usage =
        IrDocumentUsage::measure(document, limits).map_err(typescript_property::usage_error)?;
    let mut changes = Vec::new();
    let mut seen = BTreeSet::new();
    let mut removed = BTreeMap::new();
    let mut removed_edges = BTreeSet::new();
    for (ordinal, occurrence) in document.occurrences.iter().enumerate() {
        cancellation.check()?;
        let Some(current) = owned.get(&occurrence.provenance).copied() else {
            continue;
        };
        let file = files.get(&occurrence.file).ok_or(UNSUPPORTED)?;
        let whole = file.evidence.source.as_ref().ok_or(UNSUPPORTED)?;
        let [full] = current.evidence_sources.as_slice() else {
            return Err(UNSUPPORTED);
        };
        let OccurrenceTarget::Resolved { symbol } = occurrence.target else {
            return Err(UNSUPPORTED);
        };
        let Some(IncidentEdges::One(edge)) = edges.get(&occurrence.id) else {
            return Err(UNSUPPORTED);
        };
        if current.producer.name() != RESOLVER_PROVIDER_NAME
            || current.language != "typescript"
            || current.repository != occurrence.repository
            || current.generation != occurrence.generation
            || !seen.insert(current.id)
            || !source_within(full, whole)
            || !source_within(&occurrence.source, full)
            || full.span().start_byte() >= occurrence.source.span().start_byte()
            || !current.input_sources.contains(&occurrence.source)
            || derive_provenance_record_id(current).map_err(ResolutionError::FactIdentity)?
                != current.id
            || derive_occurrence_record_id(occurrence).map_err(ResolutionError::FactIdentity)?
                != occurrence.id
            || **edge != compiler_edge(occurrence, symbol)?
        {
            return Err(UNSUPPORTED);
        }
        let mut native = current.derivation_parents.iter().filter_map(|parent| {
            let FactRef::Fact(id) = parent else {
                return None;
            };
            let record = origins.get(id).copied()?;
            project_origin(occurrence, record, file).then_some(record.id)
        });
        let origin = native.next().ok_or(UNSUPPORTED)?;
        if native.next().is_some() {
            return Err(UNSUPPORTED);
        }
        let mut facets = current.derivation_parents.iter().filter_map(|parent| {
            let FactRef::Entity(id) = parent else {
                return None;
            };
            Some(*id)
        });
        let first = facets.next().ok_or(UNSUPPORTED)?;
        let second = facets.next().ok_or(UNSUPPORTED)?;
        let namespace = match (first == symbol, second == symbol) {
            (true, false) => second,
            (false, true) => first,
            _ => return Err(UNSUPPORTED),
        };
        let class = entities.get(&symbol).ok_or(UNSUPPORTED)?;
        let namespace = entities.get(&namespace).ok_or(UNSUPPORTED)?;
        let module = occurrence
            .enclosing
            .and_then(|id| entities.get(&id))
            .ok_or(UNSUPPORTED)?;
        if facets.next().is_some()
            || class.kind != EntityKind::Class
            || namespace.kind != EntityKind::Namespace
            || !project_module(occurrence, origin, module, whole)
            || ![class, namespace].iter().all(|facet| {
                facet_definition(
                    occurrence,
                    whole,
                    origin,
                    facet,
                    &current.derivation_parents,
                    &definitions,
                )
            })
        {
            return Err(UNSUPPORTED);
        }
        let before = Replacement {
            ordinal,
            occurrence: occurrence.clone(),
            relations: vec![(**edge).clone()],
        };
        let mut restored = occurrence.clone();
        restored.target = pair(symbol, namespace.id);
        restored.provenance = origin;
        restored.id =
            derive_occurrence_record_id(&restored).map_err(ResolutionError::FactIdentity)?;
        let relations = [symbol, namespace.id]
            .into_iter()
            .map(|id| refers_to(&restored, id, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        let after = Replacement {
            ordinal,
            occurrence: restored,
            relations,
        };
        usage = quota_delta(&usage, &before, Some(current), &after, None, limits)
            .map_err(typescript_property::usage_error)?;
        removed.insert(occurrence.id, after.occurrence.id);
        removed.insert(edge.id, edge.id);
        removed.insert(current.id, current.id);
        removed_edges.insert(edge.id);
        changes.push(after);
    }
    if seen.len() != owned.len()
        || has_foreign_provenance_use(document, &seen, &sites, &removed_edges)
    {
        return Err(UNSUPPORTED);
    }
    ensure_nonrelation_remap_is_safe(document, &removed)?;
    if document.relations.iter().any(|edge| {
        !removed_edges.contains(&edge.id)
            && contains_remapped_fact(&edge.evidence.derivation, &removed)
    }) {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    cancellation.check()?;
    let owned = seen;
    document
        .relations
        .try_reserve(changes.len())
        .map_err(|_| ResolutionError::CountOverflow)?;
    document
        .relations
        .retain(|edge| !removed_edges.contains(&edge.id));
    for change in changes {
        *document
            .occurrences
            .get_mut(change.ordinal)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)? = change.occurrence;
        document.relations.extend(change.relations);
    }
    document
        .provenance
        .retain(|record| !owned.contains(&record.id));
    Ok(owns_aliased_import)
}
