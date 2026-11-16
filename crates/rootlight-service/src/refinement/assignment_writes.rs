//! Retains source-certified assignment effects across native/project identities.
//! Physical own Definitions preserve project declaration and reference ownership.

use std::collections::{BTreeMap, BTreeSet};

use rootlight_ids::SymbolId;
use rootlight_ir::{
    AnalysisTier, EntityFlag, EntityKind, EntityRecord, EvidenceKind, FactDomain, FactRef,
    IrLimits, NormalizedIrDocument, OccurrenceRecord, OccurrenceRole, OccurrenceTarget,
    ProducerKind, ProvenanceRecord, RelationEndpoint, RelationPredicate, RelationRecord,
    SYMBOL_IDENTITY_CLAIM_NAMESPACE, SkippedRegion, SourceRef,
    decode_symbol_identity_claim_envelope,
};

use super::{
    Cancellation, FirstSliceError, FirstSliceResource, check_cancellation, checked_resource_length,
};

const WRITE: &str = "typescript.destructuring_assignment.write";
const GAP: &str = "typescript-destructuring-assignment-write-unavailable";

struct Binding<'a> {
    document: &'a NormalizedIrDocument,
    write: &'a OccurrenceRecord,
    writes: &'a RelationRecord,
    reference: &'a OccurrenceRecord,
    target: &'a EntityRecord,
    definition: &'a OccurrenceRecord,
    producer: &'a ProvenanceRecord,
    edge: &'a RelationRecord,
}

/// Maps certified native pairs onto unique current physical declarations.
/// Returns consumed native proof IDs so generic closure cannot import old targets.
pub(super) fn retain(
    project: &mut NormalizedIrDocument,
    structural: &[NormalizedIrDocument],
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<BTreeSet<FactRef>, FirstSliceError> {
    let mut bindings = BTreeMap::new();
    let mut gaps = BTreeMap::new();
    let mut producers = BTreeMap::new();
    for document in structural {
        for write in &document.occurrences {
            check_cancellation(cancellation)?;
            if write.syntax_kind != WRITE {
                continue;
            }
            let binding = native_binding(document, write, cancellation)?;
            if bindings.insert(write.source.span(), binding).is_some() {
                return Err(FirstSliceError::Identity);
            }
        }
        for gap in &document.skipped_regions {
            check_cancellation(cancellation)?;
            if gap.detail != GAP {
                continue;
            }
            let producer = native_gap(project, document, gap, cancellation)?;
            let mut existing = None;
            for current in &project.skipped_regions {
                check_cancellation(cancellation)?;
                if current.domain == gap.domain
                    && current.detail == GAP
                    && same_source(&current.source, &gap.source)
                    && (current != gap || existing.replace(current).is_some())
                {
                    return Err(FirstSliceError::Identity);
                }
            }
            if existing.is_none() {
                if gaps.insert(gap.id, gap).is_some() {
                    return Err(FirstSliceError::Identity);
                }
                producers.insert(producer.id, producer);
            }
        }
    }
    if bindings.is_empty() && gaps.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut removed = BTreeSet::new();
    let mut new_references = Vec::new();
    let mut new_writes = Vec::new();
    let mut new_relations = Vec::new();
    let mut consumed = BTreeSet::new();
    for binding in bindings.values() {
        check_cancellation(cancellation)?;
        let target = map_current_declaration(
            project,
            binding.document,
            binding.target,
            binding.definition,
            cancellation,
        )?;
        let mut selected = None;
        for reference in &project.occurrences {
            check_cancellation(cancellation)?;
            if reference.role == OccurrenceRole::Reference
                && same_source(&reference.source, &binding.reference.source)
                && selected.replace(reference).is_some()
            {
                return Err(FirstSliceError::Identity);
            }
        }
        let reference = if let Some(current) = selected {
            validate_current_reference(project, binding, current, cancellation)?;
            match &current.target {
                OccurrenceTarget::Resolved { symbol } if *symbol == target.id => {
                    exact_edge(
                        project,
                        current,
                        RelationPredicate::RefersTo,
                        &current.source,
                        &[],
                        cancellation,
                    )?;
                    current.clone()
                }
                OccurrenceTarget::Resolved { .. } => return Err(FirstSliceError::Identity),
                OccurrenceTarget::Candidates { .. } | OccurrenceTarget::Unresolved { .. } => {
                    removed.insert(FactRef::Fact(current.id));
                    for edge in &project.relations {
                        check_cancellation(cancellation)?;
                        if edge.subject == RelationEndpoint::Occurrence(current.id) {
                            if edge.predicate != RelationPredicate::RefersTo
                                || edge.evidence_kind != EvidenceKind::Derived
                                || edge.provenance != current.provenance
                                || !edge.evidence.derivation.is_empty()
                                || edge
                                    .evidence
                                    .source
                                    .as_ref()
                                    .is_none_or(|source| !same_source(source, &current.source))
                            {
                                return Err(FirstSliceError::Identity);
                            }
                            removed.insert(FactRef::Fact(edge.id));
                        }
                    }
                    let mut recovered = current.clone();
                    recovered.target = OccurrenceTarget::Resolved { symbol: target.id };
                    recovered.confidence = binding.reference.confidence;
                    recovered.provenance = binding.reference.provenance;
                    recovered.id = rootlight_ir::derive_occurrence_record_id(&recovered)
                        .map_err(|_| FirstSliceError::Identity)?;
                    new_references.push(recovered.clone());
                    recovered
                }
            }
        } else {
            let mut recovered = binding.reference.clone();
            recovered.target = OccurrenceTarget::Resolved { symbol: target.id };
            recovered.enclosing = if let Some(owner) = binding.reference.enclosing {
                let native_owner = unique(
                    &binding.document.entities,
                    |entity| entity.id == owner,
                    cancellation,
                )?;
                let native_definition = definition(binding.document, owner, cancellation)?;
                Some(
                    map_current_declaration(
                        project,
                        binding.document,
                        native_owner,
                        native_definition,
                        cancellation,
                    )?
                    .id,
                )
            } else {
                None
            };
            validate_current_owner(project, binding, recovered.enclosing, cancellation)?;
            recovered.id = rootlight_ir::derive_occurrence_record_id(&recovered)
                .map_err(|_| FirstSliceError::Identity)?;
            new_references.push(recovered.clone());
            recovered
        };
        if new_references
            .last()
            .is_some_and(|added| added.id == reference.id)
        {
            let mut edge = binding.edge.clone();
            edge.subject = RelationEndpoint::Occurrence(reference.id);
            edge.object = RelationEndpoint::Entity(target.id);
            edge.provenance = reference.provenance;
            edge.confidence = reference.confidence;
            edge.evidence.source = Some(reference.source.clone());
            edge.id = rootlight_ir::derive_relation_record_id(&edge)
                .map_err(|_| FirstSliceError::Identity)?;
            new_relations.push(edge);
        }
        // Producer identities may differ for one physical declaration. Effects
        // follow the retained definition and reference owner without importing
        // a second native declaration or changing the project's own Definition.
        let mut write = binding.write.clone();
        write.target = OccurrenceTarget::Resolved { symbol: target.id };
        write.enclosing = reference.enclosing;
        write.evidence.derivation = vec![FactRef::Entity(target.id)];
        write.id = rootlight_ir::derive_occurrence_record_id(&write)
            .map_err(|_| FirstSliceError::Identity)?;
        let mut writes = binding.writes.clone();
        writes.subject = RelationEndpoint::Occurrence(write.id);
        writes.object = RelationEndpoint::Entity(target.id);
        writes.evidence.derivation = write.evidence.derivation.clone();
        writes.id = rootlight_ir::derive_relation_record_id(&writes)
            .map_err(|_| FirstSliceError::Identity)?;
        let mut existing_write = None;
        for current in &project.occurrences {
            check_cancellation(cancellation)?;
            if current.role == OccurrenceRole::Write
                && same_source(&current.source, &write.source)
                && existing_write.replace(current).is_some()
            {
                return Err(FirstSliceError::Identity);
            }
        }
        if let Some(current) = existing_write {
            if current != &write {
                return Err(FirstSliceError::Identity);
            }
            let edge = exact_edge(
                project,
                current,
                RelationPredicate::Writes,
                write
                    .evidence
                    .source
                    .as_ref()
                    .ok_or(FirstSliceError::Identity)?,
                &write.evidence.derivation,
                cancellation,
            )?;
            if edge != &writes {
                return Err(FirstSliceError::Identity);
            }
        } else {
            new_writes.push(write);
            new_relations.push(writes);
        }
        producers.insert(binding.producer.id, binding.producer);
        consumed.extend(
            [
                binding.write.id,
                binding.writes.id,
                binding.reference.id,
                binding.edge.id,
            ]
            .map(FactRef::Fact),
        );
    }
    for record in super::records(project) {
        check_cancellation(cancellation)?;
        if removed.contains(&record.key()) {
            continue;
        }
        let mut dangling = false;
        record.dependencies(|reference| dangling |= removed.contains(&reference));
        if dangling {
            return Err(FirstSliceError::Identity);
        }
    }
    let mut missing_producers = Vec::new();
    for producer in producers.values() {
        check_cancellation(cancellation)?;
        let found = project
            .provenance
            .iter()
            .filter(|current| current.id == producer.id)
            .collect::<Vec<_>>();
        if found.len() > 1 || found.first().is_some_and(|current| **current != **producer) {
            return Err(FirstSliceError::Identity);
        }
        if found.is_empty() {
            missing_producers.push(*producer);
        }
    }
    let removed_occurrences = project
        .occurrences
        .iter()
        .filter(|row| removed.contains(&FactRef::Fact(row.id)))
        .count();
    let removed_relations = project
        .relations
        .iter()
        .filter(|row| removed.contains(&FactRef::Fact(row.id)))
        .count();
    let added_occurrences = new_references
        .len()
        .checked_add(new_writes.len())
        .ok_or(FirstSliceError::Limits)?;
    checked_resource_length(
        project
            .occurrences
            .len()
            .checked_sub(removed_occurrences)
            .ok_or(FirstSliceError::Identity)?,
        added_occurrences,
        limits.max_occurrences,
        FirstSliceResource::Occurrences,
    )?;
    checked_resource_length(
        project
            .relations
            .len()
            .checked_sub(removed_relations)
            .ok_or(FirstSliceError::Identity)?,
        new_relations.len(),
        limits.max_relations,
        FirstSliceResource::Relations,
    )?;
    checked_resource_length(
        project.provenance.len(),
        missing_producers.len(),
        limits.max_provenance_records,
        FirstSliceResource::Provenance,
    )?;
    checked_resource_length(
        project.skipped_regions.len(),
        gaps.len(),
        limits.max_skipped_regions,
        FirstSliceResource::SkippedRegions,
    )?;
    let additions = added_occurrences
        .checked_add(new_relations.len())
        .and_then(|count| count.checked_add(missing_producers.len()))
        .and_then(|count| count.checked_add(gaps.len()))
        .ok_or(FirstSliceError::Limits)?;
    checked_resource_length(
        super::normalized_record_count(project)?
            .checked_sub(removed.len())
            .ok_or(FirstSliceError::Identity)?,
        additions,
        limits.max_total_records,
        FirstSliceResource::Records,
    )?;
    project
        .occurrences
        .try_reserve_exact(added_occurrences)
        .map_err(|_| FirstSliceError::Limits)?;
    project
        .relations
        .try_reserve_exact(new_relations.len())
        .map_err(|_| FirstSliceError::Limits)?;
    project
        .provenance
        .try_reserve_exact(missing_producers.len())
        .map_err(|_| FirstSliceError::Limits)?;
    project
        .skipped_regions
        .try_reserve_exact(gaps.len())
        .map_err(|_| FirstSliceError::Limits)?;
    check_cancellation(cancellation)?;
    project
        .occurrences
        .retain(|reference| !removed.contains(&FactRef::Fact(reference.id)));
    project
        .relations
        .retain(|edge| !removed.contains(&FactRef::Fact(edge.id)));
    project.occurrences.extend(new_references);
    project.occurrences.extend(new_writes);
    project.relations.extend(new_relations);
    project
        .provenance
        .extend(missing_producers.into_iter().cloned());
    project.skipped_regions.extend(gaps.into_values().cloned());
    Ok(consumed)
}

fn native_gap<'a>(
    project: &NormalizedIrDocument,
    document: &'a NormalizedIrDocument,
    gap: &SkippedRegion,
    cancellation: &Cancellation,
) -> Result<&'a ProvenanceRecord, FirstSliceError> {
    let file = unique(
        &document.files,
        |file| file.id == gap.source.span().file(),
        cancellation,
    )?;
    let current = unique(
        &project.files,
        |current| current.id == file.id,
        cancellation,
    )?;
    let producer = unique(
        &document.provenance,
        |producer| producer.id == gap.provenance,
        cancellation,
    )?;
    if document.repository != project.repository
        || document.generation != project.generation
        || gap.repository != document.repository
        || gap.generation != document.generation
        || gap.domain != FactDomain::Relations
        || gap.reason != rootlight_ir::SkippedRegionReason::UnsupportedConstruct
        || gap.evidence.source.as_ref() != Some(&gap.source)
        || !gap.evidence.derivation.is_empty()
        || gap.source.repository() != document.repository
        || gap.source.generation() != document.generation
        || gap.source.span().start_byte() >= gap.source.span().end_byte()
        || gap.source.span().end_byte() > file.byte_length
        || file.language != "typescript"
        || file.content_hash != gap.source.content_hash()
        || current.repository != project.repository
        || current.generation != project.generation
        || current.language != file.language
        || current.path != file.path
        || current.byte_length != file.byte_length
        || current.content_hash != file.content_hash
        || producer.repository != document.repository
        || producer.generation != document.generation
        || producer.producer_kind != ProducerKind::Parser
        || producer.language != "typescript"
        || producer.tier != AnalysisTier::TierD
        || rootlight_ir::derive_provenance_record_id(producer).ok() != Some(producer.id)
        || !producer
            .input_sources
            .iter()
            .any(|source| contains(source, &gap.source))
        || rootlight_ir::derive_skipped_region_id(gap).ok() != Some(gap.id)
    {
        return Err(FirstSliceError::Identity);
    }
    Ok(producer)
}

fn native_binding<'a>(
    document: &'a NormalizedIrDocument,
    write: &'a OccurrenceRecord,
    cancellation: &Cancellation,
) -> Result<Binding<'a>, FirstSliceError> {
    let OccurrenceTarget::Resolved { symbol } = write.target else {
        return Err(FirstSliceError::Identity);
    };
    let target = unique(
        &document.entities,
        |entity| entity.id == symbol,
        cancellation,
    )?;
    let definition = definition(document, symbol, cancellation)?;
    let producer = unique(
        &document.provenance,
        |producer| producer.id == write.provenance,
        cancellation,
    )?;
    let reference = unique(
        &document.occurrences,
        |site| site.role == OccurrenceRole::Reference && same_source(&site.source, &write.source),
        cancellation,
    )?;
    let full = write
        .evidence
        .source
        .as_ref()
        .ok_or(FirstSliceError::Identity)?;
    let file = unique(&document.files, |file| file.id == write.file, cancellation)?;
    if write.repository != document.repository
        || write.generation != document.generation
        || write.file != write.source.span().file()
        || write.source.repository() != document.repository
        || write.source.generation() != document.generation
        || write.role != OccurrenceRole::Write
        || write.confidence.get() != 900
        || write.provenance != target.provenance
        || write.evidence.derivation != [FactRef::Entity(symbol)]
        || reference.repository != document.repository
        || reference.generation != document.generation
        || reference.file != write.file
        || reference.syntax_kind != "typescript.identifier.reference"
        || reference.target != write.target
        || reference.enclosing != write.enclosing
        || reference.syntactic_text_hash != write.syntactic_text_hash
        || reference.confidence != write.confidence
        || reference.provenance != write.provenance
        || reference.evidence.source.as_ref() != Some(&reference.source)
        || !reference.evidence.derivation.is_empty()
        || producer.producer_kind != ProducerKind::Parser
        || producer.tier != AnalysisTier::TierD
        || producer.language != "typescript"
        || producer.repository != document.repository
        || producer.generation != document.generation
        || rootlight_ir::derive_provenance_record_id(producer).ok() != Some(producer.id)
        || !matches!(target.kind, EntityKind::Variable | EntityKind::Parameter)
        || target.language != "typescript"
        || target.repository != document.repository
        || target.generation != document.generation
        || target.tier != AnalysisTier::TierD
        || target.flags.contains(&EntityFlag::Synthetic)
        || target
            .evidence
            .source
            .as_ref()
            .is_none_or(|source| !contains(source, &definition.source))
        || definition.repository != document.repository
        || definition.generation != document.generation
        || definition.file != write.file
        || definition.syntax_kind != "typescript.identifier.definition"
        || definition.provenance != target.provenance
        || definition.syntactic_text_hash != reference.syntactic_text_hash
        || rootlight_ir::derive_occurrence_record_id(definition).ok() != Some(definition.id)
        || definition.source.span().end_byte() > full.span().start_byte()
        || file.language != "typescript"
        || file.repository != document.repository
        || file.generation != document.generation
        || write.source.content_hash() != file.content_hash
        || full.span().end_byte() > file.byte_length
        || !contains(full, &write.source)
        || !producer
            .input_sources
            .iter()
            .any(|source| contains(source, full))
        || rootlight_ir::derive_occurrence_record_id(write).ok() != Some(write.id)
        || rootlight_ir::derive_occurrence_record_id(reference).ok() != Some(reference.id)
    {
        return Err(FirstSliceError::Identity);
    }
    validate_claim(document, target, cancellation)?;
    let edge = exact_edge(
        document,
        reference,
        RelationPredicate::RefersTo,
        &reference.source,
        &[],
        cancellation,
    )?;
    let writes = exact_edge(
        document,
        write,
        RelationPredicate::Writes,
        full,
        &[FactRef::Entity(symbol)],
        cancellation,
    )?;
    for gap in &document.skipped_regions {
        check_cancellation(cancellation)?;
        if gap.domain == FactDomain::Relations
            && gap.detail == GAP
            && same_source(&gap.source, full)
        {
            return Err(FirstSliceError::Identity);
        }
    }
    Ok(Binding {
        document,
        write,
        writes,
        reference,
        target,
        definition,
        producer,
        edge,
    })
}

fn map_current_declaration<'a>(
    project: &'a NormalizedIrDocument,
    native: &NormalizedIrDocument,
    entity: &EntityRecord,
    native_definition: &OccurrenceRecord,
    cancellation: &Cancellation,
) -> Result<&'a EntityRecord, FirstSliceError> {
    if project.repository != native.repository || project.generation != native.generation {
        return Err(FirstSliceError::Identity);
    }
    let current_definition = unique(
        &project.occurrences,
        |site| {
            site.role == OccurrenceRole::Definition
                && same_source(&site.source, &native_definition.source)
        },
        cancellation,
    )?;
    let OccurrenceTarget::Resolved { symbol } = current_definition.target else {
        return Err(FirstSliceError::Identity);
    };
    let current = unique(
        &project.entities,
        |current| current.id == symbol,
        cancellation,
    )?;
    if definition(project, symbol, cancellation)? != current_definition {
        return Err(FirstSliceError::Identity);
    }
    let full = entity
        .evidence
        .source
        .as_ref()
        .ok_or(FirstSliceError::Identity)?;
    let current_full = current
        .evidence
        .source
        .as_ref()
        .ok_or(FirstSliceError::Identity)?;
    let file = unique(
        &project.files,
        |file| file.id == full.span().file(),
        cancellation,
    )?;
    let producer = unique(
        &project.provenance,
        |producer| producer.id == current.provenance,
        cancellation,
    )?;
    if current.kind != entity.kind
        || current.language != entity.language
        || current.canonical_name != entity.canonical_name
        || current.flags.contains(&EntityFlag::Synthetic)
            != entity.flags.contains(&EntityFlag::Synthetic)
        || current.repository != project.repository
        || current.generation != project.generation
        || current_full.repository() != project.repository
        || current_full.generation() != project.generation
        || current_full.content_hash() != full.content_hash()
        || current_full.span().file() != full.span().file()
        || !(contains(full, current_full) || contains(current_full, full))
        || !contains(current_full, &current_definition.source)
        || current_definition.syntactic_text_hash != native_definition.syntactic_text_hash
        || current_definition.syntax_kind != native_definition.syntax_kind
        || current_definition.repository != project.repository
        || current_definition.generation != project.generation
        || current_definition.file != current_full.span().file()
        || current_definition.provenance != current.provenance
        || rootlight_ir::derive_occurrence_record_id(current_definition).ok()
            != Some(current_definition.id)
        || current_definition
            .evidence
            .source
            .as_ref()
            .is_none_or(|source| {
                !contains(current_full, source) || !contains(source, &current_definition.source)
            })
        || file.repository != project.repository
        || file.generation != project.generation
        || file.language != "typescript"
        || file.content_hash != full.content_hash()
        || current_full.span().end_byte() > file.byte_length
        || producer.repository != project.repository
        || producer.generation != project.generation
        || producer.language != "typescript"
        || current.tier != producer.tier
        || !matches!(
            (producer.producer_kind, producer.tier),
            (ProducerKind::Parser, AnalysisTier::TierD)
                | (ProducerKind::Derivation, AnalysisTier::TierB)
        )
        || rootlight_ir::derive_provenance_record_id(producer).ok() != Some(producer.id)
        || !producer
            .input_sources
            .iter()
            .any(|source| contains(source, current_full))
    {
        return Err(FirstSliceError::Identity);
    }
    validate_claim(project, current, cancellation)?;
    Ok(current)
}

fn validate_current_reference(
    project: &NormalizedIrDocument,
    binding: &Binding<'_>,
    reference: &OccurrenceRecord,
    cancellation: &Cancellation,
) -> Result<(), FirstSliceError> {
    let producer = unique(
        &project.provenance,
        |producer| producer.id == reference.provenance,
        cancellation,
    )?;
    if reference.repository != project.repository
        || reference.generation != project.generation
        || reference.file != binding.reference.file
        || rootlight_ir::derive_occurrence_record_id(reference).ok() != Some(reference.id)
        || producer.repository != project.repository
        || producer.generation != project.generation
        || producer.language != "typescript"
        || !matches!(
            (producer.producer_kind, producer.tier),
            (ProducerKind::Parser, AnalysisTier::TierD)
                | (ProducerKind::Derivation, AnalysisTier::TierB)
        )
        || rootlight_ir::derive_provenance_record_id(producer).ok() != Some(producer.id)
        || !producer
            .input_sources
            .iter()
            .any(|source| contains(source, &reference.source))
        || reference.syntax_kind != binding.reference.syntax_kind
        || reference.syntactic_text_hash != binding.reference.syntactic_text_hash
        || reference
            .evidence
            .source
            .as_ref()
            .is_none_or(|source| !same_source(source, &reference.source))
        || !reference.evidence.derivation.is_empty()
    {
        return Err(FirstSliceError::Identity);
    }
    validate_current_owner(project, binding, reference.enclosing, cancellation)
}

fn validate_current_owner(
    project: &NormalizedIrDocument,
    binding: &Binding<'_>,
    owner: Option<SymbolId>,
    cancellation: &Cancellation,
) -> Result<(), FirstSliceError> {
    let Some(owner) = owner else {
        return if binding.reference.enclosing.is_none() {
            Ok(())
        } else {
            Err(FirstSliceError::Identity)
        };
    };
    let current = unique(&project.entities, |entity| entity.id == owner, cancellation)?;
    let source = current
        .evidence
        .source
        .as_ref()
        .ok_or(FirstSliceError::Identity)?;
    let full = binding
        .write
        .evidence
        .source
        .as_ref()
        .ok_or(FirstSliceError::Identity)?;
    let producer = unique(
        &project.provenance,
        |producer| producer.id == current.provenance,
        cancellation,
    )?;
    if current.repository != project.repository
        || current.generation != project.generation
        || current.language != "typescript"
        || !contains(source, full)
        || producer.repository != project.repository
        || producer.generation != project.generation
        || !matches!(
            (producer.producer_kind, producer.tier),
            (ProducerKind::Parser, AnalysisTier::TierD)
                | (ProducerKind::Derivation, AnalysisTier::TierB)
        )
        || producer.language != "typescript"
        || rootlight_ir::derive_provenance_record_id(producer).ok() != Some(producer.id)
        || !producer
            .input_sources
            .iter()
            .any(|input| contains(input, source))
    {
        return Err(FirstSliceError::Identity);
    }
    if let Some(owner) = binding.reference.enclosing {
        let native = unique(
            &binding.document.entities,
            |entity| entity.id == owner,
            cancellation,
        )?;
        let native_source = native
            .evidence
            .source
            .as_ref()
            .ok_or(FirstSliceError::Identity)?;
        let native_definition = definition(binding.document, owner, cancellation)?;
        if native.repository != binding.document.repository
            || native.generation != binding.document.generation
            || native.language != "typescript"
            || native.tier != AnalysisTier::TierD
            || !matches!(native.kind, EntityKind::Function | EntityKind::Method)
            || native.provenance != binding.producer.id
            || native.flags.contains(&EntityFlag::Synthetic)
            || !contains(native_source, source)
            || !contains(native_source, &native_definition.source)
            || native_definition.provenance != binding.producer.id
            || rootlight_ir::derive_occurrence_record_id(native_definition).ok()
                != Some(native_definition.id)
            || !binding
                .producer
                .input_sources
                .iter()
                .any(|input| contains(input, native_source))
        {
            return Err(FirstSliceError::Identity);
        }
        validate_claim(binding.document, native, cancellation)?;
    }
    validate_claim(project, current, cancellation)
}

fn definition<'a>(
    document: &'a NormalizedIrDocument,
    symbol: SymbolId,
    cancellation: &Cancellation,
) -> Result<&'a OccurrenceRecord, FirstSliceError> {
    unique(
        &document.occurrences,
        |site| {
            site.role == OccurrenceRole::Definition
                && site.target == (OccurrenceTarget::Resolved { symbol })
        },
        cancellation,
    )
}

fn validate_claim(
    document: &NormalizedIrDocument,
    entity: &EntityRecord,
    cancellation: &Cancellation,
) -> Result<(), FirstSliceError> {
    let envelope = unique(
        &document.extensions,
        |envelope| {
            envelope.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE
                && envelope.evidence.derivation == [FactRef::Entity(entity.id)]
        },
        cancellation,
    )?;
    let claim =
        decode_symbol_identity_claim_envelope(envelope).map_err(|_| FirstSliceError::Identity)?;
    if envelope.repository != document.repository
        || envelope.generation != document.generation
        || envelope.provenance != entity.provenance
        || envelope.evidence.source != entity.evidence.source
        || claim.symbol != entity.id
        || claim.derived_symbol() != entity.id
        || claim.repository != entity.repository
        || claim.kind != entity.kind
        || claim.language != entity.language
        || claim.container != entity.container
        || claim.declared_identity != entity.canonical_name
    {
        return Err(FirstSliceError::Identity);
    }
    Ok(())
}

fn exact_edge<'a>(
    document: &'a NormalizedIrDocument,
    site: &OccurrenceRecord,
    predicate: RelationPredicate,
    source: &SourceRef,
    parents: &[FactRef],
    cancellation: &Cancellation,
) -> Result<&'a RelationRecord, FirstSliceError> {
    let OccurrenceTarget::Resolved { symbol } = site.target else {
        return Err(FirstSliceError::Identity);
    };
    let edge = unique(
        &document.relations,
        |edge| edge.subject == RelationEndpoint::Occurrence(site.id) && edge.predicate == predicate,
        cancellation,
    )?;
    if edge.object != RelationEndpoint::Entity(symbol)
        || edge.repository != document.repository
        || edge.generation != document.generation
        || edge.provenance != site.provenance
        || edge.confidence != site.confidence
        || edge.evidence_kind != EvidenceKind::Derived
        || edge.evidence.source.as_ref() != Some(source)
        || edge.evidence.derivation != parents
        || rootlight_ir::derive_relation_record_id(edge).ok() != Some(edge.id)
    {
        return Err(FirstSliceError::Identity);
    }
    Ok(edge)
}

fn unique<'a, T>(
    records: &'a [T],
    matches: impl Fn(&T) -> bool,
    cancellation: &Cancellation,
) -> Result<&'a T, FirstSliceError> {
    let mut selected = None;
    for record in records {
        check_cancellation(cancellation)?;
        if matches(record) && selected.replace(record).is_some() {
            return Err(FirstSliceError::Identity);
        }
    }
    selected.ok_or(FirstSliceError::Identity)
}

fn same_source(left: &SourceRef, right: &SourceRef) -> bool {
    left.repository() == right.repository()
        && left.generation() == right.generation()
        && left.content_hash() == right.content_hash()
        && left.span() == right.span()
}

fn contains(outer: &SourceRef, inner: &SourceRef) -> bool {
    outer.repository() == inner.repository()
        && outer.generation() == inner.generation()
        && outer.content_hash() == inner.content_hash()
        && outer.span().file() == inner.span().file()
        && outer.span().start_byte() <= inner.span().start_byte()
        && inner.span().start_byte() < inner.span().end_byte()
        && inner.span().end_byte() <= outer.span().end_byte()
}
