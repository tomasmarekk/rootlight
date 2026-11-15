//! Imported-key targets are retractable source-owned resolver decisions.
//! Reopening their exact property gaps precedes bounded resolution work.

use super::*;

pub(super) fn invalidate(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    let producers = document
        .provenance
        .iter()
        .filter(|p| {
            p.producer_kind == ProducerKind::Rule
                && p.rule.as_deref() == Some(crate::typescript::COMPILER_KEY_RULE)
        })
        .map(|p| p.id)
        .collect::<BTreeSet<_>>();
    if producers.is_empty() {
        return Ok(());
    }
    let mut native = BTreeMap::new();
    let mut properties = BTreeSet::new();
    for occurrence in &document.occurrences {
        cancellation.check()?;
        if !producers.contains(&occurrence.provenance) {
            continue;
        }
        let file = document
            .files
            .iter()
            .find(|f| f.id == occurrence.file && f.language == "typescript")
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        if occurrence.syntax_kind != crate::typescript::KEY_REFERENCE
            || occurrence.role != OccurrenceRole::Reference
            || occurrence.source.repository() != file.repository
            || occurrence.source.generation() != file.generation
            || occurrence.source.content_hash() != file.content_hash
            || occurrence.source.span().end_byte() > file.byte_length
            || !document.provenance.iter().any(|p| {
                p.id == file.provenance
                    && p.producer_kind == ProducerKind::Parser
                    && p.language == "typescript"
            })
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        let mut definitions = document.occurrences.iter().filter(|d| {
            d.role == OccurrenceRole::Definition
                && d.syntax_kind == "typescript.computed_source_field.definition"
                && contains(&d.source, &occurrence.source)
        });
        let definition = definitions
            .next()
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        if definitions.next().is_some() {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        };
        let field = document
            .entities
            .iter()
            .find(|e| e.id == symbol)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        let source = field
            .evidence
            .source
            .as_ref()
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        if field.kind != EntityKind::Field
            || field.flags != [EntityFlag::Synthetic]
            || field.canonical_name != "<computed-property>"
            || field.provenance != file.provenance
            || definition.provenance != field.provenance
            || !contains(source, &definition.source)
            || definition.evidence.source.as_ref() != Some(source)
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        native.insert(occurrence.id, file.provenance);
        properties.insert((source.clone(), file.provenance));
    }
    if native.is_empty() {
        return Ok(());
    }
    let removed = document
        .relations
        .iter()
        .filter(|r| {
            r.predicate == RelationPredicate::RefersTo
                && producers.contains(&r.provenance)
                && matches!(r.subject, RelationEndpoint::Occurrence(id) if native.contains_key(&id))
        })
        .map(|r| (r.id, r.id))
        .collect::<BTreeMap<_, _>>();
    document.relations.retain(|r| !removed.contains_key(&r.id));
    ensure_relation_remap_is_safe(document, &removed)?;
    let mut remap = BTreeMap::new();
    for occurrence in &mut document.occurrences {
        cancellation.check()?;
        let Some(provenance) = native.get(&occurrence.id) else {
            continue;
        };
        let old = occurrence.id;
        occurrence.target = OccurrenceTarget::Unresolved {
            text_hash: occurrence.syntactic_text_hash,
        };
        occurrence.provenance = *provenance;
        occurrence.confidence = Confidence::new(900).expect("native syntax confidence is valid");
        occurrence.id =
            derive_occurrence_record_id(occurrence).map_err(ResolutionError::FactIdentity)?;
        remap.insert(old, occurrence.id);
    }
    ensure_nonrelation_remap_is_safe(document, &remap)?;
    let relations = remap_existing_relations(&mut document.relations, &remap, cancellation)?;
    ensure_relation_remap_is_safe(document, &relations)?;
    let limits = IrLimits::default();
    let mut budget = OutputRecordBudget::from_document(document, &limits);
    for (source, provenance) in properties {
        cancellation.check()?;
        if document.skipped_regions.iter().any(|g| {
            g.source == source
                && g.domain == rootlight_ir::FactDomain::Relations
                && g.detail == crate::typescript::KEY_GAP
        }) {
            continue;
        }
        budget.reserve_skipped_region(document.skipped_regions.len(), &limits)?;
        let mut gap = rootlight_ir::SkippedRegion {
            id: FactId::from_bytes([0; 20]),
            repository: document.repository,
            generation: document.generation,
            source: source.clone(),
            domain: rootlight_ir::FactDomain::Relations,
            reason: rootlight_ir::SkippedRegionReason::UnsupportedConstruct,
            detail: crate::typescript::KEY_GAP.to_owned(),
            provenance,
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        gap.id =
            rootlight_ir::derive_skipped_region_id(&gap).map_err(ResolutionError::FactIdentity)?;
        document.skipped_regions.push(gap);
    }
    Ok(())
}

pub(super) fn reconcile(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    let mut certified = BTreeSet::new();
    for occurrence in &document.occurrences {
        cancellation.check()?;
        if occurrence.role != OccurrenceRole::Reference
            || occurrence.syntax_kind != crate::typescript::KEY_REFERENCE
        {
            continue;
        }
        let Some(producer) = document.provenance.iter().find(|p| {
            p.id == occurrence.provenance
                && p.producer_kind == ProducerKind::Rule
                && p.rule.as_deref() == Some(crate::typescript::COMPILER_KEY_RULE)
        }) else {
            continue;
        };
        let OccurrenceTarget::Resolved { symbol } = occurrence.target else {
            continue;
        };
        let mut parents = document.extensions.iter().filter(|e| {
            e.namespace == rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE
                && producer.derivation_parents.contains(&FactRef::Fact(e.id))
        });
        let Some(envelope) = parents.next() else {
            continue;
        };
        if parents.next().is_some() {
            continue;
        }
        let Ok(proof) = rootlight_ir::decode_typescript_compiler_key_envelope(envelope) else {
            continue;
        };
        if proof.target != symbol
            || proof.key_use != occurrence.source.span()
            || !producer
                .derivation_parents
                .contains(&FactRef::Fact(proof.module_proof))
            || !producer
                .derivation_parents
                .contains(&FactRef::Entity(proof.field))
            || !producer
                .derivation_parents
                .contains(&FactRef::Entity(proof.target))
            || !document.relations.iter().any(|r| {
                r.predicate == RelationPredicate::RefersTo
                    && r.subject == RelationEndpoint::Occurrence(occurrence.id)
                    && r.object == RelationEndpoint::Entity(symbol)
                    && r.provenance == producer.id
                    && r.evidence.source.as_ref() == Some(&occurrence.source)
            })
        {
            continue;
        }
        if let Some(source) = &envelope.evidence.source {
            certified.insert(source.clone());
        }
    }
    let removed = document
        .skipped_regions
        .iter()
        .filter(|g| {
            g.domain == rootlight_ir::FactDomain::Relations
                && g.reason == rootlight_ir::SkippedRegionReason::UnsupportedConstruct
                && g.detail == crate::typescript::KEY_GAP
                && g.evidence.source.as_ref() == Some(&g.source)
                && certified.contains(&g.source)
        })
        .map(|g| (g.id, g.id))
        .collect::<BTreeMap<_, _>>();
    ensure_nonrelation_remap_is_safe(document, &removed)?;
    ensure_relation_remap_is_safe(document, &removed)?;
    document
        .skipped_regions
        .retain(|g| !removed.contains_key(&g.id));
    Ok(())
}

fn contains(outer: &SourceRef, inner: &SourceRef) -> bool {
    outer.repository() == inner.repository()
        && outer.generation() == inner.generation()
        && outer.content_hash() == inner.content_hash()
        && outer.span().file() == inner.span().file()
        && outer.span().start_byte() <= inner.span().start_byte()
        && inner.span().end_byte() <= outer.span().end_byte()
}
