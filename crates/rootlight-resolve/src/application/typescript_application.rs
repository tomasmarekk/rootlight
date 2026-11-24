//! Retraction and gap ownership for source-owned TypeScript module selections.
//! Retraction precedes bounded work so an added competitor cannot retain an old
//! exact edge merely because the current search allowance is exhausted.

use super::*;

pub(super) fn invalidate(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    super::typescript_keys::invalidate(document, cancellation)?;
    let producers = document
        .provenance
        .iter()
        .filter(|record| {
            matches!(
                record.rule.as_deref(),
                Some(
                    crate::typescript::RULE
                        | crate::typescript::CONFIGURED_RULE
                        | crate::typescript::COMPILER_RULE
                        | crate::typescript::AMBIENT_PARTIAL_RULE
                )
            )
        })
        .map(|record| record.id)
        .collect::<BTreeSet<_>>();
    if producers.is_empty() {
        return Ok(());
    }
    let files = document
        .files
        .iter()
        .map(|file| (file.id, file))
        .collect::<BTreeMap<_, _>>();
    let provenance = document
        .provenance
        .iter()
        .map(|record| (record.id, record))
        .collect::<BTreeMap<_, _>>();
    let witnesses = crate::typescript::native_import_witnesses(
        &files,
        &provenance,
        &document.extensions,
        cancellation,
    )?;
    let mut native = BTreeMap::new();
    for occurrence in &document.occurrences {
        cancellation.check()?;
        if !producers.contains(&occurrence.provenance) {
            continue;
        }
        let file = files
            .get(&occurrence.file)
            .copied()
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        let envelope = witnesses
            .get(&occurrence.source.span())
            .copied()
            .flatten()
            .filter(|envelope| {
                envelope.evidence.source.as_ref() == Some(&occurrence.source)
                    && provenance
                        .get(&occurrence.provenance)
                        .is_some_and(|record| {
                            record
                                .derivation_parents
                                .contains(&FactRef::Fact(envelope.id))
                        })
            })
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        if !crate::typescript::native_import(occurrence, &files)
            || occurrence.source.repository() != file.repository
            || occurrence.source.generation() != file.generation
            || occurrence.source.content_hash() != file.content_hash
            || occurrence.source.span().end_byte() > file.byte_length
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        native.insert(
            occurrence.id,
            (envelope.provenance, occurrence.source.clone()),
        );
    }
    drop(witnesses);
    drop(files);
    drop(provenance);
    if native.is_empty() {
        return Ok(());
    }
    let mut removed = BTreeMap::new();
    for relation in &document.relations {
        cancellation.check()?;
        if relation.predicate == RelationPredicate::Imports
            && producers.contains(&relation.provenance)
            && matches!(relation.subject, RelationEndpoint::Occurrence(id) if native.contains_key(&id))
        {
            removed.insert(relation.id, relation.id);
        }
    }
    document
        .relations
        .retain(|relation| !removed.contains_key(&relation.id));
    ensure_relation_remap_is_safe(document, &removed)?;

    let mut remap = BTreeMap::new();
    let mut sources = BTreeMap::new();
    for occurrence in &mut document.occurrences {
        cancellation.check()?;
        let Some((provenance, source)) = native.get(&occurrence.id) else {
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
        sources.insert(source.span(), (source.clone(), *provenance));
    }
    let mut gap_remap = BTreeMap::new();
    for gap in &mut document.skipped_regions {
        cancellation.check()?;
        if gap.domain != rootlight_ir::FactDomain::Relations
            || gap.detail != crate::typescript::BUILD_GAP
            || !producers.contains(&gap.provenance)
        {
            continue;
        }
        let Some((source, provenance)) = sources.get(&gap.source.span()) else {
            continue;
        };
        if *source != gap.source {
            continue;
        }
        let old = gap.id;
        gap.detail = "unresolved-import-target".to_owned();
        gap.reason = rootlight_ir::SkippedRegionReason::UnsupportedConstruct;
        gap.provenance = *provenance;
        gap.id =
            rootlight_ir::derive_skipped_region_id(gap).map_err(ResolutionError::FactIdentity)?;
        gap_remap.insert(old, gap.id);
    }
    ensure_nonrelation_remap_is_safe(document, &gap_remap)?;
    ensure_relation_remap_is_safe(document, &gap_remap)?;
    let limits = IrLimits::default();
    let mut budget = OutputRecordBudget::from_document(document, &limits);
    let existing_gaps = document
        .skipped_regions
        .iter()
        .filter(|gap| {
            gap.domain == rootlight_ir::FactDomain::Relations
                && gap.detail == "unresolved-import-target"
        })
        .map(|gap| (gap.source.clone(), gap.provenance))
        .collect::<BTreeSet<_>>();
    for (source, provenance) in sources.values() {
        cancellation.check()?;
        if existing_gaps.contains(&(source.clone(), *provenance)) {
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
            detail: "unresolved-import-target".to_owned(),
            provenance: *provenance,
            evidence: FactEvidence {
                source: Some(source.clone()),
                derivation: Vec::new(),
            },
        };
        gap.id =
            rootlight_ir::derive_skipped_region_id(&gap).map_err(ResolutionError::FactIdentity)?;
        document.skipped_regions.push(gap);
    }
    ensure_nonrelation_remap_is_safe(document, &remap)?;
    let relations = remap_existing_relations(&mut document.relations, &remap, cancellation)?;
    ensure_relation_remap_is_safe(document, &relations)?;
    Ok(())
}

pub(super) fn reconcile(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    super::typescript_keys::reconcile(document, cancellation)?;
    let producers = document
        .provenance
        .iter()
        .filter(|record| {
            matches!(
                record.rule.as_deref(),
                Some(
                    crate::typescript::RULE
                        | crate::typescript::CONFIGURED_RULE
                        | crate::typescript::COMPILER_RULE
                )
            )
        })
        .map(|record| record.id)
        .collect::<BTreeSet<_>>();
    if producers.is_empty() {
        return Ok(());
    }
    let files = document
        .files
        .iter()
        .filter(|file| file.language == "typescript")
        .map(|file| (file.id, file))
        .collect::<BTreeMap<_, _>>();
    let provenance = document
        .provenance
        .iter()
        .map(|record| (record.id, record))
        .collect::<BTreeMap<_, _>>();
    let witnesses = crate::typescript::native_import_witnesses(
        &files,
        &provenance,
        &document.extensions,
        cancellation,
    )?;
    let mut imports = BTreeMap::new();
    for occurrence in &document.occurrences {
        cancellation.check()?;
        if occurrence.role == OccurrenceRole::ImportUse
            && occurrence.syntax_kind == "typescript.native_import.import"
            && matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
            && producers.contains(&occurrence.provenance)
        {
            imports
                .entry(occurrence.source.span())
                .and_modify(|entry| *entry = None)
                .or_insert(Some((&occurrence.source, occurrence.provenance)));
        }
    }
    let mut remap = BTreeMap::new();
    for gap in &mut document.skipped_regions {
        cancellation.check()?;
        if gap.domain != rootlight_ir::FactDomain::Relations
            || gap.reason != rootlight_ir::SkippedRegionReason::UnsupportedConstruct
            || gap.detail != "unresolved-import-target"
            || !witnesses
                .get(&gap.source.span())
                .copied()
                .flatten()
                .is_some_and(|envelope| {
                    envelope.provenance == gap.provenance
                        && envelope.evidence.source.as_ref() == Some(&gap.source)
                })
        {
            continue;
        }
        let Some(Some((source, provenance))) = imports.get(&gap.source.span()) else {
            continue;
        };
        if **source != gap.source {
            continue;
        }
        let old = gap.id;
        gap.detail = crate::typescript::BUILD_GAP.to_owned();
        gap.reason = rootlight_ir::SkippedRegionReason::MissingBuildContext;
        gap.provenance = *provenance;
        gap.id =
            rootlight_ir::derive_skipped_region_id(gap).map_err(ResolutionError::FactIdentity)?;
        remap.insert(old, gap.id);
    }
    ensure_nonrelation_remap_is_safe(document, &remap)?;
    ensure_relation_remap_is_safe(document, &remap)?;
    let certified = compiler_sources(document, cancellation)?;
    let removed = document
        .skipped_regions
        .iter()
        .filter(|gap| {
            gap.domain == rootlight_ir::FactDomain::Relations
                && gap.reason == rootlight_ir::SkippedRegionReason::MissingBuildContext
                && gap.detail == crate::typescript::BUILD_GAP
                && certified.contains(&gap.source)
        })
        .map(|gap| (gap.id, gap.id))
        .collect::<BTreeMap<_, _>>();
    ensure_nonrelation_remap_is_safe(document, &removed)?;
    ensure_relation_remap_is_safe(document, &removed)?;
    document
        .skipped_regions
        .retain(|gap| !removed.contains_key(&gap.id));
    Ok(())
}

fn compiler_sources(
    document: &NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<BTreeSet<SourceRef>, ResolutionError> {
    let provenance = document
        .provenance
        .iter()
        .map(|record| (record.id, record))
        .collect::<BTreeMap<_, _>>();
    let extensions = document
        .extensions
        .iter()
        .map(|envelope| (envelope.id, envelope))
        .collect::<BTreeMap<_, _>>();
    let entities = document
        .entities
        .iter()
        .map(|entity| (entity.id, entity))
        .collect::<BTreeMap<_, _>>();
    let mut certified = BTreeSet::new();
    for occurrence in &document.occurrences {
        cancellation.check()?;
        let Some(derived) = provenance.get(&occurrence.provenance).copied() else {
            continue;
        };
        if occurrence.role != OccurrenceRole::ImportUse
            || occurrence.syntax_kind != "typescript.native_import.import"
            || derived.producer_kind != ProducerKind::Rule
            || derived.rule.as_deref() != Some(crate::typescript::COMPILER_RULE)
        {
            continue;
        }
        let OccurrenceTarget::Resolved { symbol } = occurrence.target else {
            continue;
        };
        let Some(module) = entities.get(&symbol).copied() else {
            continue;
        };
        let Some(ContainerRef::File(file)) = module.container else {
            continue;
        };
        if module.kind != EntityKind::Module
            || module.language != "typescript"
            || !derived
                .derivation_parents
                .contains(&FactRef::Entity(symbol))
            || !derived.derivation_parents.contains(&FactRef::File(file))
        {
            continue;
        }
        let parents = derived
            .derivation_parents
            .iter()
            .filter_map(|parent| match parent {
                FactRef::Fact(id) => extensions.get(id).copied(),
                _ => None,
            })
            .collect::<Vec<_>>();
        let mut proofs = parents.iter().copied().filter(|envelope| {
            envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE
        });
        let Some(envelope) = proofs.next() else {
            continue;
        };
        if proofs.next().is_some() || envelope.evidence.source.as_ref() != Some(&occurrence.source)
        {
            continue;
        }
        let Ok(proof) = rootlight_ir::decode_typescript_compiler_module_envelope(envelope) else {
            continue;
        };
        if proof.target.span().file() != file
            || module.evidence.source.as_ref() != Some(&proof.target)
        {
            continue;
        }
        let native = parents.iter().copied().any(|parent| {
            parent.evidence.source.as_ref() == Some(&occurrence.source)
                && rootlight_ir::decode_typescript_module_import_envelope(parent).is_ok_and(
                    |native| native.literal == proof.literal && native.module == proof.module,
                )
        });
        if native {
            certified.insert(occurrence.source.clone());
        }
    }
    Ok(certified)
}
