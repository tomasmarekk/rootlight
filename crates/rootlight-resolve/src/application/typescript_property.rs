//! Compiler property authority replaces one existing native member Reference.
//! Retraction restores its unresolved native producer before bounded work,
//! preserving source, owner, syntax, confidence and evidence even without a proof.

use super::*;
use crate::typescript::property::{REFERENCE, RULE};

pub(super) fn invalidate(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    invalidate_member(
        document,
        cancellation,
        RULE,
        OccurrenceRole::Reference,
        REFERENCE,
        RelationPredicate::RefersTo,
    )
}

pub(super) fn invalidate_member(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
    rule: &str,
    role: OccurrenceRole,
    syntax: &str,
    predicate: RelationPredicate,
) -> Result<(), ResolutionError> {
    let owned = document
        .provenance
        .iter()
        .filter(|p| p.producer_kind == ProducerKind::Rule && p.rule.as_deref() == Some(rule))
        .map(|p| p.id)
        .collect::<BTreeSet<_>>();
    if owned.is_empty() {
        return Ok(());
    }
    rootlight_ir::IrDocumentUsage::measure_with_checkpoint(document, &IrLimits::default(), || {
        cancellation.check().is_ok()
    })
    .map_err(|error| {
        cancellation
            .check()
            .err()
            .map_or_else(|| usage_error(error), ResolutionError::from)
    })?;
    let producers = document
        .provenance
        .iter()
        .map(|p| (p.id, p))
        .collect::<BTreeMap<_, _>>();
    let native_producers = native_producers(document);
    let mut native = BTreeMap::new();
    let mut producer_uses = BTreeSet::new();
    for site in &document.occurrences {
        cancellation.check()?;
        if !owned.contains(&site.provenance) {
            continue;
        }
        let producer = producers[&site.provenance];
        let [full] = producer.evidence_sources.as_slice() else {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        };
        let restored = native_parent(producer, &native_producers)?;
        if !producer_uses.insert(producer.id)
            || site.role != role
            || site.syntax_kind != syntax
            || site.evidence.source.as_ref() != Some(&site.source)
            || site.source.repository() != full.repository()
            || site.source.generation() != full.generation()
            || site.source.content_hash() != full.content_hash()
            || site.source.span().file() != full.span().file()
            || site.source.span().start_byte() <= full.span().start_byte()
            || site.source.span().end_byte() != full.span().end_byte()
            || !matches!(site.target,OccurrenceTarget::Resolved{symbol} if producer.derivation_parents.contains(&FactRef::Entity(symbol)))
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        native.insert(site.id, (restored, site));
    }
    if producer_uses != owned {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    let mut edges = BTreeMap::new();
    let mut touched = BTreeSet::new();
    for edge in &document.relations {
        cancellation.check()?;
        let references = matches!(edge.subject,RelationEndpoint::Occurrence(id) if native.contains_key(&id))
            || matches!(edge.object,RelationEndpoint::Occurrence(id) if native.contains_key(&id));
        if !references {
            if owned.contains(&edge.provenance) {
                return Err(ResolutionError::UnsupportedIdentityRemap);
            }
            continue;
        }
        let RelationEndpoint::Occurrence(id) = edge.subject else {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        };
        let Some((_, reference)) = native.get(&id) else {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        };
        let OccurrenceTarget::Resolved { symbol } = reference.target else {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        };
        if edge.provenance != reference.provenance
            || edge.predicate != predicate
            || edge.object != RelationEndpoint::Entity(symbol)
            || edge.confidence != reference.confidence
            || edge.evidence_kind != EvidenceKind::Derived
            || edge.evidence.source.as_ref() != Some(&reference.source)
            || edge.repository != document.repository
            || edge.generation != document.generation
            || edge
                .evidence
                .derivation
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                != BTreeSet::from([FactRef::Entity(symbol), FactRef::Fact(reference.id)])
            || !touched.insert(id)
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        edges.insert(edge.id, edge.id);
    }
    if touched.len() != native.len() {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    let replacements = native
        .into_iter()
        .map(|(id, (producer, _))| (id, producer))
        .collect::<BTreeMap<_, _>>();
    document
        .relations
        .retain(|edge| !edges.contains_key(&edge.id));
    ensure_relation_remap_is_safe(document, &edges)?;
    let mut remap = BTreeMap::new();
    for reference in &mut document.occurrences {
        cancellation.check()?;
        let Some(producer) = replacements.get(&reference.id) else {
            continue;
        };
        let previous = reference.id;
        // Admission required the original unresolved hash to equal this native
        // lexeme hash, and replacement preserves it. No target name or packet
        // is needed to restore the exact original target or derived FactId.
        reference.target = OccurrenceTarget::Unresolved {
            text_hash: reference.syntactic_text_hash,
        };
        reference.provenance = *producer;
        reference.id =
            derive_occurrence_record_id(reference).map_err(ResolutionError::FactIdentity)?;
        remap.insert(previous, reference.id);
    }
    if document
        .files
        .iter()
        .map(|r| r.provenance)
        .chain(document.entities.iter().map(|r| r.provenance))
        .chain(document.occurrences.iter().map(|r| r.provenance))
        .chain(document.relations.iter().map(|r| r.provenance))
        .chain(document.source_mappings.iter().map(|r| r.provenance))
        .chain(document.coverage_records.iter().map(|r| r.provenance))
        .chain(document.skipped_regions.iter().map(|r| r.provenance))
        .chain(document.diagnostics.iter().map(|r| r.provenance))
        .chain(document.extensions.iter().map(|r| r.provenance))
        .any(|id| owned.contains(&id))
    {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    document.provenance.retain(|p| !owned.contains(&p.id));
    ensure_relation_remap_is_safe(document, &remap)?;
    let removed = owned
        .into_iter()
        .map(|id| (id, id))
        .collect::<BTreeMap<_, _>>();
    ensure_relation_remap_is_safe(document, &removed)?;
    Ok(())
}

fn native_producers(document: &NormalizedIrDocument) -> BTreeSet<FactId> {
    document
        .provenance
        .iter()
        .filter(|p| {
            matches!(
                p.producer_kind,
                ProducerKind::Parser | ProducerKind::Derivation
            ) && p.language == "typescript"
                && p.repository == document.repository
                && p.generation == document.generation
        })
        .map(|p| p.id)
        .collect()
}
fn native_parent(
    producer: &ProvenanceRecord,
    native: &BTreeSet<FactId>,
) -> Result<FactId, ResolutionError> {
    let mut candidates = producer
        .derivation_parents
        .iter()
        .filter_map(|parent| match parent {
            FactRef::Fact(id) if native.contains(id) => Some(*id),
            _ => None,
        });
    let native = candidates
        .next()
        .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
    if candidates.next().is_some() {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    Ok(native)
}

pub(super) fn apply(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    preparation: (
        &mut ResolutionWorkBudget,
        &mut crate::typescript::Preparation,
    ),
    limits: &IrLimits,
    bounded: bool,
    cancellation: &Cancellation,
) -> Result<(Vec<ResolutionDecision>, usize), ResolutionError> {
    let (work, preparation) = preparation;
    let required = crate::typescript::property::required_work(document, &preparation.extensions)?;
    if required == 0 {
        return Ok((Vec::new(), 0));
    }
    if let Err(error) = work.consume_many(required) {
        return if bounded {
            Ok((Vec::new(), required))
        } else {
            Err(error)
        };
    }
    let (proofs, pending) =
        crate::typescript::property::select(document, preparation, work, bounded, cancellation)?;
    Ok((
        apply_selected(
            document,
            producer,
            context,
            preparation,
            proofs,
            limits,
            cancellation,
        )?,
        pending,
    ))
}

pub(super) fn apply_selected(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    preparation: &mut crate::typescript::Preparation,
    proofs: Vec<crate::typescript::property::Proof>,
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<Vec<ResolutionDecision>, ResolutionError> {
    let mut usage =
        rootlight_ir::IrDocumentUsage::measure(document, limits).map_err(usage_error)?;
    let native = native_producers(document);
    let mut remap = BTreeMap::new();
    let mut decisions = Vec::new();
    for proof in proofs {
        cancellation.check()?;
        let full = proof
            .envelope
            .evidence
            .source
            .clone()
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        let mut parents = proof.envelope.evidence.derivation.clone();
        parents.extend([
            FactRef::Fact(proof.envelope.id),
            FactRef::Fact(proof.target_definition.id),
        ]);
        parents.sort_unstable();
        parents.dedup();
        let mut sources = vec![
            full.clone(),
            proof.reference.source.clone(),
            proof.certificate.declaration.clone(),
            proof.certificate.declaration_name.clone(),
        ];
        for profile in &proof.certificate.profiles {
            sources.extend(profile.configuration_sources.iter().cloned());
        }
        sources.sort_unstable();
        sources.dedup();
        let bytes = serde_json::to_vec(&(RULE, &proof.certificate))
            .map_err(|_| ResolutionError::CountOverflow)?;
        let mut provenance = ProvenanceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: document.repository,
            generation: document.generation,
            producer_kind: ProducerKind::Rule,
            producer: producer.clone(),
            binary_digest: context.binary_digest(),
            frontend_version: Some(RESOLVER_PROVIDER_VERSION.to_owned()),
            language: "typescript".to_owned(),
            tier: lower_tier(proof.target.tier, proof.compiler.tier),
            build_context: BuildContextIdentity::new(content_hash(&bytes)),
            input_sources: sources,
            evidence_sources: vec![full],
            derivation_parents: parents,
            rule: Some(RULE.to_owned()),
        };
        provenance.id =
            derive_provenance_record_id(&provenance).map_err(ResolutionError::FactIdentity)?;
        if native_parent(&provenance, &native)? != proof.certificate.native_provenance {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        // Binding authority changes, while native source confidence and geometry
        // remain reversible even if the compiler certificate is later removed.
        let confidence = proof.reference.confidence;
        let mut reference = proof.reference.clone();
        reference.target = OccurrenceTarget::Resolved {
            symbol: proof.target.id,
        };
        reference.provenance = provenance.id;
        reference.id =
            derive_occurrence_record_id(&reference).map_err(ResolutionError::FactIdentity)?;
        let mut edge = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository: document.repository,
            generation: document.generation,
            subject: RelationEndpoint::Occurrence(reference.id),
            predicate: RelationPredicate::RefersTo,
            object: RelationEndpoint::Entity(proof.target.id),
            confidence,
            evidence_kind: EvidenceKind::Derived,
            provenance: provenance.id,
            evidence: FactEvidence {
                source: Some(reference.source.clone()),
                derivation: vec![
                    FactRef::Entity(proof.target.id),
                    FactRef::Fact(reference.id),
                ],
            },
        };
        edge.evidence.derivation.sort_unstable();
        edge.id = derive_relation_record_id(&edge).map_err(ResolutionError::FactIdentity)?;
        let mut plan = NormalizedIrDocument::empty(document.repository, document.generation);
        plan.version = document.version;
        plan.provenance.push(provenance);
        plan.relations.push(edge);
        let next = match rootlight_ir::IrDocumentUsage::measure(&plan, limits)
            .and_then(|p| usage.clone().checked_add(p, limits))
        {
            Ok(next) => next,
            Err(rootlight_ir::IrDocumentUsageError::Validation(_)) => continue,
            Err(error) => return Err(usage_error(error)),
        };
        document
            .provenance
            .try_reserve(1)
            .map_err(|_| ResolutionError::CountOverflow)?;
        document
            .relations
            .try_reserve(1)
            .map_err(|_| ResolutionError::CountOverflow)?;
        preparation
            .occurrences
            .as_mut()
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?
            .replace_member_reference(
                &mut document.occurrences,
                &proof.reference,
                reference.clone(),
            )?;
        remap.insert(proof.reference.id, reference.id);
        document.provenance.extend(plan.provenance);
        document.relations.extend(plan.relations);
        usage = next;
        decisions.push(ResolutionDecision {
            occurrence: reference.id,
            outcome: ResolutionOutcome::Resolved {
                symbol: proof.target.id,
                confidence,
            },
            explanation: crate::ResolutionExplanation {
                rule: ResolutionRule::TypeScriptCompilerProperty,
                provider_name: RESOLVER_PROVIDER_NAME,
                provider_version: RESOLVER_PROVIDER_VERSION,
                candidates: vec![crate::CandidateExplanation {
                    symbol: proof.target.id,
                    score: confidence,
                    positive_signals: vec![crate::ResolutionSignal::TypeScriptCompilerProperty],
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
        });
    }
    ensure_relation_remap_is_safe(document, &remap)?;
    Ok(decisions)
}
pub(super) fn usage_error(error: rootlight_ir::IrDocumentUsageError) -> ResolutionError {
    match error {
        rootlight_ir::IrDocumentUsageError::Validation(error) => {
            ResolutionError::InvalidDocument(error)
        }
        _ => ResolutionError::CountOverflow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_ids::{FileId, GenerationId, RepositoryId};

    #[test]
    fn removed_property_packets_and_target_restore_the_entire_native_record() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let source = |start, end| {
            SourceRef::new(
                repository,
                generation,
                SourceSpan::new(FileId::from_bytes([3; 20]), start, end).unwrap(),
                content_hash(b"factory.build"),
                None,
            )
        };
        let producer =
            ProducerIdentity::new("native-test", "1", content_hash(b"native-config")).unwrap();
        let mut native = ProvenanceRecord {
            id: FactId::from_bytes([0; 20]),
            repository,
            generation,
            producer_kind: ProducerKind::Derivation,
            producer: producer.clone(),
            binary_digest: content_hash(b"native-binary"),
            frontend_version: Some("1".to_owned()),
            language: "typescript".to_owned(),
            tier: AnalysisTier::TierB,
            build_context: BuildContextIdentity::new(content_hash(b"native-context")),
            input_sources: vec![source(0, 13)],
            evidence_sources: Vec::new(),
            derivation_parents: Vec::new(),
            rule: Some("native-test".to_owned()),
        };
        native.id = derive_provenance_record_id(&native).unwrap();
        let original_hash = content_hash(b"build");
        let mut original = OccurrenceRecord {
            id: FactId::from_bytes([0; 20]),
            repository,
            generation,
            file: FileId::from_bytes([3; 20]),
            source: source(8, 13),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved {
                text_hash: original_hash,
            },
            syntactic_text_hash: original_hash,
            syntax_kind: REFERENCE.to_owned(),
            provenance: native.id,
            confidence: Confidence::new(550).unwrap(),
            evidence: FactEvidence {
                source: Some(source(8, 13)),
                derivation: Vec::new(),
            },
        };
        original.id = derive_occurrence_record_id(&original).unwrap();
        let missing_target = SymbolId::from_bytes([4; 20]);
        let mut rule = native.clone();
        rule.producer_kind = ProducerKind::Rule;
        rule.rule = Some(RULE.to_owned());
        rule.evidence_sources = vec![source(0, 13)];
        rule.derivation_parents = vec![
            FactRef::Fact(native.id),
            FactRef::Entity(missing_target),
            FactRef::Fact(FactId::from_bytes([5; 20])),
            FactRef::Fact(FactId::from_bytes([6; 20])),
        ];
        rule.derivation_parents.sort_unstable();
        rule.id = derive_provenance_record_id(&rule).unwrap();
        let mut resolved = original.clone();
        resolved.target = OccurrenceTarget::Resolved {
            symbol: missing_target,
        };
        resolved.provenance = rule.id;
        resolved.id = derive_occurrence_record_id(&resolved).unwrap();
        let mut edge = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository,
            generation,
            subject: RelationEndpoint::Occurrence(resolved.id),
            predicate: RelationPredicate::RefersTo,
            object: RelationEndpoint::Entity(missing_target),
            confidence: resolved.confidence,
            evidence_kind: EvidenceKind::Derived,
            provenance: rule.id,
            evidence: FactEvidence {
                source: Some(resolved.source.clone()),
                derivation: vec![FactRef::Entity(missing_target), FactRef::Fact(resolved.id)],
            },
        };
        edge.evidence.derivation.sort_unstable();
        edge.id = derive_relation_record_id(&edge).unwrap();
        // Only the stage's dangling output remains after external target/capture
        // removal. No declaration name, certificate or packet can supply the hash.
        let mut document = NormalizedIrDocument::empty(repository, generation);
        document.provenance = vec![native.clone(), rule];
        document.occurrences = vec![resolved];
        document.relations = vec![edge];
        invalidate(&mut document, &Cancellation::new()).unwrap();
        assert_eq!(document.occurrences, vec![original]);
        assert_eq!(document.provenance, vec![native]);
        assert!(document.relations.is_empty());
        assert!(document.entities.is_empty() && document.extensions.is_empty());
    }
}
