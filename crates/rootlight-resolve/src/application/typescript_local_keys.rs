//! Local-key bindings own one existing Reference and its RefersTo edge.
//! Retraction restores ordinary Parser evidence and the exact opaque-key gap
//! before bounded work, allowing normal lexical policy to run again.

use super::*;
use crate::typescript::local_keys::RULE;

pub(super) fn invalidate(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    let owned = document
        .provenance
        .iter()
        .filter(|record| record.rule.as_deref() == Some(RULE))
        .map(|record| record.id)
        .collect::<BTreeSet<_>>();
    if owned.is_empty() {
        return Ok(());
    }
    let records = document
        .provenance
        .iter()
        .map(|record| (record.id, record))
        .collect::<BTreeMap<_, _>>();
    let entities = document
        .entities
        .iter()
        .map(|entity| (entity.id, entity))
        .collect::<BTreeMap<_, _>>();
    let mut native = BTreeMap::new();
    for reference in &document.occurrences {
        cancellation.check()?;
        if !owned.contains(&reference.provenance) {
            continue;
        }
        let rule = records[&reference.provenance];
        let [full] = rule.evidence_sources.as_slice() else {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        };
        let mut fields = rule
            .derivation_parents
            .iter()
            .filter_map(|parent| match parent {
                FactRef::Entity(symbol) => entities.get(symbol).copied(),
                _ => None,
            })
            .filter(|entity| {
                entity.kind == EntityKind::Field
                    && entity.evidence.source.as_ref() == Some(full)
                    && entity.flags == [EntityFlag::Synthetic]
                    && entity.canonical_name == "<computed-property>"
            });
        let field = fields
            .next()
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        if fields.next().is_some()
            || reference.role != OccurrenceRole::Reference
            || reference.syntax_kind != "typescript.identifier.reference"
            || !matches!(reference.target,OccurrenceTarget::Resolved{symbol} if rule.derivation_parents.contains(&FactRef::Entity(symbol)))
            || reference.evidence.source.as_ref() != Some(&reference.source)
            || reference.source.repository() != full.repository()
            || reference.source.generation() != full.generation()
            || reference.source.content_hash() != full.content_hash()
            || reference.source.span().file() != full.span().file()
            || reference.source.span().start_byte() <= full.span().start_byte()
            || reference.source.span().end_byte() >= full.span().end_byte()
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        let OccurrenceTarget::Resolved { symbol: target } = reference.target else {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        };
        native.insert(
            reference.id,
            (
                field.provenance,
                target,
                reference.source.clone(),
                reference.provenance,
            ),
        );
    }
    if native.len() != owned.len() {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    let mut owned_edges = BTreeMap::new();
    let mut edge_sources = BTreeSet::new();
    for edge in &document.relations {
        cancellation.check()?;
        let touches = matches!(edge.subject,RelationEndpoint::Occurrence(id) if native.contains_key(&id))
            || matches!(edge.object,RelationEndpoint::Occurrence(id) if native.contains_key(&id));
        if !touches {
            continue;
        }
        if !owned.contains(&edge.provenance)
            || edge.predicate != RelationPredicate::RefersTo
            || !matches!(edge.subject,RelationEndpoint::Occurrence(id) if native.contains_key(&id))
            || !edge_sources.insert(edge.subject)
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        let RelationEndpoint::Occurrence(reference) = edge.subject else {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        };
        let (_, target, source, producer) = &native[&reference];
        let expected = BTreeSet::from([FactRef::Entity(*target), FactRef::Fact(reference)]);
        if edge.object != RelationEndpoint::Entity(*target)
            || edge.provenance != *producer
            || edge.evidence.source.as_ref() != Some(source)
            || edge.evidence_kind != EvidenceKind::Derived
            || edge.confidence.get() != 900
            || edge.repository != document.repository
            || edge.generation != document.generation
            || edge
                .evidence
                .derivation
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                != expected
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        owned_edges.insert(edge.id, edge.id);
    }
    if edge_sources.len() != native.len() {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    document
        .relations
        .retain(|edge| !owned_edges.contains_key(&edge.id));
    ensure_relation_remap_is_safe(document, &owned_edges)?;
    let mut remap = BTreeMap::new();
    for reference in &mut document.occurrences {
        cancellation.check()?;
        let Some((parser, _, _, _)) = native.get(&reference.id) else {
            continue;
        };
        let old = reference.id;
        reference.target = OccurrenceTarget::Unresolved {
            text_hash: reference.syntactic_text_hash,
        };
        reference.provenance = *parser;
        reference.confidence = Confidence::new(900).expect("native syntax confidence is valid");
        reference.id =
            derive_occurrence_record_id(reference).map_err(ResolutionError::FactIdentity)?;
        remap.insert(old, reference.id);
    }
    ensure_relation_remap_is_safe(document, &remap)?;
    super::typescript_library_keys::invalidate_rule(document, RULE, cancellation)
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
) -> Result<Vec<ResolutionDecision>, ResolutionError> {
    let (work, preparation) = preparation;
    let required = crate::typescript::local_keys::required_work(document, &preparation.extensions)?;
    if required == 0 {
        return Ok(Vec::new());
    }
    if let Err(error) = work.consume_many(required) {
        return if bounded { Ok(Vec::new()) } else { Err(error) };
    }
    let proofs = crate::typescript::local_keys::select(document, preparation, cancellation)?;
    apply_selected(
        document,
        producer,
        context,
        preparation,
        proofs,
        limits,
        cancellation,
    )
}

pub(super) fn apply_selected(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    preparation: &mut crate::typescript::Preparation,
    proofs: Vec<crate::typescript::local_keys::Proof>,
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<Vec<ResolutionDecision>, ResolutionError> {
    let mut usage =
        rootlight_ir::IrDocumentUsage::measure(document, limits).map_err(usage_error)?;
    let mut closed = BTreeMap::new();
    let mut decisions = Vec::new();
    let mut remap = BTreeMap::new();
    for proof in proofs {
        cancellation.check()?;
        let full = proof
            .envelope
            .evidence
            .source
            .clone()
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        let mut parents = proof.envelope.evidence.derivation.clone();
        parents.extend(proof.native_parents);
        parents.push(FactRef::Fact(proof.envelope.id));
        parents.sort_unstable();
        parents.dedup();
        let mut sources = vec![
            full.clone(),
            proof.reference.source.clone(),
            proof.certificate.declaration.clone(),
            proof.certificate.declaration_name.clone(),
            proof.certificate.initializer.clone(),
            proof.certificate.callee.clone(),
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
            tier: lower_tier(proof.field.tier, proof.compiler.tier),
            build_context: BuildContextIdentity::new(content_hash(&bytes)),
            input_sources: sources,
            evidence_sources: vec![full.clone()],
            derivation_parents: parents,
            rule: Some(RULE.to_owned()),
        };
        provenance.id =
            derive_provenance_record_id(&provenance).map_err(ResolutionError::FactIdentity)?;
        let confidence = Confidence::new(900).expect("compiler key confidence is valid");
        let mut reference = proof.reference.clone();
        reference.target = OccurrenceTarget::Resolved {
            symbol: proof.target.id,
        };
        reference.provenance = provenance.id;
        reference.confidence = confidence;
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
            .and_then(|plan| usage.clone().checked_add(plan, limits))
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
            .replace_local_reference(
                &mut document.occurrences,
                &proof.reference,
                reference.clone(),
            )?;
        remap.insert(proof.reference.id, reference.id);
        document.provenance.extend(plan.provenance);
        document.relations.extend(plan.relations);
        usage = next;
        closed.insert(full, proof.field.provenance);
        decisions.push(ResolutionDecision {
            occurrence: reference.id,
            outcome: ResolutionOutcome::Resolved {
                symbol: proof.target.id,
                confidence,
            },
            explanation: crate::ResolutionExplanation {
                rule: ResolutionRule::TypeScriptCompilerLocalKey,
                provider_name: RESOLVER_PROVIDER_NAME,
                provider_version: RESOLVER_PROVIDER_VERSION,
                candidates: vec![crate::CandidateExplanation {
                    symbol: proof.target.id,
                    score: confidence,
                    positive_signals: vec![crate::ResolutionSignal::TypeScriptCompilerLocalKey],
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
    let removed = document
        .skipped_regions
        .iter()
        .filter(|gap| {
            gap.domain == rootlight_ir::FactDomain::Relations
                && gap.detail == crate::typescript::KEY_GAP
                && gap.reason == rootlight_ir::SkippedRegionReason::UnsupportedConstruct
                && gap.evidence.source.as_ref() == Some(&gap.source)
                && closed.get(&gap.source) == Some(&gap.provenance)
        })
        .map(|gap| (gap.id, gap.id))
        .collect::<BTreeMap<_, _>>();
    ensure_relation_remap_is_safe(document, &removed)?;
    document
        .skipped_regions
        .retain(|gap| !removed.contains_key(&gap.id));
    Ok(decisions)
}

fn usage_error(error: rootlight_ir::IrDocumentUsageError) -> ResolutionError {
    match error {
        rootlight_ir::IrDocumentUsageError::Validation(error) => {
            ResolutionError::InvalidDocument(error)
        }
        _ => ResolutionError::CountOverflow,
    }
}
