//! JSX binding References are owned by the selected-program resolver stage.
//! Retraction restores syntax-only markup before bounded work; admission keeps
//! each Reference, relation and provenance together without runtime call claims.

use super::*;
use crate::typescript::jsx::{GAP, REFERENCE, RULE};

pub(super) fn invalidate(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    let producers = document
        .provenance
        .iter()
        .filter(|p| p.producer_kind == ProducerKind::Rule && p.rule.as_deref() == Some(RULE))
        .map(|p| p.id)
        .collect::<BTreeSet<_>>();
    if producers.is_empty() {
        return Ok(());
    }
    // A removed certificate may leave dangling references only in this stage's
    // owned output. Bound the typed input first, retract those records, then let
    // the caller validate every remaining identity and dependency normally.
    rootlight_ir::IrDocumentUsage::measure_with_checkpoint(document, &IrLimits::default(), || {
        cancellation.check().is_ok()
    })
    .map_err(|error| {
        cancellation
            .check()
            .err()
            .map_or_else(|| usage_error(error), ResolutionError::from)
    })?;
    let mut removed = BTreeMap::new();
    let mut properties = BTreeSet::new();
    for reference in &document.occurrences {
        cancellation.check()?;
        if !producers.contains(&reference.provenance) {
            continue;
        }
        if reference.role != OccurrenceRole::Reference || reference.syntax_kind != REFERENCE {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        let mut definitions = document.occurrences.iter().filter(|d| {
            d.role == OccurrenceRole::Definition
                && d.syntax_kind == "typescript.jsx_name.definition"
                && d.source == reference.source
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
        let element = document
            .entities
            .iter()
            .find(|e| e.id == symbol && e.kind == EntityKind::MarkupElement)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        let source = element
            .evidence
            .source
            .clone()
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        if definition.provenance != element.provenance
            || definition.evidence.source.as_ref() != Some(&source)
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        removed.insert(reference.id, reference.id);
        properties.insert((source, element.provenance));
    }
    let relations = document.relations.iter().filter(|r| producers.contains(&r.provenance)
        && matches!(r.subject, RelationEndpoint::Occurrence(id) if removed.contains_key(&id)))
        .map(|r| (r.id, r.id)).collect::<BTreeMap<_, _>>();
    document
        .relations
        .retain(|r| !relations.contains_key(&r.id));
    document
        .occurrences
        .retain(|o| !removed.contains_key(&o.id));
    document.provenance.retain(|p| !producers.contains(&p.id));
    ensure_nonrelation_remap_is_safe(document, &removed)?;
    ensure_relation_remap_is_safe(document, &relations)?;
    for (source, provenance) in properties {
        cancellation.check()?;
        if document.skipped_regions.iter().any(|g| {
            g.detail == GAP && g.domain == rootlight_ir::FactDomain::Relations && g.source == source
        }) {
            continue;
        }
        let mut gap = rootlight_ir::SkippedRegion {
            id: FactId::from_bytes([0; 20]),
            repository: document.repository,
            generation: document.generation,
            source: source.clone(),
            domain: rootlight_ir::FactDomain::Relations,
            reason: rootlight_ir::SkippedRegionReason::UnsupportedConstruct,
            detail: GAP.to_owned(),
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
    let required = crate::typescript::jsx::required_work(document, &preparation.extensions)?;
    if required == 0 {
        return Ok(Vec::new());
    }
    if let Err(error) = work.consume_many(required) {
        return if bounded { Ok(Vec::new()) } else { Err(error) };
    }
    let proofs = crate::typescript::jsx::select(document, preparation, cancellation)?;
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
    proofs: Vec<crate::typescript::jsx::Proof>,
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<Vec<ResolutionDecision>, ResolutionError> {
    let source_occurrences = preparation
        .occurrences
        .as_mut()
        .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
    source_occurrences.check_frame(&document.occurrences)?;
    let mut usage =
        rootlight_ir::IrDocumentUsage::measure(document, limits).map_err(usage_error)?;
    let mut closed = BTreeSet::new();
    let mut decisions = Vec::new();
    for proof in proofs {
        cancellation.check()?;
        let source = proof
            .envelope
            .evidence
            .source
            .clone()
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        let mut sources = vec![
            source.clone(),
            proof.definition.source.clone(),
            proof.certificate.declaration.clone(),
            proof.certificate.declaration_name.clone(),
        ];
        for profile in &proof.certificate.profiles {
            sources.extend(profile.configuration_sources.iter().cloned());
        }
        sources.sort_unstable();
        sources.dedup();
        let mut parents = proof.envelope.evidence.derivation.clone();
        parents.extend([
            FactRef::Fact(proof.envelope.id),
            FactRef::Fact(proof.definition.id),
            FactRef::Fact(proof.target_definition.id),
        ]);
        parents.sort_unstable();
        parents.dedup();
        let context_bytes = serde_json::to_vec(&(
            RULE,
            proof.certificate.context,
            proof.certificate.bundle,
            proof.certificate.inventory,
            &proof.certificate.profiles,
        ))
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
            tier: lower_tier(proof.element.tier, proof.compiler.tier),
            build_context: BuildContextIdentity::new(content_hash(&context_bytes)),
            input_sources: sources.clone(),
            evidence_sources: sources,
            derivation_parents: parents,
            rule: Some(RULE.to_owned()),
        };
        provenance.id = rootlight_ir::derive_provenance_record_id(&provenance)
            .map_err(ResolutionError::FactIdentity)?;
        let confidence = Confidence::new(900).expect("compiler JSX confidence is valid");
        let tag_source = proof.definition.source.clone();
        let mut reference = OccurrenceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: document.repository,
            generation: document.generation,
            file: source.span().file(),
            source: tag_source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: proof.definition.enclosing,
            target: OccurrenceTarget::Resolved {
                symbol: proof.target.id,
            },
            syntactic_text_hash: content_hash(proof.certificate.name.as_bytes()),
            syntax_kind: REFERENCE.to_owned(),
            provenance: provenance.id,
            confidence,
            evidence: FactEvidence {
                source: Some(tag_source),
                derivation: vec![
                    FactRef::Entity(proof.element.id),
                    FactRef::Fact(proof.envelope.id),
                ],
            },
        };
        reference.evidence.derivation.sort_unstable();
        reference.id =
            derive_occurrence_record_id(&reference).map_err(ResolutionError::FactIdentity)?;
        let relation = pending_relation(
            &reference,
            proof.target.id,
            RelationPredicate::RefersTo,
            confidence,
            ResolutionRule::TypeScriptCompilerJsx,
        )
        .into_record()?;
        let mut plan = NormalizedIrDocument::empty(document.repository, document.generation);
        plan.version = document.version;
        plan.provenance.push(provenance);
        plan.occurrences.push(reference.clone());
        plan.relations.push(relation);
        let Some(next) = admit_output(&usage, &plan, limits)? else {
            continue;
        };
        document
            .provenance
            .try_reserve(1)
            .map_err(|_| ResolutionError::CountOverflow)?;
        document
            .relations
            .try_reserve(1)
            .map_err(|_| ResolutionError::CountOverflow)?;
        document.provenance.extend(plan.provenance);
        let appended = plan
            .occurrences
            .pop()
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        source_occurrences.append_jsx_reference(&mut document.occurrences, appended)?;
        document.relations.extend(plan.relations);
        usage = next;
        closed.insert(source);
        decisions.push(ResolutionDecision {
            occurrence: reference.id,
            outcome: ResolutionOutcome::Resolved {
                symbol: proof.target.id,
                confidence,
            },
            explanation: crate::ResolutionExplanation {
                rule: ResolutionRule::TypeScriptCompilerJsx,
                provider_name: RESOLVER_PROVIDER_NAME,
                provider_version: RESOLVER_PROVIDER_VERSION,
                candidates: vec![crate::CandidateExplanation {
                    symbol: proof.target.id,
                    score: confidence,
                    positive_signals: vec![crate::ResolutionSignal::TypeScriptCompilerJsx],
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
    let removed = document
        .skipped_regions
        .iter()
        .filter(|g| {
            g.detail == GAP
                && g.domain == rootlight_ir::FactDomain::Relations
                && g.reason == rootlight_ir::SkippedRegionReason::UnsupportedConstruct
                && g.evidence.source.as_ref() == Some(&g.source)
                && closed.contains(&g.source)
        })
        .map(|g| (g.id, g.id))
        .collect::<BTreeMap<_, _>>();
    ensure_relation_remap_is_safe(document, &removed)?;
    document
        .skipped_regions
        .retain(|g| !removed.contains_key(&g.id));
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

fn admit_output(
    usage: &rootlight_ir::IrDocumentUsage,
    plan: &NormalizedIrDocument,
    limits: &IrLimits,
) -> Result<Option<rootlight_ir::IrDocumentUsage>, ResolutionError> {
    match rootlight_ir::IrDocumentUsage::measure(plan, limits)
        .and_then(|p| usage.clone().checked_add(p, limits))
    {
        Ok(next) => Ok(Some(next)),
        Err(rootlight_ir::IrDocumentUsageError::Validation(_)) => Ok(None),
        Err(error) => Err(usage_error(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_ids::{FileId, GenerationId, RepositoryId};

    #[test]
    fn compiler_jsx_output_quota_refuses_the_entire_three_record_binding() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(FileId::from_bytes([3; 20]), 1, 5).unwrap(),
            content_hash(b"Card"),
            None,
        );
        let provenance = ProvenanceRecord {
            id: FactId::from_bytes([4; 20]),
            repository,
            generation,
            producer_kind: ProducerKind::Rule,
            producer: ProducerIdentity::new(RESOLVER_PROVIDER_NAME, "1", content_hash(b"config"))
                .unwrap(),
            binary_digest: content_hash(b"binary"),
            frontend_version: Some("1".to_owned()),
            language: "typescript".to_owned(),
            tier: AnalysisTier::TierB,
            build_context: BuildContextIdentity::new(content_hash(b"context")),
            input_sources: vec![source.clone()],
            evidence_sources: vec![source.clone()],
            derivation_parents: Vec::new(),
            rule: Some(RULE.to_owned()),
        };
        let reference = OccurrenceRecord {
            id: FactId::from_bytes([5; 20]),
            repository,
            generation,
            file: source.span().file(),
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Resolved {
                symbol: SymbolId::from_bytes([6; 20]),
            },
            syntactic_text_hash: content_hash(b"Card"),
            syntax_kind: REFERENCE.to_owned(),
            provenance: provenance.id,
            confidence: Confidence::new(900).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        let relation = pending_relation(
            &reference,
            SymbolId::from_bytes([6; 20]),
            RelationPredicate::RefersTo,
            reference.confidence,
            ResolutionRule::TypeScriptCompilerJsx,
        )
        .into_record()
        .unwrap();
        let mut plan = NormalizedIrDocument::empty(repository, generation);
        plan.provenance.push(provenance);
        plan.occurrences.push(reference);
        plan.relations.push(relation);
        let empty = NormalizedIrDocument::empty(repository, generation);
        let usage = rootlight_ir::IrDocumentUsage::measure(&empty, &IrLimits::default()).unwrap();
        assert_eq!(
            admit_output(&usage, &plan, &IrLimits::default())
                .unwrap()
                .unwrap()
                .total_records(),
            3
        );
        for resource in 0..4 {
            let mut limits = IrLimits::default();
            match resource {
                0 => limits.max_occurrences = 0,
                1 => limits.max_relations = 0,
                2 => limits.max_provenance_records = 0,
                _ => limits.max_total_records = 2,
            }
            assert!(admit_output(&usage, &plan, &limits).unwrap().is_none());
            assert_eq!(usage.total_records(), 0);
        }
    }
}
