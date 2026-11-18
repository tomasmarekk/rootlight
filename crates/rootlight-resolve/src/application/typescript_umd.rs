//! Applies an authenticated compiler type binding to the existing native TypeUse.

use super::*;
use crate::typescript::umd::{RULE, USE};

pub(super) fn invalidate(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    typescript_property::invalidate_member(
        document,
        cancellation,
        RULE,
        OccurrenceRole::TypeUse,
        USE,
        RelationPredicate::UsesType,
    )
}

pub(super) fn apply(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    preparation: (&mut ResolutionWorkBudget, &crate::typescript::Preparation),
    limits: &IrLimits,
    bounded: bool,
    cancellation: &Cancellation,
) -> Result<(Vec<ResolutionDecision>, usize), ResolutionError> {
    let (work, preparation) = preparation;
    let (proofs, pending) =
        crate::typescript::select_umd(document, preparation, work, bounded, cancellation)?;
    if proofs.is_empty() {
        return Ok((Vec::new(), pending));
    }
    let mut usage = rootlight_ir::IrDocumentUsage::measure(document, limits)
        .map_err(typescript_property::usage_error)?;
    let mut replaced = BTreeMap::new();
    let mut decisions = Vec::new();
    for proof in proofs {
        cancellation.check()?;
        if document.occurrences.get(proof.ordinal) != Some(&proof.occurrence) {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        let mut parents = proof.parents;
        parents.extend([
            FactRef::Fact(proof.occurrence.provenance),
            FactRef::Fact(proof.target_definition.id),
            FactRef::Entity(proof.target.id),
        ]);
        parents.sort_unstable();
        parents.dedup();
        let mut sources = proof.sources;
        sources.extend([
            proof.full.clone(),
            proof.occurrence.source.clone(),
            proof.target_definition.source.clone(),
        ]);
        sources.sort_unstable();
        sources.dedup();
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
            build_context: proof.compiler.build_context,
            input_sources: sources,
            evidence_sources: vec![proof.full],
            derivation_parents: parents,
            rule: Some(RULE.to_owned()),
        };
        provenance.id =
            derive_provenance_record_id(&provenance).map_err(ResolutionError::FactIdentity)?;
        let previous = proof.occurrence.id;
        let mut occurrence = proof.occurrence;
        let confidence = occurrence.confidence;
        occurrence.target = OccurrenceTarget::Resolved {
            symbol: proof.target.id,
        };
        occurrence.provenance = provenance.id;
        occurrence.id =
            derive_occurrence_record_id(&occurrence).map_err(ResolutionError::FactIdentity)?;
        let mut derivation = vec![
            FactRef::Entity(proof.target.id),
            FactRef::Fact(occurrence.id),
        ];
        derivation.sort_unstable();
        let mut edge = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository: document.repository,
            generation: document.generation,
            subject: RelationEndpoint::Occurrence(occurrence.id),
            predicate: RelationPredicate::UsesType,
            object: RelationEndpoint::Entity(proof.target.id),
            confidence,
            evidence_kind: EvidenceKind::Derived,
            provenance: provenance.id,
            evidence: FactEvidence {
                source: Some(occurrence.source.clone()),
                derivation,
            },
        };
        edge.id = derive_relation_record_id(&edge).map_err(ResolutionError::FactIdentity)?;
        let mut addition = NormalizedIrDocument::empty(document.repository, document.generation);
        addition.version = document.version;
        addition.provenance.push(provenance);
        addition.relations.push(edge);
        let next = match rootlight_ir::IrDocumentUsage::measure(&addition, limits)
            .and_then(|selected| usage.clone().checked_add(selected, limits))
        {
            Ok(next) => next,
            Err(rootlight_ir::IrDocumentUsageError::Validation(_)) => continue,
            Err(error) => return Err(typescript_property::usage_error(error)),
        };
        document
            .provenance
            .try_reserve(1)
            .map_err(|_| ResolutionError::CountOverflow)?;
        document
            .relations
            .try_reserve(1)
            .map_err(|_| ResolutionError::CountOverflow)?;
        replaced.insert(previous, occurrence.id);
        decisions.push(ResolutionDecision {
            occurrence: occurrence.id,
            outcome: ResolutionOutcome::Resolved {
                symbol: proof.target.id,
                confidence,
            },
            explanation: crate::ResolutionExplanation {
                rule: ResolutionRule::TypeScriptCompilerUmdType,
                provider_name: RESOLVER_PROVIDER_NAME,
                provider_version: RESOLVER_PROVIDER_VERSION,
                candidates: vec![crate::CandidateExplanation {
                    symbol: proof.target.id,
                    score: confidence,
                    positive_signals: vec![crate::ResolutionSignal::TypeScriptCompilerUmdType],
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
        document.occurrences[proof.ordinal] = occurrence;
        document.provenance.extend(addition.provenance);
        document.relations.extend(addition.relations);
        usage = next;
    }
    ensure_relation_remap_is_safe(document, &replaced)?;
    Ok((decisions, pending))
}
