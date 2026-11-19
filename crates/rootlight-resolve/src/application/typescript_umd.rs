//! Applies authenticated UMD type and constructor-alias name bindings.
//! The separate constructor CallSite and its uncertainty remain source-owned.

use super::*;
use crate::typescript::{umd, umd_constructor_alias};

/// Couples a selected occurrence family to its reversible Rule and relation.
/// Private fields restrict application to the two source-owned authorities below.
#[derive(Clone, Copy)]
pub(super) struct BindingAuthority {
    rule: &'static str,
    role: OccurrenceRole,
    syntax: &'static str,
    predicate: RelationPredicate,
    explanation: ResolutionRule,
    signal: crate::ResolutionSignal,
}

/// Authenticates the existing UMD-qualified native TypeUse.
pub(super) const TYPE_MEMBER: BindingAuthority = BindingAuthority {
    rule: umd::RULE,
    role: OccurrenceRole::TypeUse,
    syntax: umd::USE,
    predicate: RelationPredicate::UsesType,
    explanation: ResolutionRule::TypeScriptCompilerUmdType,
    signal: crate::ResolutionSignal::TypeScriptCompilerUmdType,
};

/// Authenticates only the separate lexical Reference at a direct construction.
pub(super) const CONSTRUCTOR_ALIAS: BindingAuthority = BindingAuthority {
    rule: umd_constructor_alias::RULE,
    role: OccurrenceRole::Reference,
    syntax: umd_constructor_alias::USE,
    predicate: RelationPredicate::RefersTo,
    explanation: ResolutionRule::TypeScriptCompilerUmdConstructorAlias,
    signal: crate::ResolutionSignal::TypeScriptCompilerUmdConstructorAlias,
};

pub(super) fn invalidate(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    for authority in [TYPE_MEMBER, CONSTRUCTOR_ALIAS] {
        typescript_property::invalidate_member(
            document,
            cancellation,
            authority.rule,
            authority.role,
            authority.syntax,
            authority.predicate,
        )?;
    }
    Ok(())
}

pub(super) fn apply_selected(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    proofs: Vec<umd::Proof>,
    authority: BindingAuthority,
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<Vec<ResolutionDecision>, ResolutionError> {
    if proofs.is_empty() {
        return Ok(Vec::new());
    }
    let mut usage = rootlight_ir::IrDocumentUsage::measure(document, limits)
        .map_err(typescript_property::usage_error)?;
    let mut replaced = BTreeMap::new();
    let mut decisions = Vec::new();
    for proof in proofs {
        cancellation.check()?;
        if proof.occurrence.role != authority.role
            || proof.occurrence.syntax_kind != authority.syntax
            || document.occurrences.get(proof.ordinal) != Some(&proof.occurrence)
        {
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
            rule: Some(authority.rule.to_owned()),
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
            predicate: authority.predicate,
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
                rule: authority.explanation,
                provider_name: RESOLVER_PROVIDER_NAME,
                provider_version: RESOLVER_PROVIDER_VERSION,
                candidates: vec![crate::CandidateExplanation {
                    symbol: proof.target.id,
                    score: confidence,
                    positive_signals: vec![authority.signal],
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
    Ok(decisions)
}
