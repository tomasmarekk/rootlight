//! Publishes source-less declaration endpoints after generic candidate lookup.

use super::*;
use crate::typescript::aliased_imports::{PackageRelations, SharedRelationWatches};
use crate::typescript::package_globals::{
    DECLARATION_RULE, Declaration, REFERENCE, RULE, Selection,
};
use crate::typescript::{CaptureCensus, EntitySlots};

const CAPTURE_RULE: &str = "typescript-compiler-package-global-capture-v1.host-selected-programs";

#[derive(Default)]
pub(super) struct CommittedGraph {
    pub(super) usage: Option<IrDocumentUsage>,
    pub(super) alias_relations: Option<PackageRelations>,
    pub(super) direct_relations: Option<PackageRelations>,
    pub(super) direct_parents: Option<typescript_aliased_imports::DirectParentCustody>,
    pub(super) capture_chunks: Option<CaptureCensus>,
    pub(super) entity_slots: Option<EntitySlots>,
    pub(super) alias_parents: typescript_aliased_imports::ParentCustody,
}

pub(super) fn reserved(selection: &Selection) -> BTreeSet<FactId> {
    selection
        .proofs
        .iter()
        .flat_map(|proof| [proof.reference.id, proof.call])
        .collect()
}

pub(super) fn invalidate(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    typescript_property::invalidate_member(
        document,
        cancellation,
        RULE,
        OccurrenceRole::Reference,
        REFERENCE,
        RelationPredicate::RefersTo,
    )?;
    let producers: BTreeSet<_> = document
        .provenance
        .iter()
        .filter(|row| {
            row.producer_kind == ProducerKind::Rule && row.rule.as_deref() == Some(DECLARATION_RULE)
        })
        .map(|row| row.id)
        .collect();
    let captures: BTreeSet<_> = document
        .provenance
        .iter()
        .filter(|row| {
            row.producer_kind == ProducerKind::Rule && row.rule.as_deref() == Some(CAPTURE_RULE)
        })
        .map(|row| row.id)
        .collect();
    if producers.is_empty() && captures.is_empty() {
        return Ok(());
    }
    if captures.len() != 1 {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    let mut symbols = BTreeSet::new();
    for entity in &document.entities {
        cancellation.check()?;
        if !producers.contains(&entity.provenance) {
            continue;
        }
        if entity.kind != EntityKind::ExternalSymbol
            || entity.language != "typescript"
            || entity.container.is_some()
            || entity.evidence.source.is_some()
            || entity.evidence.derivation != [FactRef::Fact(entity.provenance)]
            || !entity.flags.contains(&EntityFlag::External)
            || !entity.flags.contains(&EntityFlag::Synthetic)
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        symbols.insert(entity.id);
    }
    let mut claims = BTreeSet::new();
    let mut removed: BTreeMap<_, _> = producers
        .iter()
        .chain(&captures)
        .map(|id| (*id, *id))
        .collect();
    for envelope in &document.extensions {
        cancellation.check()?;
        if !producers.contains(&envelope.provenance) {
            continue;
        }
        let claim = rootlight_ir::decode_symbol_identity_claim_envelope(envelope)
            .map_err(|_| ResolutionError::UnsupportedIdentityRemap)?;
        if !symbols.contains(&claim.symbol) || !claims.insert(claim.symbol) {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        removed.insert(envelope.id, envelope.id);
    }
    if claims != symbols || symbols.is_empty() {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    document
        .entities
        .retain(|entity| !symbols.contains(&entity.id));
    document
        .extensions
        .retain(|envelope| !removed.contains_key(&envelope.id));
    document
        .provenance
        .retain(|record| !producers.contains(&record.id) && !captures.contains(&record.id));
    ensure_relation_remap_is_safe(document, &removed)
}

/// Returns current usage only after a package global commits and its remaps succeed.
pub(super) fn apply_selected(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    selection: Selection,
    limits: &IrLimits,
    (watch_aliases, direct_diagnostics): (Option<&crate::typescript::Preparation>, bool),
    cancellation: &Cancellation,
) -> Result<(Vec<ResolutionDecision>, CommittedGraph), ResolutionError> {
    let Some((tier, build_context, capture_parents)) = selection.compiler else {
        return Ok((Vec::new(), CommittedGraph::default()));
    };
    if selection.proofs.is_empty() {
        return Ok((Vec::new(), CommittedGraph::default()));
    }
    let mut support = NormalizedIrDocument::empty(document.repository, document.generation);
    support.version = document.version;
    let mut capture = ProvenanceRecord {
        id: FactId::from_bytes([0; 20]),
        repository: document.repository,
        generation: document.generation,
        producer_kind: ProducerKind::Rule,
        producer: producer.clone(),
        binary_digest: context.binary_digest(),
        frontend_version: Some(RESOLVER_PROVIDER_VERSION.to_owned()),
        language: "typescript".to_owned(),
        tier,
        build_context,
        input_sources: Vec::new(),
        evidence_sources: Vec::new(),
        derivation_parents: capture_parents,
        rule: Some(CAPTURE_RULE.to_owned()),
    };
    capture.id = derive_provenance_record_id(&capture).map_err(ResolutionError::FactIdentity)?;
    let capture_id = capture.id;
    support.provenance.push(capture);
    let mut usage =
        rootlight_ir::IrDocumentUsage::measure_with_checkpoint(document, limits, || {
            cancellation.check().is_ok()
        })
        .map_err(|error| {
            cancellation.check().err().map_or_else(
                || typescript_property::usage_error(error),
                ResolutionError::from,
            )
        })?;
    usage = match rootlight_ir::IrDocumentUsage::measure(&support, limits)
        .and_then(|selected| usage.checked_add(selected, limits))
    {
        Ok(next) => next,
        Err(rootlight_ir::IrDocumentUsageError::Validation(_)) => {
            return Ok((Vec::new(), CommittedGraph::default()));
        }
        Err(error) => return Err(typescript_property::usage_error(error)),
    };
    let initial_entities = document.entities.len();
    let mut entity_slots = EntitySlots::new(&document.entities, cancellation)?;
    let mut replaced = BTreeMap::new();
    let mut decisions = Vec::new();
    for proof in selection.proofs {
        cancellation.check()?;
        // Replacing a scalar target and fact identities leaves every quota
        // counter unchanged. Candidate targets would change nested usage.
        if !matches!(proof.reference.target, OccurrenceTarget::Unresolved { .. })
            || document.occurrences.get(proof.ordinal) != Some(&proof.reference)
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        let mut addition = NormalizedIrDocument::empty(document.repository, document.generation);
        addition.version = document.version;
        let claim = declaration_claim(document.repository, &proof.declaration);
        let existing = entity_slots.ordinal(claim.symbol);
        if existing.is_some_and(|ordinal| ordinal < initial_entities) {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        if existing.is_none() {
            append_endpoint(
                &mut addition,
                &claim,
                &proof.declaration,
                &proof.reference.source,
                context,
            )?;
        }
        let mut parents = [
            FactRef::Fact(capture_id),
            FactRef::Fact(proof.reference.provenance),
            FactRef::Entity(claim.symbol),
        ];
        parents.sort_unstable();
        let mut sources = vec![proof.reference.source.clone(), proof.full.clone()];
        sources.sort_unstable();
        // Program ordinals are scoped to the exact authenticated capture.
        let mut configured_scope = [0_u8; 34];
        configured_scope[..32].copy_from_slice(build_context.digest().as_bytes());
        configured_scope[32..].copy_from_slice(&proof.applicable_programs.to_le_bytes());
        let mut provenance = ProvenanceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: document.repository,
            generation: document.generation,
            producer_kind: ProducerKind::Rule,
            producer: producer.clone(),
            binary_digest: context.binary_digest(),
            frontend_version: Some(RESOLVER_PROVIDER_VERSION.to_owned()),
            language: "typescript".to_owned(),
            tier,
            build_context: BuildContextIdentity::new(content_hash(&configured_scope)),
            input_sources: sources,
            evidence_sources: vec![proof.full],
            derivation_parents: parents.to_vec(),
            rule: Some(RULE.to_owned()),
        };
        provenance.id =
            derive_provenance_record_id(&provenance).map_err(ResolutionError::FactIdentity)?;
        let mut reference = proof.reference;
        let previous = reference.id;
        reference.target = OccurrenceTarget::Resolved {
            symbol: claim.symbol,
        };
        reference.provenance = provenance.id;
        reference.id =
            derive_occurrence_record_id(&reference).map_err(ResolutionError::FactIdentity)?;
        addition.relations.push(
            pending_relation(
                &reference,
                claim.symbol,
                RelationPredicate::RefersTo,
                reference.confidence,
                ResolutionRule::TypeScriptCompilerPackageGlobal,
            )
            .into_record()?,
        );
        addition.provenance.push(provenance);

        let next = match rootlight_ir::IrDocumentUsage::measure(&addition, limits)
            .and_then(|selected| usage.clone().checked_add(selected, limits))
        {
            Ok(next) => next,
            Err(rootlight_ir::IrDocumentUsageError::Validation(_)) => continue,
            Err(error) => return Err(typescript_property::usage_error(error)),
        };
        if existing.is_none() {
            entity_slots.record(claim.symbol, document.entities.len());
        }
        replaced.insert(previous, reference.id);
        decisions.push(decision(&reference, claim.symbol));
        document.occurrences[proof.ordinal] = reference;
        document.entities.append(&mut addition.entities);
        document.provenance.append(&mut support.provenance);
        document.provenance.append(&mut addition.provenance);
        document.relations.append(&mut addition.relations);
        document.extensions.append(&mut addition.extensions);
        usage = next;
    }
    if replaced.is_empty() {
        return Ok((decisions, CommittedGraph::default()));
    }
    let (mut alias_relations, mut direct_relations) = if let Some(preparation) = watch_aliases {
        let (alias, direct) =
            crate::typescript::prepare_package_alias_census(document, preparation, cancellation)?;
        (Some(alias), direct)
    } else {
        (None, None)
    };
    let mut capture_chunks = watch_aliases
        .map(|_| CaptureCensus::new(&document.extensions).with_provenance(&document.provenance));
    let mut alias_parents = alias_relations.as_ref().map(|_| {
        typescript_aliased_imports::ParentProbe::with_direct(
            direct_relations
                .as_ref()
                .map(PackageRelations::native_producers),
            direct_diagnostics,
        )
    });
    if let (Some(probe), Some(watches), Some(source)) = (
        alias_parents.as_mut(),
        direct_relations.as_ref(),
        watch_aliases.and_then(|preparation| preparation.occurrences.as_ref()),
    ) {
        let sites = watches
            .import_parent_sites()
            .map(|key| source.current_alias_site(key, &document.occurrences))
            .collect::<Option<Vec<_>>>();
        if let Some(sites) = sites {
            probe.prime_direct(&sites, &replaced);
        }
    }
    ensure_nonrelation_remap_with_observers(
        document,
        &replaced,
        |_| {},
        |_| {},
        |ordinal, site| {
            let legacy = alias_relations
                .as_mut()
                .is_some_and(|aliases| aliases.observe_occurrence(ordinal, site));
            let direct = direct_relations
                .as_mut()
                .is_some_and(|watches| watches.observe_occurrence(ordinal, site));
            (legacy, direct)
        },
        alias_parents.as_mut().zip(capture_chunks.as_mut()),
    )?;
    let mut shared = alias_relations
        .as_mut()
        .zip(direct_relations.as_mut())
        .and_then(|(legacy, direct)| SharedRelationWatches::prepare(legacy, direct));
    if shared.is_none() {
        direct_relations = None;
    }
    let relations = remap_relations_and_observe(
        &mut document.relations,
        &replaced,
        |_| {},
        |ordinal, edge| {
            if let (Some(shared), Some(legacy), Some(direct)) =
                (&mut shared, &mut alias_relations, &mut direct_relations)
            {
                shared.observe(ordinal, edge, legacy, direct);
            } else if let Some(legacy) = &mut alias_relations {
                legacy.observe_relation(ordinal, edge);
            }
        },
        |parent| {
            alias_parents.as_mut().map_or_else(
                || replaced.get(&parent).copied(),
                |probe| probe.remap_relation_parent(parent, &replaced),
            )
        },
        cancellation,
    )?;
    ensure_relation_remap_is_safe(document, &relations)?;
    if let (Some(shared), Some(legacy), Some(direct)) =
        (shared, &mut alias_relations, &mut direct_relations)
    {
        shared.restore(legacy, direct);
    }
    if let Some(aliases) = &mut alias_relations {
        aliases.seal(document);
    }
    if let Some(direct) = &mut direct_relations {
        direct.seal(document);
    }
    let (alias_parents, direct_parents) = alias_parents
        .map(|probe| probe.seal_both(document))
        .unwrap_or_default();
    Ok((
        decisions,
        CommittedGraph {
            usage: Some(usage),
            alias_relations,
            direct_relations,
            direct_parents,
            capture_chunks,
            entity_slots: watch_aliases.map(|_| entity_slots.seal(&document.entities)),
            alias_parents,
        },
    ))
}

fn declaration_claim(
    repository: rootlight_ids::RepositoryId,
    declaration: &Declaration,
) -> rootlight_ir::SymbolIdentityClaim {
    let signature = format!(
        "{}\0{}\0{}\0{}",
        declaration.path, declaration.digest, declaration.start, declaration.end
    );
    let mut claim = rootlight_ir::SymbolIdentityClaim {
        symbol: SymbolId::from_bytes([0; 20]),
        repository,
        language: "typescript".to_owned(),
        kind: EntityKind::ExternalSymbol,
        container: None,
        container_identity: Vec::new(),
        declared_identity: declaration.name.clone(),
        signature_discriminator: content_hash(signature.as_bytes()).as_bytes().to_vec(),
        build_context_discriminator: content_hash(DECLARATION_RULE.as_bytes())
            .as_bytes()
            .to_vec(),
    };
    claim.symbol = claim.derived_symbol();
    claim
}

fn append_endpoint(
    addition: &mut NormalizedIrDocument,
    claim: &rootlight_ir::SymbolIdentityClaim,
    declaration: &Declaration,
    anchor: &SourceRef,
    context: ResolverFactContext,
) -> Result<(), ResolutionError> {
    let digest = content_hash(DECLARATION_RULE.as_bytes());
    let mut provenance = ProvenanceRecord {
        id: FactId::from_bytes([0; 20]),
        repository: addition.repository,
        generation: addition.generation,
        producer_kind: ProducerKind::Rule,
        producer: ProducerIdentity::new(RESOLVER_PROVIDER_NAME, RESOLVER_PROVIDER_VERSION, digest)
            .map_err(ResolutionError::InvalidProducer)?,
        binary_digest: context.binary_digest(),
        frontend_version: Some(RESOLVER_PROVIDER_VERSION.to_owned()),
        language: "typescript".to_owned(),
        tier: AnalysisTier::TierB,
        build_context: BuildContextIdentity::new(digest),
        input_sources: vec![anchor.clone()],
        evidence_sources: Vec::new(),
        derivation_parents: vec![FactRef::File(anchor.span().file())],
        rule: Some(DECLARATION_RULE.to_owned()),
    };
    provenance.id =
        derive_provenance_record_id(&provenance).map_err(ResolutionError::FactIdentity)?;
    addition.entities.push(rootlight_ir::EntityRecord {
        id: claim.symbol,
        repository: addition.repository,
        generation: addition.generation,
        kind: claim.kind,
        language: claim.language.clone(),
        tier: provenance.tier,
        canonical_name: declaration.name.clone(),
        display_name: declaration.name.clone(),
        qualified_name: format!("{}::{}", declaration.path, declaration.name),
        container: None,
        visibility: rootlight_ir::EntityVisibility::Public,
        flags: vec![EntityFlag::External, EntityFlag::Synthetic],
        provenance: provenance.id,
        evidence: FactEvidence {
            source: None,
            derivation: vec![FactRef::Fact(provenance.id)],
        },
    });
    addition.extensions.push(
        rootlight_ir::new_symbol_identity_claim_envelope(
            claim,
            addition.generation,
            provenance.id,
            anchor.clone(),
        )
        .map_err(|_| ResolutionError::UnsupportedIdentityRemap)?,
    );
    addition.provenance.push(provenance);
    Ok(())
}

fn decision(reference: &OccurrenceRecord, symbol: SymbolId) -> ResolutionDecision {
    let confidence = reference.confidence;
    ResolutionDecision {
        occurrence: reference.id,
        outcome: ResolutionOutcome::Resolved { symbol, confidence },
        explanation: crate::ResolutionExplanation {
            rule: ResolutionRule::TypeScriptCompilerPackageGlobal,
            provider_name: RESOLVER_PROVIDER_NAME,
            provider_version: RESOLVER_PROVIDER_VERSION,
            candidates: vec![crate::CandidateExplanation {
                symbol,
                score: confidence,
                positive_signals: vec![crate::ResolutionSignal::TypeScriptCompilerPackageGlobal],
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
