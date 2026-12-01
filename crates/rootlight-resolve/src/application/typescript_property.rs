//! Compiler property authority resolves native References and member effects.
//! Retraction restores their unresolved native producers before bounded work.

use super::*;
use crate::typescript::property::{
    ASSIGNMENT_WRITE, NativeAssignment, REFERENCE, RULE, paired_member_effects,
    paired_member_operator,
};
use rootlight_ir::CoverageStatus;

const ASSIGNMENT_RULE: &str = "typescript-compiler-property-assignment-v1.host-selected-programs";
const COMPOUND_RULE: &str = "typescript-compiler-property-compound-v1.host-selected-programs";

/// Already materialized member References and their optional assignment plans.
#[derive(Default)]
pub(super) struct AppliedProperties {
    pub(super) decisions: Vec<ResolutionDecision>,
    pub(super) assignments: Vec<SelectedAssignment>,
}

/// A native assignment witnessed by a successfully applied property Reference.
pub(super) struct SelectedAssignment {
    pub(super) witness: NativeAssignment,
    certificate: FactId,
    definition: FactId,
    target: SymbolId,
    tier: AnalysisTier,
    compiler_context: BuildContextIdentity,
}

#[derive(Default)]
pub(super) struct AssignmentWork {
    own_this: AssignmentGroupWork,
    typed_identifier: AssignmentGroupWork,
}

#[derive(Default)]
struct AssignmentGroupWork {
    total: usize,
    plain: usize,
}

#[derive(Debug, PartialEq, Eq)]
enum AssignmentAdmission {
    Skip,
    Plain,
    All,
}

impl AssignmentWork {
    pub(super) fn measure(assignments: &[SelectedAssignment]) -> Result<Self, ResolutionError> {
        let mut work = Self::default();
        for assignment in assignments {
            let witness = &assignment.witness;
            let group = if witness.typed_identifier {
                &mut work.typed_identifier
            } else {
                &mut work.own_this
            };
            group.total = group
                .total
                .checked_add(witness.effect_count())
                .ok_or(ResolutionError::CountOverflow)?;
            if witness.read.is_none() {
                group.plain += 1;
            }
        }
        Ok(work)
    }

    pub(super) fn total(&self) -> Result<usize, ResolutionError> {
        self.own_this
            .total
            .checked_add(self.typed_identifier.total)
            .ok_or(ResolutionError::CountOverflow)
    }

    fn reserve(
        &self,
        work: &mut ResolutionWorkBudget,
    ) -> (AssignmentAdmission, AssignmentAdmission) {
        // Reserve lexical-this effects first so new typed effects cannot
        // displace a previously affordable plain assignment or complete pair.
        let own_this = self.own_this.reserve(work);
        let typed_identifier = self.typed_identifier.reserve(work);
        (own_this, typed_identifier)
    }

    pub(super) fn retain_admitted(
        &self,
        assignments: &mut Vec<SelectedAssignment>,
        work: &mut ResolutionWorkBudget,
    ) {
        let (own_this, typed_identifier) = self.reserve(work);
        assignments.retain(|assignment| {
            let witness = &assignment.witness;
            let admission = if witness.typed_identifier {
                &typed_identifier
            } else {
                &own_this
            };
            *admission == AssignmentAdmission::All
                || (*admission == AssignmentAdmission::Plain && witness.read.is_none())
        });
    }
}

impl AssignmentGroupWork {
    fn reserve(&self, work: &mut ResolutionWorkBudget) -> AssignmentAdmission {
        if work.consume_many(self.total).is_ok() {
            AssignmentAdmission::All
        } else if work.consume_many(self.plain).is_ok() {
            AssignmentAdmission::Plain
        } else {
            AssignmentAdmission::Skip
        }
    }
}

/// Retracts the owned Reference and assignment rules before any new selection.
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
    )?;
    invalidate_member(
        document,
        cancellation,
        ASSIGNMENT_RULE,
        OccurrenceRole::Write,
        ASSIGNMENT_WRITE,
        RelationPredicate::Writes,
    )
}

fn target_symbols<'a>(site: &'a OccurrenceRecord, rule: &str) -> Option<&'a [SymbolId]> {
    match &site.target {
        OccurrenceTarget::Resolved { symbol } => Some(std::slice::from_ref(symbol)),
        OccurrenceTarget::Candidates {
            symbols,
            total_count,
            completeness: CoverageStatus::Complete,
        } if rule == RULE
            && (2..=rootlight_ir::MAX_TYPESCRIPT_MEMBER_DECLARATIONS).contains(&symbols.len())
            && usize::try_from(*total_count).ok() == Some(symbols.len())
            && symbols.windows(2).all(|pair| pair[0] < pair[1]) =>
        {
            Some(symbols)
        }
        _ => None,
    }
}

pub(super) fn invalidate_member(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
    rule: &str,
    role: OccurrenceRole,
    syntax: &str,
    predicate: RelationPredicate,
) -> Result<(), ResolutionError> {
    let assignments = rule == ASSIGNMENT_RULE;
    let package_global = rule == crate::typescript::package_globals::RULE;
    let owned = document
        .provenance
        .iter()
        .filter(|p| {
            p.producer_kind == ProducerKind::Rule
                && (p.rule.as_deref() == Some(rule)
                    || assignments && p.rule.as_deref() == Some(COMPOUND_RULE))
        })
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
    let mut pairs = BTreeMap::<_, Vec<_>>::new();
    for site in &document.occurrences {
        cancellation.check()?;
        if !owned.contains(&site.provenance) {
            continue;
        }
        let producer = producers[&site.provenance];
        let paired = assignments && producer.rule.as_deref() == Some(COMPOUND_RULE);
        let [full] = producer.evidence_sources.as_slice() else {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        };
        let restored = native_parent(producer, &native_producers)?;
        let valid_evidence = if paired || role == OccurrenceRole::Write {
            site.evidence.source.as_ref() == Some(full)
                && site.evidence.derivation.is_empty()
                && site.source.span().end_byte() < full.span().end_byte()
                && assignment_parser(producers[&restored])
        } else {
            site.evidence.source.as_ref() == Some(&site.source)
                && if package_global {
                    site.source.span().start_byte() == full.span().start_byte()
                        && site.source.span().end_byte() < full.span().end_byte()
                        && derive_occurrence_record_id(site).ok() == Some(site.id)
                        && derive_provenance_record_id(producer).ok() == Some(producer.id)
                } else {
                    site.source.span().end_byte() == full.span().end_byte()
                }
        };
        let first = producer_uses.insert(producer.id);
        let valid_role = if paired {
            paired_member_operator(site).is_some()
        } else {
            site.role == role && site.syntax_kind == syntax
        };
        let symbols =
            target_symbols(site, rule).ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        if (!paired && !first)
            || !valid_role
            || !valid_evidence
            || site.source.repository() != full.repository()
            || site.source.generation() != full.generation()
            || site.source.content_hash() != full.content_hash()
            || site.source.span().file() != full.span().file()
            || (!package_global && site.source.span().start_byte() <= full.span().start_byte())
            || symbols
                .iter()
                .any(|id| !producer.derivation_parents.contains(&FactRef::Entity(*id)))
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        if paired {
            let group = pairs.entry(producer.id).or_default();
            if group.len() == 2
                || derive_occurrence_record_id(site).ok() != Some(site.id)
                || derive_provenance_record_id(producer).ok() != Some(producer.id)
            {
                return Err(ResolutionError::UnsupportedIdentityRemap);
            }
            group.push(site);
        }
        native.insert(site.id, (restored, site, symbols));
    }
    if producer_uses != owned {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    // A shared producer owns both roles. Validate the entire group before
    // removing any relation or changing either native occurrence identity.
    for sites in pairs.values() {
        let [first, second] = sites.as_slice() else {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        };
        let (read, write) = if first.role == OccurrenceRole::Read {
            (*first, *second)
        } else {
            (*second, *first)
        };
        if !paired_member_effects(read, write) {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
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
        let Some((_, reference, symbols)) = native.get(&id) else {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        };
        let RelationEndpoint::Entity(symbol) = edge.object else {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        };
        let paired =
            assignments && producers[&reference.provenance].rule.as_deref() == Some(COMPOUND_RULE);
        let expected_predicate = if paired && reference.role == OccurrenceRole::Read {
            RelationPredicate::Reads
        } else {
            predicate
        };
        if edge.provenance != reference.provenance
            || edge.predicate != expected_predicate
            || !symbols.contains(&symbol)
            || edge.confidence != reference.confidence
            || edge.evidence_kind != EvidenceKind::Derived
            || edge.evidence.source != reference.evidence.source
            || edge.repository != document.repository
            || edge.generation != document.generation
            || ((paired || package_global)
                && (edge.evidence.derivation.len() != 2
                    || derive_relation_record_id(edge).ok() != Some(edge.id)))
            || edge
                .evidence
                .derivation
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                != BTreeSet::from([FactRef::Entity(symbol), FactRef::Fact(reference.id)])
            || !touched.insert((id, symbol))
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        edges.insert(edge.id, edge.id);
    }
    let expected_edges = native.values().try_fold(0usize, |total, (_, _, targets)| {
        total
            .checked_add(targets.len())
            .ok_or(ResolutionError::CountOverflow)
    })?;
    if touched.len() != expected_edges {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    let replacements = native
        .into_iter()
        .map(|(id, (producer, _, _))| (id, producer))
        .collect::<BTreeMap<_, _>>();
    document
        .relations
        .retain(|edge| !owned.contains(&edge.provenance));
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

fn assignment_parser(producer: &ProvenanceRecord) -> bool {
    producer.producer_kind == ProducerKind::Parser
        && producer.producer.name() == "rootlight-first-slice-treesitter"
        && producer.tier == AnalysisTier::TierD
        && producer.rule.is_none()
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

/// Selects and applies standalone property References within the supplied work budget.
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
) -> Result<(AppliedProperties, usize), ResolutionError> {
    let (work, preparation) = preparation;
    let required = crate::typescript::property::required_work(document, &preparation.extensions)?;
    if required == 0 {
        return Ok((AppliedProperties::default(), 0));
    }
    if let Err(error) = work.consume_many(required) {
        return if bounded {
            Ok((AppliedProperties::default(), required))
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

/// Applies selected References and returns assignment plans only for applied References.
pub(super) fn apply_selected(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    preparation: &mut crate::typescript::Preparation,
    proofs: Vec<crate::typescript::property::Proof>,
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<AppliedProperties, ResolutionError> {
    let mut usage =
        rootlight_ir::IrDocumentUsage::measure(document, limits).map_err(usage_error)?;
    let native = native_producers(document);
    let mut remap = BTreeMap::new();
    let mut applied = AppliedProperties::default();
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
        let mut targets = vec![proof.target.id];
        let mut tier = lower_tier(proof.target.tier, proof.compiler.tier);
        for (target, definition) in &proof.alternatives {
            parents.push(FactRef::Fact(definition.id));
            targets.push(target.id);
            tier = lower_tier(tier, target.tier);
        }
        targets.sort_unstable();
        parents.sort_unstable();
        parents.dedup();
        let mut sources = vec![full.clone(), proof.reference.source.clone()];
        for (_, declaration, name) in proof.certificate.declarations() {
            sources.extend([declaration.clone(), name.clone()]);
        }
        sources.extend(
            proof
                .certificate
                .alternatives
                .iter()
                .filter_map(|row| row.export_site.clone()),
        );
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
            tier,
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
        let mut reference = proof.reference.clone();
        reference.target = if let [symbol] = targets.as_slice() {
            OccurrenceTarget::Resolved { symbol: *symbol }
        } else {
            OccurrenceTarget::Candidates {
                total_count: u64::try_from(targets.len())
                    .map_err(|_| ResolutionError::CountOverflow)?,
                completeness: CoverageStatus::Complete,
                symbols: targets.clone(),
            }
        };
        reference.provenance = provenance.id;
        reference.id =
            derive_occurrence_record_id(&reference).map_err(ResolutionError::FactIdentity)?;
        let mut plan = NormalizedIrDocument::empty(document.repository, document.generation);
        plan.version = document.version;
        plan.provenance.push(provenance);
        for target in &targets {
            plan.relations.push(member_relation(
                &reference,
                RelationPredicate::RefersTo,
                *target,
                reference.source.clone(),
            )?);
        }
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
            .try_reserve(targets.len())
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
        applied
            .decisions
            .push(property_decision(&reference, &targets));
        if let Some(witness) = proof.assignment {
            applied.assignments.push(SelectedAssignment {
                witness,
                certificate: proof.envelope.id,
                definition: proof.target_definition.id,
                target: proof.target.id,
                tier,
                compiler_context: proof.compiler.build_context,
            });
        }
    }
    ensure_relation_remap_is_safe(document, &remap)?;
    Ok(applied)
}

/// Applies admitted assignment plans after other member bindings have had their output budget.
/// Input plans must have an exact native gap and no dependence on either native effect.
pub(super) fn apply_assignments(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    mut assignments: Vec<SelectedAssignment>,
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<Vec<ResolutionDecision>, ResolutionError> {
    if assignments.is_empty() {
        return Ok(Vec::new());
    }
    let mut usage =
        rootlight_ir::IrDocumentUsage::measure_with_checkpoint(document, limits, || {
            cancellation.check().is_ok()
        })
        .map_err(|error| {
            cancellation
                .check()
                .err()
                .map_or_else(|| usage_error(error), ResolutionError::from)
        })?;
    let mut decisions = Vec::new();
    // The IR output limit must preserve the same lexical-this priority as the
    // work limit, including pairs that predate typed Identifier effects.
    assignments.sort_by_key(|assignment| {
        (
            assignment.witness.typed_identifier,
            assignment.witness.read.is_some(),
        )
    });
    for assignment in assignments {
        cancellation.check()?;
        let ordinal = assignment.witness.ordinal;
        let mut write = assignment.witness.write;
        if document.occurrences.get(ordinal) != Some(&write) {
            continue;
        }
        let Some(full) = write.evidence.source.clone() else {
            continue;
        };
        let mut read = assignment.witness.read;
        if let Some((read_ordinal, original)) = &read
            && (*read_ordinal == ordinal
                || document.occurrences.get(*read_ordinal) != Some(original)
                || !paired_member_effects(original, &write))
        {
            continue;
        }
        let mut parents = vec![
            FactRef::Fact(write.provenance),
            FactRef::Fact(assignment.certificate),
            FactRef::Fact(assignment.definition),
            FactRef::Entity(assignment.target),
        ];
        parents.sort_unstable();
        parents.dedup();
        let mut sources = vec![write.source.clone(), full.clone()];
        sources.sort_unstable();
        let mut provenance = ProvenanceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: document.repository,
            generation: document.generation,
            producer_kind: ProducerKind::Rule,
            producer: producer.clone(),
            binary_digest: context.binary_digest(),
            frontend_version: Some(RESOLVER_PROVIDER_VERSION.to_owned()),
            language: "typescript".to_owned(),
            tier: assignment.tier,
            build_context: assignment.compiler_context,
            input_sources: sources,
            evidence_sources: vec![full.clone()],
            derivation_parents: parents,
            rule: Some(
                if read.is_some() {
                    COMPOUND_RULE
                } else {
                    ASSIGNMENT_RULE
                }
                .to_owned(),
            ),
        };
        provenance.id =
            derive_provenance_record_id(&provenance).map_err(ResolutionError::FactIdentity)?;
        write.target = OccurrenceTarget::Resolved {
            symbol: assignment.target,
        };
        write.provenance = provenance.id;
        write.id = derive_occurrence_record_id(&write).map_err(ResolutionError::FactIdentity)?;
        let edge = member_relation(
            &write,
            RelationPredicate::Writes,
            assignment.target,
            full.clone(),
        )?;
        let mut plan = NormalizedIrDocument::empty(document.repository, document.generation);
        plan.version = document.version;
        plan.provenance.push(provenance);
        plan.relations.push(edge);
        if let Some((_, read)) = &mut read {
            read.target = write.target.clone();
            read.provenance = write.provenance;
            read.id = derive_occurrence_record_id(read).map_err(ResolutionError::FactIdentity)?;
            plan.relations.push(member_relation(
                read,
                RelationPredicate::Reads,
                assignment.target,
                full,
            )?);
        }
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
            .try_reserve(plan.relations.len())
            .map_err(|_| ResolutionError::CountOverflow)?;
        decisions
            .try_reserve(plan.relations.len())
            .map_err(|_| ResolutionError::CountOverflow)?;
        decisions.push(property_decision(
            &write,
            std::slice::from_ref(&assignment.target),
        ));
        if let Some((ordinal, read)) = read {
            decisions.push(property_decision(
                &read,
                std::slice::from_ref(&assignment.target),
            ));
            document.occurrences[ordinal] = read;
        }
        document.occurrences[ordinal] = write;
        document.provenance.extend(plan.provenance);
        document.relations.extend(plan.relations);
        usage = next;
    }
    Ok(decisions)
}

fn member_relation(
    occurrence: &OccurrenceRecord,
    predicate: RelationPredicate,
    target: SymbolId,
    source: SourceRef,
) -> Result<RelationRecord, ResolutionError> {
    let mut derivation = vec![FactRef::Entity(target), FactRef::Fact(occurrence.id)];
    derivation.sort_unstable();
    let mut relation = RelationRecord {
        id: FactId::from_bytes([0; 20]),
        repository: occurrence.repository,
        generation: occurrence.generation,
        subject: RelationEndpoint::Occurrence(occurrence.id),
        predicate,
        object: RelationEndpoint::Entity(target),
        confidence: occurrence.confidence,
        evidence_kind: EvidenceKind::Derived,
        provenance: occurrence.provenance,
        evidence: FactEvidence {
            source: Some(source),
            derivation,
        },
    };
    relation.id = derive_relation_record_id(&relation).map_err(ResolutionError::FactIdentity)?;
    Ok(relation)
}

fn property_decision(occurrence: &OccurrenceRecord, targets: &[SymbolId]) -> ResolutionDecision {
    let outcome = if let [symbol] = targets {
        ResolutionOutcome::Resolved {
            symbol: *symbol,
            confidence: occurrence.confidence,
        }
    } else {
        ResolutionOutcome::Candidates {
            symbols: targets.to_vec(),
            total_count: targets.len() as u64,
            completeness: CoverageStatus::Complete,
            confidence: occurrence.confidence,
        }
    };
    ResolutionDecision {
        occurrence: occurrence.id,
        outcome,
        explanation: crate::ResolutionExplanation {
            rule: ResolutionRule::TypeScriptCompilerProperty,
            provider_name: RESOLVER_PROVIDER_NAME,
            provider_version: RESOLVER_PROVIDER_VERSION,
            candidates: targets
                .iter()
                .map(|symbol| crate::CandidateExplanation {
                    symbol: *symbol,
                    score: occurrence.confidence,
                    positive_signals: vec![crate::ResolutionSignal::TypeScriptCompilerProperty],
                    penalties: Vec::new(),
                })
                .collect(),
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
    use rootlight_ir::{FactDomain, SkippedRegion, SkippedRegionReason, derive_skipped_region_id};

    #[test]
    fn assignment_work_reserves_lexical_effects_before_typed_identifier_effects() {
        use AssignmentAdmission::{All, Plain, Skip};
        let model = AssignmentWork {
            own_this: AssignmentGroupWork { total: 3, plain: 1 },
            typed_identifier: AssignmentGroupWork { total: 4, plain: 2 },
        };
        assert_eq!(model.total().unwrap(), 7);
        for (quota, own_this, typed_identifier, consumed) in [
            (0, Skip, Skip, 0),
            (1, Plain, Skip, 1),
            (2, Plain, Skip, 1),
            (3, All, Skip, 3),
            (4, All, Skip, 3),
            (5, All, Plain, 5),
            (6, All, Plain, 5),
            (7, All, All, 7),
        ] {
            let mut work = ResolutionWorkBudget::new(quota);
            assert_eq!(model.reserve(&mut work), (own_this, typed_identifier));
            assert_eq!(work.consumed(), consumed);
        }
    }

    #[test]
    fn assignment_restores_the_native_write_and_preserves_the_operation_gap() {
        exercise_assignment(false);
    }

    #[test]
    fn compound_pair_is_atomic_and_restores_both_native_records() {
        exercise_assignment(true);
    }

    fn exercise_assignment(paired: bool) {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let target = SymbolId::from_bytes([4; 20]);
        let own_operation = if paired {
            "this.value += 1"
        } else {
            "this.value = 1"
        };
        let typed_operation = "holder.value = 2";
        let raw = format!("{own_operation}; {typed_operation}");
        let end = u64::try_from(own_operation.len()).unwrap();
        let file_end = u64::try_from(raw.len()).unwrap();
        let source = |start, end| {
            SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, start, end).unwrap(),
                content_hash(raw.as_bytes()),
                None,
            )
        };
        let context = BuildContextIdentity::new(content_hash(b"assignment-test"));
        let mut parser = ProvenanceRecord {
            id: FactId::from_bytes([0; 20]),
            repository,
            generation,
            producer_kind: ProducerKind::Parser,
            producer: ProducerIdentity::new(
                "rootlight-first-slice-treesitter",
                "1",
                context.digest(),
            )
            .unwrap(),
            binary_digest: content_hash(b"parser"),
            frontend_version: None,
            language: "typescript".to_owned(),
            tier: AnalysisTier::TierD,
            build_context: context,
            input_sources: vec![source(0, file_end)],
            evidence_sources: Vec::new(),
            derivation_parents: Vec::new(),
            rule: None,
        };
        parser.id = derive_provenance_record_id(&parser).unwrap();
        let hash = content_hash(b"value");
        let mut write = OccurrenceRecord {
            id: FactId::from_bytes([0; 20]),
            repository,
            generation,
            file,
            source: source(5, 10),
            role: OccurrenceRole::Write,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: if paired {
                "typescript.unproved_member_add_write.reference"
            } else {
                ASSIGNMENT_WRITE
            }
            .to_owned(),
            provenance: parser.id,
            confidence: Confidence::new(900).unwrap(),
            evidence: FactEvidence {
                source: Some(source(0, end)),
                derivation: Vec::new(),
            },
        };
        write.id = derive_occurrence_record_id(&write).unwrap();
        let mut read = write.clone();
        read.role = OccurrenceRole::Read;
        read.syntax_kind = "typescript.unproved_member_add_read.reference".to_owned();
        read.id = derive_occurrence_record_id(&read).unwrap();
        let mut gap = SkippedRegion {
            id: FactId::from_bytes([0; 20]),
            repository,
            generation,
            source: write.source.clone(),
            domain: FactDomain::Relations,
            reason: SkippedRegionReason::UnsupportedConstruct,
            detail: "ecmascript-member-effect-binding-and-legality-unavailable".to_owned(),
            provenance: parser.id,
            evidence: write.evidence.clone(),
        };
        gap.id = derive_skipped_region_id(&gap).unwrap();
        let mut document = NormalizedIrDocument::empty(repository, generation);
        document.provenance.push(parser.clone());
        let originals = if paired {
            vec![write.clone(), read.clone()]
        } else {
            vec![write.clone()]
        };
        document.occurrences = originals.clone();
        document.skipped_regions.push(gap.clone());
        let resolver =
            ProducerIdentity::new(RESOLVER_PROVIDER_NAME, "1", context.digest()).unwrap();
        let certificate = FactId::from_bytes([5; 20]);
        let definition = FactId::from_bytes([6; 20]);
        let assignment = |ordinal| SelectedAssignment {
            witness: NativeAssignment {
                ordinal,
                write: write.clone(),
                read: paired.then(|| (1, read.clone())),
                gap: gap.clone(),
                typed_identifier: false,
            },
            certificate,
            definition,
            target,
            tier: AnalysisTier::TierB,
            compiler_context: context,
        };
        let cancellation = Cancellation::new();
        let resolver_context = ResolverFactContext::new(content_hash(b"resolver"));
        let mut exhausted = IrLimits::default();
        exhausted.max_relations = usize::from(paired);
        let declined = apply_assignments(
            &mut document,
            &resolver,
            resolver_context,
            vec![assignment(1), assignment(0)],
            &exhausted,
            &cancellation,
        )
        .unwrap();
        assert!(declined.is_empty());
        assert_eq!(document.occurrences, originals);
        assert_eq!(document.provenance.len(), 1);
        assert!(document.relations.is_empty());
        if paired {
            let mut no_producer = IrLimits::default();
            no_producer.max_provenance_records = 1;
            assert!(
                apply_assignments(
                    &mut document,
                    &resolver,
                    resolver_context,
                    vec![assignment(0)],
                    &no_producer,
                    &cancellation,
                )
                .unwrap()
                .is_empty()
            );
            assert_eq!(document.occurrences, originals);
            assert!(document.relations.is_empty());

            let mut limited = document.clone();
            let typed_ordinal = limited.occurrences.len();
            let typed_start = u64::try_from(raw.find(typed_operation).unwrap()).unwrap();
            let member =
                typed_start + u64::try_from(typed_operation.find("value").unwrap()).unwrap();
            let typed_assignment = || {
                let mut typed = assignment(typed_ordinal);
                typed.witness.typed_identifier = true;
                typed.witness.read = None;
                typed.witness.write.source = source(member, member + 5);
                typed.witness.write.syntax_kind = ASSIGNMENT_WRITE.to_owned();
                typed.witness.write.evidence.source = Some(source(typed_start, file_end));
                typed.witness.write.id = derive_occurrence_record_id(&typed.witness.write).unwrap();
                typed.witness.gap.source = typed.witness.write.source.clone();
                typed.witness.gap.evidence = typed.witness.write.evidence.clone();
                typed.witness.gap.id = derive_skipped_region_id(&typed.witness.gap).unwrap();
                typed
            };
            let typed = typed_assignment();
            limited.occurrences.push(typed.witness.write.clone());
            limited.skipped_regions.push(typed.witness.gap.clone());
            assert_package_globals_preserve_typed_write(
                &limited,
                &resolver,
                resolver_context,
                &cancellation,
                typed_assignment,
            );
            let original_typed = typed.witness.write.clone();
            let mut output_limit = IrLimits::default();
            output_limit.max_relations = 2;
            let retained = apply_assignments(
                &mut limited,
                &resolver,
                resolver_context,
                vec![typed, assignment(0)],
                &output_limit,
                &cancellation,
            )
            .unwrap();
            assert_eq!(retained.len(), 2);
            assert!(limited.occurrences.contains(&original_typed));
            assert_eq!(limited.relations.len(), 2);
            assert!(
                limited
                    .relations
                    .iter()
                    .all(|edge| { edge.evidence.source == Some(source(0, end)) })
            );
        }
        let decisions = apply_assignments(
            &mut document,
            &resolver,
            resolver_context,
            vec![assignment(0)],
            &IrLimits::default(),
            &cancellation,
        )
        .unwrap();
        assert_eq!(document.occurrences.len(), originals.len());
        assert_eq!(decisions.len(), originals.len());
        let resolved = &document.occurrences[0];
        assert_eq!(decisions[0].occurrence, resolved.id);
        assert_eq!(
            resolved.target,
            OccurrenceTarget::Resolved { symbol: target }
        );
        assert_eq!(resolved.source, write.source);
        assert_eq!(resolved.evidence, write.evidence);
        assert_eq!(document.relations.len(), originals.len());
        let edge = &document.relations[0];
        assert_eq!(edge.predicate, RelationPredicate::Writes);
        assert_eq!(edge.subject, RelationEndpoint::Occurrence(resolved.id));
        assert_eq!(edge.object, RelationEndpoint::Entity(target));
        assert_eq!(edge.evidence.source, Some(source(0, end)));
        assert_eq!(document.skipped_regions, vec![gap.clone()]);
        if paired {
            let read = &document.occurrences[1];
            assert_eq!(read.target, resolved.target);
            assert_eq!(read.provenance, resolved.provenance);
            assert_eq!(document.provenance.len(), 2);
            let edge = &document.relations[1];
            assert_eq!(edge.predicate, RelationPredicate::Reads);
            assert_eq!(edge.subject, RelationEndpoint::Occurrence(read.id));
            assert_eq!(edge.object, RelationEndpoint::Entity(target));
            assert_eq!(edge.evidence.source, Some(source(0, end)));
            for missing in [OccurrenceRole::Read, OccurrenceRole::Write] {
                let mut partial = document.clone();
                partial.occurrences.retain(|site| site.role != missing);
                partial.relations.retain(|edge| {
                    edge.predicate
                        != if missing == OccurrenceRole::Read {
                            RelationPredicate::Reads
                        } else {
                            RelationPredicate::Writes
                        }
                });
                let before = partial.clone();
                assert!(invalidate(&mut partial, &cancellation).is_err());
                assert_eq!(partial, before);
            }

            let mut duplicate_relation_id = document.clone();
            duplicate_relation_id.relations[1].id = duplicate_relation_id.relations[0].id;
            let before = duplicate_relation_id.clone();
            assert!(invalidate(&mut duplicate_relation_id, &cancellation).is_err());
            assert_eq!(duplicate_relation_id, before);
        }
        invalidate(&mut document, &cancellation).unwrap();
        assert_eq!(document.occurrences, originals);
        assert_eq!(document.provenance, vec![parser]);
        assert_eq!(document.skipped_regions, vec![gap]);
        assert!(document.relations.is_empty());
    }

    fn assert_package_globals_preserve_typed_write(
        document: &NormalizedIrDocument,
        resolver: &ProducerIdentity,
        context: ResolverFactContext,
        cancellation: &Cancellation,
        typed_assignment: impl Fn() -> SelectedAssignment,
    ) {
        let mut mixed = document.clone();
        let typed = typed_assignment();
        let file = FileId::from_bytes([8; 20]);
        let source = |end| {
            SourceRef::new(
                document.repository,
                document.generation,
                SourceSpan::new(file, 0, end).unwrap(),
                content_hash(b"test()"),
                None,
            )
        };
        let mut reference = typed.witness.write.clone();
        reference.file = file;
        reference.source = source(4);
        reference.role = OccurrenceRole::Reference;
        reference.syntax_kind = package_globals::REFERENCE.to_owned();
        reference.syntactic_text_hash = content_hash(b"test");
        reference.target = OccurrenceTarget::Unresolved {
            text_hash: reference.syntactic_text_hash,
        };
        reference.evidence.source = Some(reference.source.clone());
        reference.id = derive_occurrence_record_id(&reference).unwrap();
        let mut call = reference.clone();
        call.role = OccurrenceRole::CallSite;
        call.syntax_kind = "typescript.call.call".to_owned();
        call.id = derive_occurrence_record_id(&call).unwrap();
        let call_id = call.id;
        let ordinal = mixed.occurrences.len();
        mixed.occurrences.extend([reference.clone(), call]);
        let package = || package_globals::Selection {
            proofs: vec![package_globals::Proof {
                ordinal,
                reference: reference.clone(),
                call: call_id,
                full: source(6),
                declaration: package_globals::Declaration {
                    path: "/__rootlight_project__/node_modules/runner/index.d.ts".to_owned(),
                    digest: "01".repeat(32),
                    start: 14,
                    end: 34,
                    name: "test".to_owned(),
                },
                applicable_programs: 1,
            }],
            compiler: Some((
                typed.tier,
                typed.compiler_context,
                vec![FactRef::Fact(reference.provenance)],
            )),
        };
        let mut limits = IrLimits::default();
        limits.max_relations = mixed.relations.len() + 1;

        let mut package_only = mixed.clone();
        let (package_decisions, package_usage) = apply_typescript_assignments_and_package_globals(
            &mut package_only,
            resolver,
            context,
            Vec::new(),
            (package(), None, false),
            &limits,
            cancellation,
        )
        .unwrap();
        assert_eq!(package_decisions.len(), 1);
        assert!(package_usage.usage.is_some());
        assert!(package_usage.alias_relations.is_none());
        assert_eq!(
            package_only.relations[0].predicate,
            RelationPredicate::RefersTo
        );

        let mut assignments_only = mixed.clone();
        let writes = apply_assignments(
            &mut assignments_only,
            resolver,
            context,
            vec![typed_assignment()],
            &limits,
            cancellation,
        )
        .unwrap();
        assert_eq!(writes.len(), 1);
        assert_eq!(
            assignments_only.relations[0].predicate,
            RelationPredicate::Writes
        );

        let (actual, package_usage) = apply_typescript_assignments_and_package_globals(
            &mut mixed,
            resolver,
            context,
            vec![typed_assignment()],
            (package(), None, false),
            &limits,
            cancellation,
        )
        .unwrap();
        assert_eq!(actual, writes);
        assert!(package_usage.usage.is_none());
        assert!(package_usage.alias_relations.is_none());
        assert_eq!(mixed, assignments_only);
    }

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
