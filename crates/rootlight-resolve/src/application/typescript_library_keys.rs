//! Library-key authority owns only a gap discharge and its Rule provenance.
//! Early retraction restores the native Parser gap before any bounded selection;
//! no lexical occurrence, source Field or runtime edge is rewritten.

use super::*;
use crate::typescript::library_keys::RULE;

pub(super) fn invalidate(
    document: &mut NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    invalidate_rule(document, RULE, cancellation)
}

pub(super) fn invalidate_rule(
    document: &mut NormalizedIrDocument,
    rule: &str,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    let owned = document
        .provenance
        .iter()
        .filter(|record| record.rule.as_deref() == Some(rule))
        .map(|record| record.id)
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
    let entities = document
        .entities
        .iter()
        .map(|entity| (entity.id, entity))
        .collect::<BTreeMap<_, _>>();
    let occurrences = document
        .occurrences
        .iter()
        .map(|site| (site.id, site))
        .collect::<BTreeMap<_, _>>();
    let relations = document
        .relations
        .iter()
        .map(|edge| (edge.id, edge))
        .collect::<BTreeMap<_, _>>();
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
    let mut restore = BTreeMap::new();
    for record in document
        .provenance
        .iter()
        .filter(|record| owned.contains(&record.id))
    {
        cancellation.check()?;
        let [full] = record.evidence_sources.as_slice() else {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        };
        let mut fields = record
            .derivation_parents
            .iter()
            .filter_map(|parent| match parent {
                FactRef::Entity(symbol) => entities.get(symbol).copied(),
                _ => None,
            })
            .filter(|entity| {
                entity.kind == EntityKind::Field
                    && entity.flags == [EntityFlag::Synthetic]
                    && entity.canonical_name == "<computed-property>"
                    && entity.evidence.source.as_ref() == Some(full)
            });
        let field = fields
            .next()
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        let file = files
            .get(&full.span().file())
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        let Some(ContainerRef::Entity(owner)) = field.container else {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        };
        let owner = entities
            .get(&owner)
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        let mut definitions = record
            .derivation_parents
            .iter()
            .filter_map(|parent| match parent {
                FactRef::Fact(id) => occurrences.get(id).copied(),
                _ => None,
            })
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == OccurrenceTarget::Resolved { symbol: field.id }
                    && site.syntax_kind == "typescript.source_object_computed_field.definition"
            });
        let definition = definitions
            .next()
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        let mut contains = record
            .derivation_parents
            .iter()
            .filter_map(|parent| match parent {
                FactRef::Fact(id) => relations.get(id).copied(),
                _ => None,
            })
            .filter(|edge| {
                edge.predicate == RelationPredicate::Contains
                    && edge.subject == RelationEndpoint::Entity(owner.id)
                    && edge.object == RelationEndpoint::Entity(field.id)
            });
        let edge = contains
            .next()
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        if fields.next().is_some()
            || definitions.next().is_some()
            || contains.next().is_some()
            || record.producer_kind != ProducerKind::Rule
            || rootlight_ir::derive_provenance_record_id(record)
                .map_err(ResolutionError::FactIdentity)?
                != record.id
            || record.language != "typescript"
            || record.repository != document.repository
            || record.generation != document.generation
            || !record.input_sources.contains(full)
            || full.repository() != document.repository
            || full.generation() != document.generation
            || full.content_hash() != file.content_hash
            || full.span().start_byte() >= full.span().end_byte()
            || full.span().end_byte() > file.byte_length
            || file.language != "typescript"
            || field.language != "typescript"
            || field.repository != document.repository
            || field.generation != document.generation
            || !provenance.get(&field.provenance).is_some_and(|parser| {
                parser.producer_kind == ProducerKind::Parser
                    && parser.language == "typescript"
                    && parser.repository == document.repository
                    && parser.generation == document.generation
            })
            || owner.kind != EntityKind::Struct
            || owner.language != "typescript"
            || owner.canonical_name != "<object-literal>"
            || owner.flags != [EntityFlag::Synthetic]
            || owner.container != Some(ContainerRef::File(file.id))
            || owner.provenance != field.provenance
            || owner.evidence.source.as_ref().is_none_or(|source| {
                source.repository() != full.repository()
                    || source.generation() != full.generation()
                    || source.content_hash() != full.content_hash()
                    || source.span().file() != full.span().file()
                    || source.span().start_byte() >= full.span().start_byte()
                    || source.span().end_byte() <= full.span().end_byte()
            })
            || definition.repository != document.repository
            || definition.generation != document.generation
            || definition.file != file.id
            || definition.provenance != field.provenance
            || definition.evidence.source.as_ref() != Some(full)
            || definition.enclosing != Some(owner.id)
            || definition.source.span().file() != full.span().file()
            || definition.source.repository() != full.repository()
            || definition.source.generation() != full.generation()
            || definition.source.content_hash() != full.content_hash()
            || definition.source.span().start_byte() != full.span().start_byte()
            || definition.source.span().end_byte() >= full.span().end_byte()
            || edge.provenance != field.provenance
            || edge.repository != document.repository
            || edge.generation != document.generation
            || edge.evidence.source.as_ref() != Some(full)
        {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
        if restore.insert(full.clone(), field.provenance).is_some() {
            return Err(ResolutionError::UnsupportedIdentityRemap);
        }
    }
    let referenced = document
        .files
        .iter()
        .map(|record| record.provenance)
        .chain(document.entities.iter().map(|record| record.provenance))
        .chain(document.occurrences.iter().map(|record| record.provenance))
        .chain(document.relations.iter().map(|record| record.provenance))
        .chain(
            document
                .source_mappings
                .iter()
                .map(|record| record.provenance),
        )
        .chain(
            document
                .coverage_records
                .iter()
                .map(|record| record.provenance),
        )
        .chain(
            document
                .skipped_regions
                .iter()
                .map(|record| record.provenance),
        )
        .chain(document.diagnostics.iter().map(|record| record.provenance))
        .chain(document.extensions.iter().map(|record| record.provenance))
        .any(|id| owned.contains(&id));
    if referenced {
        return Err(ResolutionError::UnsupportedIdentityRemap);
    }
    document
        .provenance
        .retain(|record| !owned.contains(&record.id));
    let removed = owned
        .iter()
        .map(|id| (*id, *id))
        .collect::<BTreeMap<_, _>>();
    ensure_relation_remap_is_safe(document, &removed)?;
    for (source, parser) in restore {
        cancellation.check()?;
        let gaps = document
            .skipped_regions
            .iter()
            .filter(|gap| {
                gap.domain == rootlight_ir::FactDomain::Relations
                    && gap.detail == crate::typescript::KEY_GAP
                    && gap.source == source
            })
            .collect::<Vec<_>>();
        if !gaps.is_empty() {
            if gaps.len() != 1
                || gaps[0].provenance != parser
                || gaps[0].reason != rootlight_ir::SkippedRegionReason::UnsupportedConstruct
                || gaps[0].evidence.source.as_ref() != Some(&source)
            {
                return Err(ResolutionError::UnsupportedIdentityRemap);
            }
            continue;
        }
        let mut gap = rootlight_ir::SkippedRegion {
            id: FactId::from_bytes([0; 20]),
            repository: document.repository,
            generation: document.generation,
            source: source.clone(),
            domain: rootlight_ir::FactDomain::Relations,
            reason: rootlight_ir::SkippedRegionReason::UnsupportedConstruct,
            detail: crate::typescript::KEY_GAP.to_owned(),
            provenance: parser,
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
    preparation: (&mut ResolutionWorkBudget, &crate::typescript::Preparation),
    limits: &IrLimits,
    bounded: bool,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    let (work, preparation) = preparation;
    let required =
        crate::typescript::library_keys::required_work(document, &preparation.extensions)?;
    if required == 0 {
        return Ok(());
    }
    if let Err(error) = work.consume_many(required) {
        return if bounded { Ok(()) } else { Err(error) };
    }
    let proofs = crate::typescript::library_keys::select(document, preparation, cancellation)?;
    apply_selected(document, producer, context, proofs, limits, cancellation)
}

pub(super) fn apply_selected(
    document: &mut NormalizedIrDocument,
    producer: &ProducerIdentity,
    context: ResolverFactContext,
    proofs: Vec<crate::typescript::library_keys::Proof>,
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    let mut usage =
        rootlight_ir::IrDocumentUsage::measure(document, limits).map_err(usage_error)?;
    let mut closed = BTreeMap::new();
    for proof in proofs {
        cancellation.check()?;
        let source = proof
            .envelope
            .evidence
            .source
            .clone()
            .ok_or(ResolutionError::UnsupportedIdentityRemap)?;
        let mut parents = proof.envelope.evidence.derivation.clone();
        parents.extend(proof.native_parents);
        parents.extend([
            FactRef::Fact(proof.envelope.id),
            FactRef::Fact(proof.definition.id),
            FactRef::Fact(proof.contains.id),
        ]);
        parents.sort_unstable();
        parents.dedup();
        let mut inputs = vec![source.clone(), proof.definition.source.clone()];
        for profile in &proof.certificate.profiles {
            inputs.extend(profile.configuration_sources.iter().cloned());
        }
        inputs.sort_unstable();
        inputs.dedup();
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
            input_sources: inputs,
            evidence_sources: vec![source.clone()],
            derivation_parents: parents,
            rule: Some(RULE.to_owned()),
        };
        provenance.id =
            derive_provenance_record_id(&provenance).map_err(ResolutionError::FactIdentity)?;
        let mut plan = NormalizedIrDocument::empty(document.repository, document.generation);
        plan.version = document.version;
        plan.provenance.push(provenance);
        let Some(next) = admit_output(&usage, &plan, limits)? else {
            continue;
        };
        document
            .provenance
            .try_reserve(1)
            .map_err(|_| ResolutionError::CountOverflow)?;
        document.provenance.extend(plan.provenance);
        usage = next;
        closed.insert(source, proof.field.provenance);
    }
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
    Ok(())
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
        .and_then(|plan| usage.clone().checked_add(plan, limits))
    {
        Ok(next) => Ok(Some(next)),
        Err(rootlight_ir::IrDocumentUsageError::Validation(_)) => Ok(None),
        Err(error) => Err(usage_error(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_ids::{GenerationId, RepositoryId};

    #[test]
    fn gap_discharge_provenance_respects_exact_output_record_quota() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let mut plan = NormalizedIrDocument::empty(repository, generation);
        plan.provenance.push(ProvenanceRecord {
            id: FactId::from_bytes([3; 20]),
            repository,
            generation,
            producer_kind: ProducerKind::Rule,
            producer: ProducerIdentity::new(
                RESOLVER_PROVIDER_NAME,
                "1",
                content_hash(b"configuration"),
            )
            .unwrap(),
            binary_digest: content_hash(b"resolver"),
            frontend_version: None,
            language: "typescript".to_owned(),
            tier: AnalysisTier::TierD,
            build_context: BuildContextIdentity::new(content_hash(b"library-key")),
            input_sources: Vec::new(),
            evidence_sources: Vec::new(),
            derivation_parents: Vec::new(),
            rule: Some(RULE.to_owned()),
        });
        let empty = NormalizedIrDocument::empty(repository, generation);
        let usage = rootlight_ir::IrDocumentUsage::measure(&empty, &IrLimits::default()).unwrap();
        let mut exact = IrLimits::default();
        exact.max_provenance_records = 1;
        exact.max_total_records = 1;
        assert_eq!(
            admit_output(&usage, &plan, &exact)
                .unwrap()
                .unwrap()
                .total_records(),
            1
        );
        let mut no_provenance = exact.clone();
        no_provenance.max_provenance_records = 0;
        let mut no_records = exact;
        no_records.max_total_records = 0;
        for limits in [no_provenance, no_records] {
            assert!(admit_output(&usage, &plan, &limits).unwrap().is_none());
            assert_eq!(usage.total_records(), 0);
        }
    }
}
