//! Retains native source-expression witnesses after certified shape reconciliation.
//! Runtime-dependent keys require current receiver bindings; lost authority restores uncertainty.

use std::collections::{BTreeMap, BTreeSet};

use rootlight_ids::{FactId, SymbolId};
use rootlight_ir::{
    AnalysisTier, ContainerRef, EntityKind, EntityRecord, ExtensionEnvelope, FactDomain,
    FactEvidence, NormalizedIrDocument, OccurrenceRole, OccurrenceTarget, ProducerKind,
    RelationEndpoint, RelationPredicate, SkippedRegion, SkippedRegionReason, SourceRef,
    TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE, TypeScriptObjectKeyExpression,
    TypeScriptObjectKeyValue, decode_typescript_object_key_expression_envelope,
    new_typescript_object_key_expression_envelope,
};

use super::{
    Cancellation, DocumentIndex, FirstSliceError, FirstSliceResource, KEY_GAP, OBJECT,
    OBJECT_COMPUTED, OBJECT_COMPUTED_LITERAL, check_cancellation, checked_resource_length,
    strictly_contains,
};

struct Expression<'a> {
    envelope: &'a ExtensionEnvelope,
    proof: TypeScriptObjectKeyExpression,
    field: &'a EntityRecord,
    owner: &'a EntityRecord,
}

#[derive(Default)]
pub(super) struct ObjectKeyExpressions<'a> {
    expressions: BTreeMap<SymbolId, Expression<'a>>,
}

impl<'a> ObjectKeyExpressions<'a> {
    pub(super) fn collect(
        &mut self,
        document: &'a NormalizedIrDocument,
        certified_entities: &BTreeMap<SymbolId, &'a EntityRecord>,
        index: &DocumentIndex<'a>,
        cancellation: &Cancellation,
    ) -> Result<(), FirstSliceError> {
        for envelope in &document.extensions {
            check_cancellation(cancellation)?;
            if envelope.namespace != TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE {
                continue;
            }
            let proof = decode_typescript_object_key_expression_envelope(envelope)
                .map_err(|_| FirstSliceError::Identity)?;
            let (field, owner) = validate(document, envelope, &proof, certified_entities, index)?;
            if matches!(
                proof.value,
                TypeScriptObjectKeyValue::RuntimeDependentParameterMember { .. }
            ) && !runtime_binding(document, envelope, &proof, false, cancellation)?
            {
                return Err(FirstSliceError::Identity);
            }
            if self
                .expressions
                .insert(
                    proof.field,
                    Expression {
                        envelope,
                        proof,
                        field,
                        owner,
                    },
                )
                .is_some()
            {
                return Err(FirstSliceError::Identity);
            }
        }
        Ok(())
    }

    pub(super) fn retain(
        &self,
        project: &mut NormalizedIrDocument,
        limits: &rootlight_ir::IrLimits,
        cancellation: &Cancellation,
    ) -> Result<(), FirstSliceError> {
        let mut found = BTreeSet::new();
        for envelope in &project.extensions {
            check_cancellation(cancellation)?;
            if envelope.namespace != TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE {
                continue;
            }
            let proof = decode_typescript_object_key_expression_envelope(envelope)
                .map_err(|_| FirstSliceError::Identity)?;
            if self
                .expressions
                .get(&proof.field)
                .is_none_or(|expected| expected.envelope != envelope || !found.insert(proof.field))
            {
                return Err(FirstSliceError::Identity);
            }
        }
        if self.expressions.is_empty() {
            return Ok(());
        }
        let mut expected_entities = BTreeMap::new();
        for expression in self.expressions.values() {
            check_cancellation(cancellation)?;
            expected_entities.insert(expression.field.id, expression.field);
            expected_entities.insert(expression.owner.id, expression.owner);
        }
        let mut retained_entities = BTreeMap::new();
        for entity in &project.entities {
            check_cancellation(cancellation)?;
            if let Some(expected) = expected_entities.get(&entity.id)
                && (*expected != entity || retained_entities.insert(entity.id, entity).is_some())
            {
                return Err(FirstSliceError::Identity);
            }
        }
        if retained_entities.len() != expected_entities.len() {
            return Err(FirstSliceError::Identity);
        }
        let index = DocumentIndex::new(project, cancellation)?;
        for expression in self.expressions.values() {
            check_cancellation(cancellation)?;
            validate(
                project,
                expression.envelope,
                &expression.proof,
                &retained_entities,
                &index,
            )?;
        }
        let mut desired = Vec::new();
        let mut gaps = Vec::new();
        desired
            .try_reserve_exact(self.expressions.len())
            .map_err(|_| FirstSliceError::Limits)?;
        for expression in self.expressions.values() {
            check_cancellation(cancellation)?;
            let mut proof = expression.proof;
            if matches!(
                proof.value,
                TypeScriptObjectKeyValue::RuntimeDependentParameterMember { .. }
            ) && !runtime_binding(project, expression.envelope, &proof, true, cancellation)?
            {
                proof.value = TypeScriptObjectKeyValue::Unevaluated;
                let full = expression
                    .envelope
                    .evidence
                    .source
                    .clone()
                    .ok_or(FirstSliceError::Identity)?;
                let mut gap = SkippedRegion {
                    id: FactId::from_bytes([0; 20]),
                    repository: project.repository,
                    generation: project.generation,
                    source: full.clone(),
                    domain: FactDomain::Relations,
                    reason: SkippedRegionReason::UnsupportedConstruct,
                    detail: KEY_GAP.to_owned(),
                    provenance: expression.envelope.provenance,
                    evidence: FactEvidence {
                        source: Some(full),
                        derivation: Vec::new(),
                    },
                };
                gap.id = rootlight_ir::derive_skipped_region_id(&gap)
                    .map_err(|_| FirstSliceError::Identity)?;
                let matching = project
                    .skipped_regions
                    .iter()
                    .filter(|existing| {
                        existing.detail == KEY_GAP
                            && super::same_source(&existing.source, &gap.source)
                    })
                    .collect::<Vec<_>>();
                if matching.len() > 1 || matching.first().is_some_and(|existing| **existing != gap)
                {
                    return Err(FirstSliceError::Identity);
                }
                if matching.is_empty() {
                    gaps.push(gap);
                }
            }
            desired.push(
                new_typescript_object_key_expression_envelope(
                    project.repository,
                    project.generation,
                    expression.envelope.provenance,
                    expression
                        .envelope
                        .evidence
                        .source
                        .clone()
                        .ok_or(FirstSliceError::Identity)?,
                    &proof,
                )
                .map_err(|_| FirstSliceError::Identity)?,
            );
        }
        let retained = project
            .extensions
            .len()
            .checked_sub(found.len())
            .ok_or(FirstSliceError::Identity)?;
        checked_resource_length(
            retained,
            desired.len(),
            limits.max_extensions,
            FirstSliceResource::Extensions,
        )?;
        let retained_records = super::super::normalized_record_count(project)?
            .checked_sub(found.len())
            .ok_or(FirstSliceError::Identity)?;
        let added_records = desired
            .len()
            .checked_add(gaps.len())
            .ok_or(FirstSliceError::Limits)?;
        checked_resource_length(
            retained_records,
            added_records,
            limits.max_total_records,
            FirstSliceResource::Records,
        )?;
        checked_resource_length(
            project.skipped_regions.len(),
            gaps.len(),
            limits.max_skipped_regions,
            FirstSliceResource::SkippedRegions,
        )?;
        let mut payload_bytes =
            super::super::extension_payload_bytes(project.extensions.iter().filter(|envelope| {
                envelope.namespace != TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE
            }))?;
        for envelope in &desired {
            check_cancellation(cancellation)?;
            checked_resource_length(
                0,
                envelope.payload.len(),
                limits.max_extension_payload_bytes,
                FirstSliceResource::ExtensionBytes,
            )?;
            payload_bytes = checked_resource_length(
                payload_bytes,
                envelope.payload.len(),
                limits.max_total_extension_bytes,
                FirstSliceResource::ExtensionBytes,
            )?;
        }
        check_cancellation(cancellation)?;
        project
            .extensions
            .try_reserve_exact(desired.len())
            .map_err(|_| FirstSliceError::Limits)?;
        project
            .skipped_regions
            .try_reserve_exact(gaps.len())
            .map_err(|_| FirstSliceError::Limits)?;
        project
            .extensions
            .retain(|envelope| envelope.namespace != TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE);
        project.extensions.extend(desired);
        project.skipped_regions.extend(gaps);
        Ok(())
    }
}

pub(super) fn runtime_fields(
    document: &NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<BTreeSet<SymbolId>, FirstSliceError> {
    let mut fields = BTreeSet::new();
    for envelope in &document.extensions {
        check_cancellation(cancellation)?;
        if envelope.namespace != TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE {
            continue;
        }
        let proof = decode_typescript_object_key_expression_envelope(envelope)
            .map_err(|_| FirstSliceError::Identity)?;
        if matches!(
            proof.value,
            TypeScriptObjectKeyValue::RuntimeDependentParameterMember { .. }
        ) && (!runtime_binding(document, envelope, &proof, false, cancellation)?
            || !fields.insert(proof.field))
        {
            return Err(FirstSliceError::Identity);
        }
    }
    Ok(fields)
}

fn runtime_binding(
    document: &NormalizedIrDocument,
    envelope: &ExtensionEnvelope,
    proof: &TypeScriptObjectKeyExpression,
    project: bool,
    cancellation: &Cancellation,
) -> Result<bool, FirstSliceError> {
    let TypeScriptObjectKeyValue::RuntimeDependentParameterMember {
        parameter,
        receiver,
        ..
    } = proof.value
    else {
        return Ok(true);
    };
    let Some(full) = &envelope.evidence.source else {
        return Ok(false);
    };
    let mut parameters = Vec::new();
    for entity in &document.entities {
        check_cancellation(cancellation)?;
        if entity.id == parameter {
            parameters.push(entity);
        }
    }
    let [parameter] = parameters.as_slice() else {
        return Ok(false);
    };
    let Some(ContainerRef::Entity(function_id)) = parameter.container else {
        return Ok(false);
    };
    let mut function = None;
    for entity in &document.entities {
        check_cancellation(cancellation)?;
        if entity.id == function_id && function.replace(entity).is_some() {
            return Ok(false);
        }
    }
    let Some(function) = function else {
        return Ok(false);
    };
    let Some(parameter_full) = &parameter.evidence.source else {
        return Ok(false);
    };
    let Some(function_full) = &function.evidence.source else {
        return Ok(false);
    };
    let mut producer = None;
    for row in &document.provenance {
        check_cancellation(cancellation)?;
        if row.id == parameter.provenance && producer.replace(row).is_some() {
            return Ok(false);
        }
    }
    let Some(producer) = producer else {
        return Ok(false);
    };
    let native =
        producer.producer_kind == ProducerKind::Parser && producer.tier == AnalysisTier::TierD;
    let derived = project
        && producer.producer_kind == ProducerKind::Derivation
        && producer.tier == AnalysisTier::TierB;
    if !native && !derived
        || parameter.kind != EntityKind::Parameter
        || parameter.language != "typescript"
        || parameter.repository != document.repository
        || parameter.generation != document.generation
        || parameter.tier != producer.tier
        || function.kind != EntityKind::Function
        || function.language != "typescript"
        || function.repository != document.repository
        || function.generation != document.generation
        || function.provenance != parameter.provenance
        || producer.repository != document.repository
        || producer.generation != document.generation
        || producer.language != "typescript"
        || (native && producer.id != envelope.provenance)
        || rootlight_ir::derive_provenance_record_id(producer).ok() != Some(producer.id)
        || !super::contains(function_full, full)
        || !super::contains(function_full, parameter_full)
        || !producer
            .input_sources
            .iter()
            .any(|source| super::contains(source, full))
    {
        return Ok(false);
    }
    let mut definitions = Vec::new();
    let mut function_definitions = Vec::new();
    let mut receivers = Vec::new();
    for site in &document.occurrences {
        check_cancellation(cancellation)?;
        if site.role == OccurrenceRole::Definition
            && site.target
                == (OccurrenceTarget::Resolved {
                    symbol: parameter.id,
                })
        {
            definitions.push(site);
        }
        if site.role == OccurrenceRole::Definition
            && site.target
                == (OccurrenceTarget::Resolved {
                    symbol: function.id,
                })
        {
            function_definitions.push(site);
        }
        if site.role == OccurrenceRole::Reference && site.source.span() == receiver {
            receivers.push(site);
        }
    }
    let [definition] = definitions.as_slice() else {
        return Ok(false);
    };
    let [reference] = receivers.as_slice() else {
        return Ok(false);
    };
    let [function_definition] = function_definitions.as_slice() else {
        return Ok(false);
    };
    // Project name Definitions carry their own source; native Definitions carry
    // the complete declaration. Both still join the same retained Function.
    if function_definition.provenance != function.provenance
        || function_definition.syntax_kind != "typescript.identifier.definition"
        || function_definition.evidence.source.as_ref()
            != Some(if native {
                function_full
            } else {
                &function_definition.source
            })
        || !super::contains(function_full, &function_definition.source)
    {
        return Ok(false);
    }
    let expected_owner = if native { function.id } else { parameter.id };
    let expected_confidence = if native { 900 } else { 850 };
    let receiver_source = SourceRef::new(
        full.repository(),
        full.generation(),
        receiver,
        full.content_hash(),
        None,
    );
    if definition.enclosing != Some(expected_owner)
        || definition.provenance != parameter.provenance
        || definition.syntax_kind != "typescript.identifier.definition"
        || definition.evidence.source.as_ref() != Some(parameter_full)
        || !super::contains(parameter_full, &definition.source)
        || reference.enclosing != Some(function.id)
        || reference.provenance != parameter.provenance
        || reference.syntax_kind != "typescript.identifier.reference"
        || reference.target
            != (OccurrenceTarget::Resolved {
                symbol: parameter.id,
            })
        || reference.confidence.get() != expected_confidence
        || !super::same_source(&reference.source, &receiver_source)
        || reference
            .evidence
            .source
            .as_ref()
            .is_none_or(|source| !super::same_source(source, &receiver_source))
        || reference.syntactic_text_hash != definition.syntactic_text_hash
        || rootlight_ir::derive_occurrence_record_id(reference).ok() != Some(reference.id)
    {
        return Ok(false);
    }
    let mut edges = Vec::new();
    for edge in &document.relations {
        check_cancellation(cancellation)?;
        if edge.subject == RelationEndpoint::Occurrence(reference.id)
            && edge.predicate == RelationPredicate::RefersTo
        {
            edges.push(edge);
        }
    }
    let [edge] = edges.as_slice() else {
        return Ok(false);
    };
    Ok(edge.object == RelationEndpoint::Entity(parameter.id)
        && edge.provenance == reference.provenance
        && edge.confidence == reference.confidence
        && edge.repository == document.repository
        && edge.generation == document.generation
        && edge.evidence_kind == rootlight_ir::EvidenceKind::Derived
        && edge.evidence.derivation.is_empty()
        && edge
            .evidence
            .source
            .as_ref()
            .is_some_and(|source| super::same_source(source, &receiver_source))
        && rootlight_ir::derive_relation_record_id(edge).ok() == Some(edge.id))
}

fn validate<'a>(
    document: &'a NormalizedIrDocument,
    envelope: &ExtensionEnvelope,
    proof: &TypeScriptObjectKeyExpression,
    entities: &BTreeMap<SymbolId, &'a EntityRecord>,
    index: &DocumentIndex<'a>,
) -> Result<(&'a EntityRecord, &'a EntityRecord), FirstSliceError> {
    let field = entities
        .get(&proof.field)
        .copied()
        .ok_or(FirstSliceError::Identity)?;
    let Some(ContainerRef::Entity(owner_id)) = field.container else {
        return Err(FirstSliceError::Identity);
    };
    let owner = entities
        .get(&owner_id)
        .copied()
        .ok_or(FirstSliceError::Identity)?;
    let full = field
        .evidence
        .source
        .as_ref()
        .ok_or(FirstSliceError::Identity)?;
    let outer = owner
        .evidence
        .source
        .as_ref()
        .ok_or(FirstSliceError::Identity)?;
    let file = index
        .files
        .get(&full.span().file())
        .copied()
        .flatten()
        .ok_or(FirstSliceError::Identity)?;
    let definition = index
        .definitions
        .get(&field.id)
        .copied()
        .flatten()
        .ok_or(FirstSliceError::Identity)?;
    let owner_definition = index
        .definitions
        .get(&owner.id)
        .copied()
        .flatten()
        .ok_or(FirstSliceError::Identity)?;
    let provenance = index
        .provenance
        .get(&field.provenance)
        .copied()
        .flatten()
        .ok_or(FirstSliceError::Identity)?;
    if envelope.repository != document.repository
        || envelope.generation != document.generation
        || envelope.provenance != field.provenance
        || envelope.evidence.source.as_ref() != Some(full)
        || field.kind != EntityKind::Field
        || field.language != "typescript"
        || field.repository != document.repository
        || field.generation != document.generation
        || owner.kind != EntityKind::Struct
        || owner.canonical_name != "<object-literal>"
        || owner.provenance != field.provenance
        || full.repository() != document.repository
        || full.generation() != document.generation
        || full.content_hash() != file.content_hash
        || file.repository != document.repository
        || file.generation != document.generation
        || file.language != "typescript"
        || full.span().end_byte() > file.byte_length
        || !strictly_contains(outer, full)
        || definition.source.span() != proof.bracketed_name
        || definition.enclosing != Some(owner.id)
        || !matches!(
            definition.syntax_kind.as_str(),
            OBJECT_COMPUTED | OBJECT_COMPUTED_LITERAL
        )
        || definition.provenance != field.provenance
        || definition.evidence.source.as_ref() != Some(full)
        || owner_definition.syntax_kind != OBJECT
        || provenance.repository != document.repository
        || provenance.generation != document.generation
        || provenance.producer_kind != rootlight_ir::ProducerKind::Parser
        || provenance.language != "typescript"
        || provenance.tier != rootlight_ir::AnalysisTier::TierD
        || !provenance
            .input_sources
            .iter()
            .any(|source| super::contains(source, full))
    {
        return Err(FirstSliceError::Identity);
    }
    Ok((field, owner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_type_shapes::NativeTypeShapes;
    use crate::{FirstSliceService, MAX_RETAINED_SOURCE_BYTES};
    use rootlight_ir::{IrLimits, SourceRef, new_typescript_object_key_expression_envelope};

    fn native() -> NormalizedIrDocument {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("keys.ts"), "const options = source, value = 1; export const object = { [options.attr]: value, ['known']: value };\n").unwrap();
        let cancellation = Cancellation::new();
        let mut service =
            FirstSliceService::new_with_storage(2, MAX_RETAINED_SOURCE_BYTES, None, None).unwrap();
        let receipt = service
            .index_repository(root.path(), &cancellation)
            .unwrap();
        service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap()
            .document()
            .clone()
    }

    fn without_expressions(document: &NormalizedIrDocument) -> NormalizedIrDocument {
        let mut project = document.clone();
        project
            .extensions
            .retain(|envelope| envelope.namespace != TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE);
        project
    }

    #[test]
    fn certified_expressions_are_restored_without_changing_key_uncertainty() {
        let native = native();
        let documents = [native.clone()];
        let cancellation = Cancellation::new();
        let shapes = NativeTypeShapes::collect(&documents, &cancellation).unwrap();
        let restored = shapes
            .retain(
                without_expressions(&native),
                &IrLimits::default(),
                &cancellation,
            )
            .unwrap();
        let expected = native
            .extensions
            .iter()
            .filter(|row| row.namespace == TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE)
            .map(|row| (row.id, row))
            .collect::<BTreeMap<_, _>>();
        let actual = restored
            .extensions
            .iter()
            .filter(|row| row.namespace == TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE)
            .map(|row| (row.id, row))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(expected.len(), 2);
        assert_eq!(actual, expected);
        assert_eq!(restored.skipped_regions, native.skipped_regions);
        assert_eq!(restored.entities, native.entities);
        assert_eq!(restored.occurrences, native.occurrences);
    }

    #[test]
    fn malformed_duplicate_or_unmatched_native_expressions_are_not_retained() {
        for mutation in 0..4 {
            let mut document = native();
            let position = document
                .extensions
                .iter()
                .position(|row| row.namespace == TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE)
                .unwrap();
            match mutation {
                0 => document.extensions[position].payload.push(' '),
                1 => document
                    .extensions
                    .push(document.extensions[position].clone()),
                2 => {
                    let envelope = &document.extensions[position];
                    let mut proof =
                        decode_typescript_object_key_expression_envelope(envelope).unwrap();
                    proof.field = SymbolId::from_bytes([8; 20]);
                    document.extensions[position] = new_typescript_object_key_expression_envelope(
                        document.repository,
                        document.generation,
                        envelope.provenance,
                        envelope.evidence.source.clone().unwrap(),
                        &proof,
                    )
                    .unwrap();
                }
                3 => {
                    let envelope = &document.extensions[position];
                    let proof = decode_typescript_object_key_expression_envelope(envelope).unwrap();
                    let full = envelope.evidence.source.as_ref().unwrap();
                    let stale = SourceRef::new(
                        full.repository(),
                        full.generation(),
                        full.span(),
                        rootlight_ids::content_hash(b"stale"),
                        None,
                    );
                    document.extensions[position] = new_typescript_object_key_expression_envelope(
                        document.repository,
                        document.generation,
                        envelope.provenance,
                        stale,
                        &proof,
                    )
                    .unwrap();
                }
                _ => unreachable!(),
            }
            assert!(
                NativeTypeShapes::collect(&[document], &Cancellation::new()).is_err(),
                "mutation {mutation}"
            );
        }
    }

    #[test]
    fn project_conflicts_stale_sources_and_extension_limits_refuse_retention() {
        let native = native();
        let documents = [native.clone()];
        let cancellation = Cancellation::new();
        let shapes = NativeTypeShapes::collect(&documents, &cancellation).unwrap();
        let mut conflicting = without_expressions(&native);
        let mut forged = native
            .extensions
            .iter()
            .find(|row| row.namespace == TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE)
            .unwrap()
            .clone();
        forged.payload.push(' ');
        conflicting.extensions.push(forged);
        assert!(
            shapes
                .retain(conflicting, &IrLimits::default(), &cancellation)
                .is_err()
        );
        let mut stale = without_expressions(&native);
        stale.files[0].content_hash = rootlight_ids::content_hash(b"stale project source");
        assert!(
            shapes
                .retain(stale, &IrLimits::default(), &cancellation)
                .is_err()
        );
        let project = without_expressions(&native);
        let mut limits = IrLimits::default();
        limits.max_extensions = project.extensions.len();
        assert!(shapes.retain(project, &limits, &cancellation).is_err());
    }
}
