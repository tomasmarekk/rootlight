//! Retains native source-expression witnesses after certified shape reconciliation.
//! Their unevaluated state grants no key identity and never removes key gaps.

use std::collections::{BTreeMap, BTreeSet};

use rootlight_ids::SymbolId;
use rootlight_ir::{
    ContainerRef, EntityKind, EntityRecord, ExtensionEnvelope, NormalizedIrDocument,
    TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE, TypeScriptObjectKeyExpression,
    decode_typescript_object_key_expression_envelope,
};

use super::{
    Cancellation, DocumentIndex, FirstSliceError, FirstSliceResource, OBJECT, OBJECT_COMPUTED,
    OBJECT_COMPUTED_LITERAL, check_cancellation, checked_resource_length, strictly_contains,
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
        let missing = self.expressions.len() - found.len();
        checked_resource_length(
            project.extensions.len(),
            missing,
            limits.max_extensions,
            FirstSliceResource::Extensions,
        )?;
        checked_resource_length(
            super::super::normalized_record_count(project)?,
            missing,
            limits.max_total_records,
            FirstSliceResource::Records,
        )?;
        let mut payload_bytes = super::super::extension_payload_bytes(project.extensions.iter())?;
        for expression in self
            .expressions
            .values()
            .filter(|expression| !found.contains(&expression.proof.field))
        {
            check_cancellation(cancellation)?;
            checked_resource_length(
                0,
                expression.envelope.payload.len(),
                limits.max_extension_payload_bytes,
                FirstSliceResource::ExtensionBytes,
            )?;
            payload_bytes = checked_resource_length(
                payload_bytes,
                expression.envelope.payload.len(),
                limits.max_total_extension_bytes,
                FirstSliceResource::ExtensionBytes,
            )?;
        }
        check_cancellation(cancellation)?;
        project
            .extensions
            .try_reserve_exact(missing)
            .map_err(|_| FirstSliceError::Limits)?;
        project.extensions.extend(
            self.expressions
                .values()
                .filter(|expression| !found.contains(&expression.proof.field))
                .map(|expression| expression.envelope.clone()),
        );
        Ok(())
    }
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
