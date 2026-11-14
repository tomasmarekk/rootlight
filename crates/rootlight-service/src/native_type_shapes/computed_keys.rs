//! Validates local computed-key certificates across native/project reconciliation.
//! Field source identities stay unchanged; project Reference identities may differ
//! while their exact source, lexical owner and proved target must agree.

use std::collections::BTreeMap;

use rootlight_ids::SymbolId;
use rootlight_ir::{
    EntityFlag, EntityKind, EntityRecord, ExtensionEnvelope, NormalizedIrDocument,
    OccurrenceRecord, OccurrenceRole, OccurrenceTarget, RelationEndpoint, RelationPredicate,
    RelationRecord, SourceRef, TYPESCRIPT_COMPUTED_KEY_BINDING_NAMESPACE,
    TypeScriptComputedKeyBinding, decode_typescript_computed_key_binding_envelope,
};

use super::{
    COMPUTED, Cancellation, FirstSliceError, FirstSliceResource, KEY_GAP, check_cancellation,
    checked_resource_length, contains, own_definition, same_source, validate_claim,
};

const KEY_REFERENCE: &str = "typescript.computed_unique_symbol_key.reference";

struct Binding<'a> {
    envelope: &'a ExtensionEnvelope,
    proof: TypeScriptComputedKeyBinding,
    target: &'a EntityRecord,
    definition: &'a OccurrenceRecord,
    reference: &'a OccurrenceRecord,
}

#[derive(Default)]
pub(super) struct KeyBindings<'a> {
    bindings: BTreeMap<SymbolId, Binding<'a>>,
}

impl<'a> KeyBindings<'a> {
    pub(super) fn collect(
        &mut self,
        document: &'a NormalizedIrDocument,
        cancellation: &Cancellation,
    ) -> Result<(), FirstSliceError> {
        for envelope in &document.extensions {
            check_cancellation(cancellation)?;
            if envelope.namespace != TYPESCRIPT_COMPUTED_KEY_BINDING_NAMESPACE {
                continue;
            }
            let proof = decode_typescript_computed_key_binding_envelope(envelope)
                .map_err(|_| FirstSliceError::Identity)?;
            let field = entity(document, proof.field)?;
            let target = entity(document, proof.target)?;
            let definition = own_definition(document, target)?;
            let full = field
                .evidence
                .source
                .as_ref()
                .ok_or(FirstSliceError::Identity)?;
            let target_full = target
                .evidence
                .source
                .as_ref()
                .ok_or(FirstSliceError::Identity)?;
            let field_definition = own_definition(document, field)?;
            if field.kind != EntityKind::Field
                || field.flags != [EntityFlag::Synthetic]
                || field.canonical_name != "<computed-property>"
                || field_definition.syntax_kind != COMPUTED
                || field_definition.source.span() != proof.bracketed_name
                || envelope.repository != document.repository
                || envelope.generation != document.generation
                || envelope.provenance != field.provenance
                || envelope.evidence.source.as_ref() != Some(full)
                || target.kind != EntityKind::Variable
                || target.language != "typescript"
                || target.flags.contains(&EntityFlag::Synthetic)
                || target.repository != document.repository
                || target.generation != document.generation
                || target.provenance != field.provenance
                || target_full.span() != proof.declaration
                || !same_file(full, target_full)
                || definition.syntax_kind != "typescript.identifier.definition"
                || definition.source.span() != proof.declaration_name
                || definition.provenance != target.provenance
                || definition.evidence.source.as_ref() != Some(target_full)
                || !contains(target_full, &definition.source)
            {
                return Err(FirstSliceError::Identity);
            }
            validate_claim(document, target)?;
            let reference = key_reference(document, &proof)?;
            if reference.provenance != field.provenance || !contains(full, &reference.source) {
                return Err(FirstSliceError::Identity);
            }
            key_edge(document, reference, proof.target)?;
            if self
                .bindings
                .insert(
                    proof.field,
                    Binding {
                        envelope,
                        proof,
                        target,
                        definition,
                        reference,
                    },
                )
                .is_some()
            {
                return Err(FirstSliceError::Identity);
            }
        }
        Ok(())
    }

    pub(super) fn contains(&self, field: SymbolId) -> bool {
        self.bindings.contains_key(&field)
    }

    pub(super) fn validate_project(
        &self,
        project: &NormalizedIrDocument,
        cancellation: &Cancellation,
    ) -> Result<(), FirstSliceError> {
        for binding in self.bindings.values() {
            check_cancellation(cancellation)?;
            let target = entity(project, binding.proof.target)?;
            let definition = own_definition(project, target)?;
            let full = binding
                .target
                .evidence
                .source
                .as_ref()
                .ok_or(FirstSliceError::Identity)?;
            if target.kind != EntityKind::Variable
                || target.language != binding.target.language
                || target.canonical_name != binding.target.canonical_name
                || target.container != binding.target.container
                || target.flags.contains(&EntityFlag::Synthetic)
                || target.repository != binding.target.repository
                || target.generation != binding.target.generation
                || !same_source(&definition.source, &binding.definition.source)
                || target.evidence.source.as_ref().is_none_or(|source| {
                    !contains(full, source) || !contains(source, &definition.source)
                })
            {
                return Err(FirstSliceError::Identity);
            }
            validate_claim(project, target)?;
            let reference = key_reference(project, &binding.proof)?;
            if !same_source(&reference.source, &binding.reference.source)
                || reference.enclosing != binding.reference.enclosing
                || reference.syntactic_text_hash != binding.reference.syntactic_text_hash
            {
                return Err(FirstSliceError::Identity);
            }
            key_edge(project, reference, target.id)?;
        }
        Ok(())
    }

    pub(super) fn retain(
        &self,
        project: &mut NormalizedIrDocument,
        limits: &rootlight_ir::IrLimits,
        cancellation: &Cancellation,
    ) -> Result<(), FirstSliceError> {
        self.validate_project(project, cancellation)?;
        for envelope in &project.extensions {
            check_cancellation(cancellation)?;
            if envelope.namespace == TYPESCRIPT_COMPUTED_KEY_BINDING_NAMESPACE
                && !self
                    .bindings
                    .values()
                    .any(|binding| binding.envelope == envelope)
            {
                return Err(FirstSliceError::Identity);
            }
        }
        let mut missing = Vec::new();
        missing
            .try_reserve_exact(self.bindings.len())
            .map_err(|_| FirstSliceError::Limits)?;
        for binding in self.bindings.values() {
            check_cancellation(cancellation)?;
            if project.skipped_regions.iter().any(|gap| {
                gap.detail == KEY_GAP
                    && binding
                        .envelope
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|full| same_source(full, &gap.source))
            }) {
                return Err(FirstSliceError::Identity);
            }
            if !project
                .extensions
                .iter()
                .any(|envelope| envelope == binding.envelope)
            {
                missing.push(binding.envelope);
            }
        }
        checked_resource_length(
            project.extensions.len(),
            missing.len(),
            limits.max_extensions,
            FirstSliceResource::Extensions,
        )?;
        checked_resource_length(
            super::super::normalized_record_count(project)?,
            missing.len(),
            limits.max_total_records,
            FirstSliceResource::Records,
        )?;
        let mut payload_bytes = super::super::extension_payload_bytes(project.extensions.iter())?;
        for envelope in &missing {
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
        project
            .extensions
            .try_reserve_exact(missing.len())
            .map_err(|_| FirstSliceError::Limits)?;
        project.extensions.extend(missing.into_iter().cloned());
        Ok(())
    }
}

fn entity(
    document: &NormalizedIrDocument,
    symbol: SymbolId,
) -> Result<&EntityRecord, FirstSliceError> {
    let mut values = document
        .entities
        .iter()
        .filter(|entity| entity.id == symbol);
    let value = values.next().ok_or(FirstSliceError::Identity)?;
    if values.next().is_some() {
        return Err(FirstSliceError::Identity);
    }
    Ok(value)
}

fn key_reference<'a>(
    document: &'a NormalizedIrDocument,
    proof: &TypeScriptComputedKeyBinding,
) -> Result<&'a OccurrenceRecord, FirstSliceError> {
    let mut references = document.occurrences.iter().filter(|site| {
        site.role == OccurrenceRole::Reference && site.source.span() == proof.key_use
    });
    let reference = references.next().ok_or(FirstSliceError::Identity)?;
    if references.next().is_some()
        || reference.syntax_kind != KEY_REFERENCE
        || reference.target
            != (OccurrenceTarget::Resolved {
                symbol: proof.target,
            })
        || reference.repository != document.repository
        || reference.generation != document.generation
        || reference.file != proof.key_use.file()
        || reference
            .evidence
            .source
            .as_ref()
            .is_none_or(|source| !same_source(source, &reference.source))
    {
        return Err(FirstSliceError::Identity);
    }
    Ok(reference)
}

fn key_edge<'a>(
    document: &'a NormalizedIrDocument,
    reference: &OccurrenceRecord,
    target: SymbolId,
) -> Result<&'a RelationRecord, FirstSliceError> {
    let mut edges = document.relations.iter().filter(|edge| {
        edge.predicate == RelationPredicate::RefersTo
            && edge.subject == RelationEndpoint::Occurrence(reference.id)
    });
    let edge = edges.next().ok_or(FirstSliceError::Identity)?;
    if edges.next().is_some()
        || edge.object != RelationEndpoint::Entity(target)
        || edge.repository != document.repository
        || edge.generation != document.generation
        || edge.provenance != reference.provenance
        || edge
            .evidence
            .source
            .as_ref()
            .is_none_or(|source| !same_source(source, &reference.source))
    {
        return Err(FirstSliceError::Identity);
    }
    Ok(edge)
}

fn same_file(left: &SourceRef, right: &SourceRef) -> bool {
    left.repository() == right.repository()
        && left.generation() == right.generation()
        && left.content_hash() == right.content_hash()
        && left.span().file() == right.span().file()
}
