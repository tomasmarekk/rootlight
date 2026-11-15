//! Keeps written spreads only with their certified native object owner.
//! Unexpanded operands retain source structure without inventing copied Fields.

use std::collections::{BTreeMap, BTreeSet};

use rootlight_ids::SymbolId;
use rootlight_ir::{
    EntityKind, EntityRecord, ExtensionEnvelope, FactDomain, NormalizedIrDocument, SourceSpan,
    TYPESCRIPT_OBJECT_SPREAD_NAMESPACE, TypeScriptObjectSpread,
    decode_typescript_object_spread_envelope,
};

use super::{
    Cancellation, DocumentIndex, FirstSliceError, FirstSliceResource, OBJECT, check_cancellation,
    checked_resource_length, strictly_contains,
};

struct Spread<'a> {
    envelope: &'a ExtensionEnvelope,
    proof: TypeScriptObjectSpread,
    object: &'a EntityRecord,
}

#[derive(Default)]
pub(super) struct ObjectSpreads<'a> {
    spreads: BTreeMap<SourceSpan, Spread<'a>>,
}

impl<'a> ObjectSpreads<'a> {
    pub(super) fn collect(
        &mut self,
        document: &'a NormalizedIrDocument,
        certified_objects: &BTreeMap<SymbolId, &'a EntityRecord>,
        index: &DocumentIndex<'a>,
        cancellation: &Cancellation,
    ) -> Result<(), FirstSliceError> {
        for envelope in &document.extensions {
            check_cancellation(cancellation)?;
            if envelope.namespace != TYPESCRIPT_OBJECT_SPREAD_NAMESPACE {
                continue;
            }
            let proof = decode_typescript_object_spread_envelope(envelope)
                .map_err(|_| FirstSliceError::Identity)?;
            let object = validate(
                document,
                envelope,
                &proof,
                certified_objects,
                index,
                cancellation,
            )?;
            let full = envelope
                .evidence
                .source
                .as_ref()
                .ok_or(FirstSliceError::Identity)?;
            if self
                .spreads
                .insert(
                    full.span(),
                    Spread {
                        envelope,
                        proof,
                        object,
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
            if envelope.namespace != TYPESCRIPT_OBJECT_SPREAD_NAMESPACE {
                continue;
            }
            decode_typescript_object_spread_envelope(envelope)
                .map_err(|_| FirstSliceError::Identity)?;
            let full = envelope
                .evidence
                .source
                .as_ref()
                .ok_or(FirstSliceError::Identity)?;
            if self
                .spreads
                .get(&full.span())
                .is_none_or(|expected| expected.envelope != envelope || !found.insert(full.span()))
            {
                return Err(FirstSliceError::Identity);
            }
        }
        if self.spreads.is_empty() {
            return Ok(());
        }
        let mut expected_objects = BTreeMap::new();
        for spread in self.spreads.values() {
            check_cancellation(cancellation)?;
            expected_objects.insert(spread.object.id, spread.object);
        }
        let mut objects = BTreeMap::new();
        for object in &project.entities {
            check_cancellation(cancellation)?;
            if let Some(expected) = expected_objects.get(&object.id)
                && (*expected != object || objects.insert(object.id, object).is_some())
            {
                return Err(FirstSliceError::Identity);
            }
        }
        if objects.len() != expected_objects.len() {
            return Err(FirstSliceError::Identity);
        }
        let index = DocumentIndex::new(project, cancellation)?;
        for spread in self.spreads.values() {
            check_cancellation(cancellation)?;
            validate(
                project,
                spread.envelope,
                &spread.proof,
                &objects,
                &index,
                cancellation,
            )?;
        }
        let missing = self.spreads.len() - found.len();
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
        let mut bytes = super::super::extension_payload_bytes(project.extensions.iter())?;
        for (_, spread) in self
            .spreads
            .iter()
            .filter(|(span, _)| !found.contains(span))
        {
            check_cancellation(cancellation)?;
            checked_resource_length(
                0,
                spread.envelope.payload.len(),
                limits.max_extension_payload_bytes,
                FirstSliceResource::ExtensionBytes,
            )?;
            bytes = checked_resource_length(
                bytes,
                spread.envelope.payload.len(),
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
            self.spreads
                .iter()
                .filter(|(span, _)| !found.contains(span))
                .map(|(_, spread)| spread.envelope.clone()),
        );
        Ok(())
    }
}

fn validate<'a>(
    document: &'a NormalizedIrDocument,
    envelope: &ExtensionEnvelope,
    proof: &TypeScriptObjectSpread,
    objects: &BTreeMap<SymbolId, &'a EntityRecord>,
    index: &DocumentIndex<'a>,
    cancellation: &Cancellation,
) -> Result<&'a EntityRecord, FirstSliceError> {
    let object = objects
        .get(&proof.object)
        .copied()
        .ok_or(FirstSliceError::Identity)?;
    let full = envelope
        .evidence
        .source
        .as_ref()
        .ok_or(FirstSliceError::Identity)?;
    let outer = object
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
        .get(&object.id)
        .copied()
        .flatten()
        .ok_or(FirstSliceError::Identity)?;
    let producer = index
        .provenance
        .get(&object.provenance)
        .copied()
        .flatten()
        .ok_or(FirstSliceError::Identity)?;
    if envelope.repository != document.repository
        || envelope.generation != document.generation
        || envelope.provenance != object.provenance
        || !strictly_contains(outer, full)
        || object.kind != EntityKind::Struct
        || object.canonical_name != "<object-literal>"
        || object.repository != document.repository
        || object.generation != document.generation
        || full.repository() != document.repository
        || full.generation() != document.generation
        || full.content_hash() != file.content_hash
        || full.span().end_byte() > file.byte_length
        || file.repository != document.repository
        || file.generation != document.generation
        || file.language != "typescript"
        || definition.syntax_kind != OBJECT
        || definition.source != *outer
        || definition.evidence.source.as_ref() != Some(outer)
        || definition.provenance != object.provenance
        || producer.repository != document.repository
        || producer.generation != document.generation
        || producer.producer_kind != rootlight_ir::ProducerKind::Parser
        || producer.language != "typescript"
        || !producer
            .input_sources
            .iter()
            .any(|source| super::contains(source, full))
    {
        return Err(FirstSliceError::Identity);
    }
    for gap in &document.skipped_regions {
        check_cancellation(cancellation)?;
        if gap.domain == FactDomain::Entities
            && gap.detail == "typescript-object-member-structure-unavailable"
            && super::same_source(&gap.source, full)
        {
            return Err(FirstSliceError::Identity);
        }
    }
    Ok(object)
}
