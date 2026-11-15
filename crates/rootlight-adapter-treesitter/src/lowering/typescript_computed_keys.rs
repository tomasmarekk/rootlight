//! Local unique-symbol certificates bind existing source-owned computed Fields.
//! Only retained exact proof and graph witnesses discharge a property's key gap.

use super::*;
use rootlight_ir::{TypeScriptComputedKeyBinding, new_typescript_computed_key_binding_envelope};

pub(super) fn reference(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Occurrence
        && fact.syntax_kind().as_str() == "typescript.computed_unique_symbol_key.reference"
}

pub(super) fn reserved_reference(fact: &SyntaxFact) -> bool {
    reference(fact)
        || (fact.kind() == SyntaxFactKind::Occurrence
            && fact.syntax_kind().as_str() == "typescript.computed_source_key.reference")
}

pub(super) fn metadata(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && matches!(
            fact.syntax_kind().as_str(),
            "typescript.unique_symbol_const.signature"
                | "typescript.unique_symbol_type.signature"
                | "typescript.computed_unique_symbol_target.signature"
        )
}

struct Binding {
    payload: TypeScriptComputedKeyBinding,
    property: SourceRef,
}

#[derive(Default)]
pub(super) struct Bindings {
    // Partial extension capacity must select a deterministic source-order subset.
    by_reference: Vec<(u64, Binding)>,
}

impl Bindings {
    pub(super) fn new(
        lowering: &Lowering<'_, '_>,
        materialized: &HashMap<u64, MaterializedEntity>,
        cancellation: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let facts = lowering.coordinates.facts();
        let full = lowering
            .source_view
            .projected_span(lowering.full_source.span())?;
        let mut result = Self::default();
        for (index, fact) in facts.iter().enumerate() {
            check_periodically(index, cancellation)?;
            if !reference(fact) {
                continue;
            }
            let Some(proof) = rootlight_adapter_sdk::typescript_local_computed_key_evidence(
                facts,
                full,
                fact,
                cancellation,
            )?
            else {
                continue;
            };
            let Some(variable) = materialized.get(&proof.target_local_id) else {
                continue;
            };
            let expected_variable = lowering.source_for_span(proof.declaration)?;
            if variable.record.kind != EntityKind::Variable
                || variable.record.language != "typescript"
                || variable.definition_local_id != Some(proof.target_definition_local_id)
                || variable.record.evidence.source.as_ref() != Some(&expected_variable)
                || lowering.text_for_span(proof.key_use)?
                    != lowering.text_for_span(proof.declaration_name)?
                || lowering.text_for_span(proof.unique_symbol_annotation)? != "unique symbol"
                || variable.record.canonical_name
                    != lowering.text_for_span(proof.declaration_name)?
            {
                continue;
            }
            let mut member = None;
            let mut ambiguous = false;
            for (index, definition) in facts.iter().enumerate() {
                check_periodically(index, cancellation)?;
                if definition.kind() != SyntaxFactKind::Occurrence
                    || definition.syntax_kind().as_str()
                        != "typescript.computed_source_field.definition"
                    || !typescript_type_shapes::contains(definition.span(), fact.span())
                {
                    continue;
                }
                let Some(declaration) = definition
                    .parent()
                    .and_then(|id| typescript_type_shapes::lookup(facts, id))
                else {
                    continue;
                };
                let Some(field) = materialized.get(&declaration.local_id()) else {
                    continue;
                };
                let property = lowering.source_for_span(declaration.span())?;
                if !typescript_computed_fields::field(declaration)
                    || field.record.kind != EntityKind::Field
                    || field.record.flags != [EntityFlag::Synthetic]
                    || field.record.canonical_name != "<computed-property>"
                    || field.definition_local_id != Some(definition.local_id())
                    || field.record.evidence.source.as_ref() != Some(&property)
                    || proof.declaration.end_byte() > declaration.span().start_byte()
                    || definition.span().start_byte() >= fact.span().start_byte()
                    || fact.span().end_byte() >= definition.span().end_byte()
                {
                    continue;
                }
                if member.is_some() {
                    ambiguous = true;
                    break;
                }
                member = Some((field, definition, property));
            }
            let Some((field, name, property)) = member.filter(|_| !ambiguous) else {
                continue;
            };
            let payload = TypeScriptComputedKeyBinding {
                field: field.record.id,
                target: variable.record.id,
                bracketed_name: lowering.coordinates.physical(name.span())?,
                key_use: lowering.coordinates.physical(proof.key_use)?,
                declaration: lowering.coordinates.physical(proof.declaration)?,
                declaration_name: lowering.coordinates.physical(proof.declaration_name)?,
                unique_symbol_annotation: lowering
                    .coordinates
                    .physical(proof.unique_symbol_annotation)?,
            };
            result
                .by_reference
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            result
                .by_reference
                .push((fact.local_id(), Binding { payload, property }));
        }
        Ok(result)
    }

    pub(super) fn bind(
        &self,
        fact: &SyntaxFact,
        occurrence: &mut OccurrenceRecord,
    ) -> Result<Option<SymbolId>, AdapterError> {
        let Some(binding) = self
            .by_reference
            .binary_search_by_key(&fact.local_id(), |(id, _)| *id)
            .ok()
            .map(|index| &self.by_reference[index].1)
        else {
            return Ok(None);
        };
        if occurrence.role != OccurrenceRole::Reference
            || occurrence.source.span() != binding.payload.key_use
        {
            return Ok(None);
        }
        occurrence.target = OccurrenceTarget::Resolved {
            symbol: binding.payload.target,
        };
        occurrence.id = derive_occurrence_record_id(occurrence)
            .map_err(|_| provider_failure("typescript-computed-key-reference-identity"))?;
        Ok(Some(binding.payload.target))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "optional proof admission and exact source-gap removal share existing cumulative output budgets"
    )]
    pub(super) fn retain_proofs(
        &self,
        lowering: &Lowering<'_, '_>,
        provenance: FactId,
        occurrences: &BTreeMap<FactId, OccurrenceRecord>,
        relations: &BTreeMap<FactId, RelationRecord>,
        extensions: &mut BTreeMap<FactId, ExtensionEnvelope>,
        extension_bytes: &mut usize,
        skipped: &mut BTreeMap<FactId, SkippedRegion>,
        cancellation: &Cancellation,
    ) -> Result<(), AdapterError> {
        for (_, binding) in &self.by_reference {
            cancellation.check()?;
            let mut keys = occurrences.values().filter(|key| {
                key.role == OccurrenceRole::Reference
                    && key.syntax_kind == "typescript.computed_unique_symbol_key.reference"
                    && key.source.span() == binding.payload.key_use
                    && key.target
                        == OccurrenceTarget::Resolved {
                            symbol: binding.payload.target,
                        }
            });
            let Some(key) = keys.next() else { continue };
            if keys.next().is_some() {
                continue;
            }
            let edge = lexical_reference_relation(key, binding.payload.target)?;
            if relations.get(&edge.id) != Some(&edge) {
                continue;
            }
            let Ok(envelope) = new_typescript_computed_key_binding_envelope(
                lowering.full_source.repository(),
                lowering.full_source.generation(),
                provenance,
                binding.property.clone(),
                &binding.payload,
            ) else {
                continue;
            };
            if insert_optional_extension(
                envelope,
                extensions,
                extension_bytes,
                lowering.request.limits().ir(),
            )? {
                // The source Field can outlive optional proof admission. Removing
                // its semantic gap is authorized only after the proof is retained.
                skipped.retain(|_, gap| {
                    !(gap.domain == FactDomain::Relations
                        && gap.reason == SkippedRegionReason::UnsupportedConstruct
                        && gap.detail == typescript_computed_fields::KEY_GAP
                        && gap.provenance == provenance
                        && gap.source == binding.property
                        && gap.evidence.source.as_ref() == Some(&binding.property))
                });
            }
        }
        Ok(())
    }
}
