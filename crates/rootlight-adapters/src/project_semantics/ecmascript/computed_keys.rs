//! Certified local computed keys resolve only through their retained Variable.

use super::*;
use rootlight_adapter_sdk::TypeScriptLocalComputedKeyEvidence;
use rootlight_ir::{SYMBOL_IDENTITY_CLAIM_NAMESPACE, decode_symbol_identity_claim_envelope};

pub(in crate::project_semantics) fn is_reference(label: &str) -> bool {
    label == "typescript.computed_unique_symbol_key.reference"
}

pub(in crate::project_semantics) fn resolve(
    builder: &ProjectFactsBuilder<'_, '_, '_>,
) -> Result<BTreeMap<SourceSpan, Option<SymbolId>>, AdapterError> {
    let mut targets = BTreeMap::new();
    for parsed in &builder.parsed {
        let full = parsed.input.source().source_ref().span();
        for (index, reference) in parsed.facts.iter().enumerate() {
            check_periodically(index, builder.cancellation)?;
            if !is_reference(reference.syntax_kind().as_str()) {
                continue;
            }
            let evidence = rootlight_adapter_sdk::typescript_local_computed_key_evidence(
                &parsed.facts,
                full,
                reference,
                builder.cancellation,
            )?;
            let target = match evidence {
                Some(evidence) => materialized_target(builder, parsed.input, evidence)?,
                None => None,
            };
            // Duplicate certificates cannot recover a target through a spelling lookup.
            if targets.insert(reference.span(), target).is_some() {
                targets.insert(reference.span(), None);
            }
        }
    }
    Ok(targets)
}

fn materialized_target(
    builder: &ProjectFactsBuilder<'_, '_, '_>,
    input: &ProjectSourceInput<'_>,
    evidence: TypeScriptLocalComputedKeyEvidence,
) -> Result<Option<SymbolId>, AdapterError> {
    let file = input.source().source_ref().span().file();
    let mut drafts = builder
        .declarations
        .iter()
        .filter(|draft| draft.file == file && draft.local_id == evidence.target_local_id);
    let Some(draft) = drafts.next() else {
        return Ok(None);
    };
    let declaration = source_for_span(input, evidence.declaration);
    if drafts.next().is_some()
        || draft.kind != EntityKind::Variable
        || draft.synthetic
        || draft.span != evidence.declaration
        || draft.source != declaration
    {
        return Ok(None);
    }
    let definition = source_for_span(input, evidence.declaration_name);
    let key = source_for_span(input, evidence.key_use);
    let mut own_definitions = 0usize;
    let mut key_references = 0usize;
    for (index, occurrence) in builder.occurrences.iter().enumerate() {
        check_periodically(index, builder.cancellation)?;
        if occurrence.source == definition {
            if occurrence.role != OccurrenceRole::Definition
                || occurrence.enclosing_declaration != Some(draft.local_id)
                || occurrence.name != draft.name
            {
                return Ok(None);
            }
            own_definitions += 1;
        }
        if occurrence.source == key && is_reference(&occurrence.syntax_kind) {
            if occurrence.role != OccurrenceRole::Reference || occurrence.name != draft.name {
                return Ok(None);
            }
            key_references += 1;
        }
    }
    if own_definitions != 1 || key_references != 1 {
        return Ok(None);
    }
    let Some(symbol) = builder
        .symbol_by_declaration
        .get(&(file, draft.local_id))
        .copied()
    else {
        return Ok(None);
    };
    let Some(module) = builder.module_by_file.get(&file).copied() else {
        return Ok(None);
    };
    Ok(valid_variable(
        &builder.records,
        symbol,
        module,
        &draft.name,
        &declaration,
        builder.cancellation,
    )?
    .then_some(symbol))
}

fn valid_variable(
    records: &[IrRecord],
    symbol: SymbolId,
    module: SymbolId,
    name: &str,
    declaration: &SourceRef,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let mut actual = None;
    let mut claim_envelope = None;
    for (index, record) in records.iter().enumerate() {
        check_periodically(index, cancellation)?;
        match record {
            IrRecord::Entity(entity) if entity.id == symbol => {
                if actual.replace(entity).is_some() {
                    return Ok(false);
                }
            }
            IrRecord::Extension(envelope)
                if envelope.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE
                    && envelope.evidence.derivation == [FactRef::Entity(symbol)]
                    && claim_envelope.replace(envelope).is_some() =>
            {
                return Ok(false);
            }
            _ => {}
        }
    }
    let (Some(actual), Some(envelope)) = (actual, claim_envelope) else {
        return Ok(false);
    };
    if actual.kind != EntityKind::Variable
        || actual.language != "typescript"
        || actual.repository != declaration.repository()
        || actual.generation != declaration.generation()
        || actual.canonical_name != name
        || actual.flags.contains(&EntityFlag::Synthetic)
        || actual.container != Some(ContainerRef::Entity(module))
        || actual.evidence.source.as_ref() != Some(declaration)
        || envelope.repository != actual.repository
        || envelope.generation != actual.generation
        || envelope.provenance != actual.provenance
        || envelope.evidence.source != actual.evidence.source
    {
        return Ok(false);
    }
    let Ok(claim) = decode_symbol_identity_claim_envelope(envelope) else {
        return Ok(false);
    };
    Ok(claim.symbol == symbol
        && claim.derived_symbol() == symbol
        && claim.repository == actual.repository
        && claim.language == actual.language
        && claim.kind == actual.kind
        && claim.container == actual.container
        && claim.declared_identity == actual.canonical_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_cancel::CancellationReason;
    use rootlight_ids::{GenerationId, RepositoryId};

    #[test]
    fn local_computed_keys_require_the_materialized_variable_and_claim() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let module = SymbolId::from_bytes([4; 20]);
        let provenance = FactId::from_bytes([5; 20]);
        let source = |start, end| {
            SourceRef::new(
                repository,
                generation,
                SourceSpan::new(file, start, end).unwrap(),
                content_hash(b"source"),
                None,
            )
        };
        let bundle = |name: &str, full: &SourceRef| {
            let mut claim = SymbolIdentityClaim {
                symbol: SymbolId::from_bytes([0; 20]),
                repository,
                language: "typescript".into(),
                kind: EntityKind::Variable,
                container: Some(ContainerRef::Entity(module)),
                container_identity: module.as_bytes().to_vec(),
                declared_identity: name.into(),
                signature_discriminator: Vec::new(),
                build_context_discriminator: Vec::new(),
            };
            claim.symbol = claim.derived_symbol();
            let entity = EntityRecord {
                id: claim.symbol,
                repository,
                generation,
                kind: EntityKind::Variable,
                language: "typescript".into(),
                tier: STRUCTURAL_TIER,
                canonical_name: name.into(),
                display_name: name.into(),
                qualified_name: name.into(),
                container: claim.container,
                visibility: EntityVisibility::Public,
                flags: Vec::new(),
                provenance,
                evidence: direct_evidence(full.clone()),
            };
            let envelope =
                new_symbol_identity_claim_envelope(&claim, generation, provenance, full.clone())
                    .unwrap();
            (
                claim.symbol,
                [IrRecord::Entity(entity), IrRecord::Extension(envelope)],
            )
        };
        let broken_source = source(0, 40);
        let healthy_source = source(60, 100);
        let (broken, first) = bundle("Key", &broken_source);
        let (healthy, second) = bundle("Healthy", &healthy_source);
        let original = [first, second].concat();
        let check = |records: &[IrRecord], symbol, name, full| {
            valid_variable(records, symbol, module, name, full, &Cancellation::new()).unwrap()
        };
        assert!(check(&original, broken, "Key", &broken_source));
        for mode in [
            "missing-variable",
            "wrong-kind",
            "wrong-full",
            "wrong-container",
            "duplicate-variable",
            "missing-claim",
            "wrong-claim",
        ] {
            let mut records = original.clone();
            match mode {
                "missing-variable" => {
                    records.remove(0);
                }
                "duplicate-variable" => records.push(original[0].clone()),
                "missing-claim" => {
                    records.remove(1);
                }
                "wrong-claim" => {
                    if let IrRecord::Extension(envelope) = &mut records[1] {
                        envelope.provenance = FactId::from_bytes([9; 20]);
                    }
                }
                _ => {
                    if let IrRecord::Entity(entity) = &mut records[0] {
                        match mode {
                            "wrong-kind" => entity.kind = EntityKind::Function,
                            "wrong-full" => entity.evidence = direct_evidence(source(1, 40)),
                            "wrong-container" => entity.container = Some(ContainerRef::File(file)),
                            _ => unreachable!(),
                        }
                    }
                }
            }
            assert!(!check(&records, broken, "Key", &broken_source), "{mode}");
            assert!(
                check(&records, healthy, "Healthy", &healthy_source),
                "{mode}: healthy binding survives"
            );
        }
        let cancelled = Cancellation::new();
        assert!(cancelled.cancel(CancellationReason::ClientRequest));
        assert!(matches!(
            valid_variable(&original, broken, module, "Key", &broken_source, &cancelled),
            Err(AdapterError::Cancelled { .. })
        ));
    }
}
