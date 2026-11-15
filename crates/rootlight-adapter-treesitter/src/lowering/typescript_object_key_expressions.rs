//! Retain the written expression of a computed object key independently of its value.
//! Native Field, Definition, owner and identity evidence must all survive before
//! source-expression metadata is admitted; no key-identity gap is discharged.

use rootlight_ir::{
    TypeScriptObjectKeyExpression, TypeScriptObjectKeyValue,
    new_typescript_object_key_expression_envelope,
};

use super::*;

const EXPRESSION: &str = "typescript.source_object_key_expression.signature";

pub(super) fn metadata(fact: &SyntaxFact) -> bool {
    fact.syntax_kind().as_str() == EXPRESSION
}

pub(super) struct Output<'a> {
    pub(super) provenance: FactId,
    pub(super) entities: &'a BTreeMap<SymbolId, EntityRecord>,
    pub(super) occurrences: &'a BTreeMap<FactId, OccurrenceRecord>,
    pub(super) relations: &'a BTreeMap<FactId, RelationRecord>,
    pub(super) extensions: &'a mut BTreeMap<FactId, ExtensionEnvelope>,
    pub(super) extension_bytes: &'a mut usize,
    pub(super) skipped: &'a mut BTreeMap<FactId, SkippedRegion>,
}

fn child(fact: &SyntaxFact, parent: &SyntaxFact) -> bool {
    fact.parent() == Some(parent.local_id()) && parent.depth().checked_add(1) == Some(fact.depth())
}

fn name(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Occurrence
        && matches!(
            fact.syntax_kind().as_str(),
            "typescript.source_object_computed_field.definition"
                | "typescript.source_object_computed_literal_field.definition"
        )
}

fn trivia(mut text: &str, cancellation: &Cancellation) -> Result<bool, AdapterError> {
    while !text.is_empty() {
        cancellation.check()?;
        if let Some(after) = text.strip_prefix("/*") {
            text = after;
            loop {
                cancellation.check()?;
                if let Some(after) = text.strip_prefix("*/") {
                    text = after;
                    break;
                }
                let Some(ch) = text.chars().next() else {
                    return Ok(false);
                };
                text = &text[ch.len_utf8()..];
            }
        } else if let Some(after) = text.strip_prefix("//") {
            text = after;
            loop {
                cancellation.check()?;
                let Some(ch) = text.chars().next() else {
                    return Ok(false);
                };
                text = &text[ch.len_utf8()..];
                if matches!(ch, '\r' | '\n' | '\u{2028}' | '\u{2029}') {
                    break;
                }
            }
        } else {
            let Some(ch) = text.chars().next() else {
                return Ok(false);
            };
            if !ch.is_whitespace() && ch != '\u{feff}' {
                return Ok(false);
            }
            text = &text[ch.len_utf8()..];
        }
    }
    Ok(true)
}

fn expression_matches(
    lowering: &Lowering<'_, '_>,
    expression: &SyntaxFact,
    name: &SyntaxFact,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    if expression.kind() != SyntaxFactKind::Signature
        || !child(expression, name)
        || !typescript_type_shapes::contains(name.span(), expression.span())
        || name.span().start_byte() >= expression.span().start_byte()
        || expression.span().end_byte() >= name.span().end_byte()
    {
        return Ok(false);
    }
    let prefix = SourceSpan::new(
        name.span().file(),
        name.span().start_byte(),
        expression.span().start_byte(),
    )
    .map_err(|_| provider_failure("typescript-object-key-expression-span"))?;
    let suffix = SourceSpan::new(
        name.span().file(),
        expression.span().end_byte(),
        name.span().end_byte(),
    )
    .map_err(|_| provider_failure("typescript-object-key-expression-span"))?;
    let Some(prefix) = lowering.text_for_span(prefix)?.strip_prefix('[') else {
        return Ok(false);
    };
    let Some(suffix) = lowering.text_for_span(suffix)?.strip_suffix(']') else {
        return Ok(false);
    };
    // The companion must cover the entire expression. A receiver-only forged
    // span must not silently replace an authored member or call expression.
    Ok(trivia(prefix, cancellation)? && trivia(suffix, cancellation)?)
}

pub(super) fn retain(
    lowering: &Lowering<'_, '_>,
    materialized: &HashMap<u64, MaterializedEntity>,
    output: Output<'_>,
    cancellation: &Cancellation,
) -> Result<(), AdapterError> {
    if lowering.request.language().as_str() != "typescript"
        || !lowering.request.included_ranges().is_empty()
        || lowering.parse_output.report().coverage().status() == CoverageStatus::Unknown
    {
        return Ok(());
    }
    let facts = lowering.coordinates.facts();
    let mut ids = HashMap::new();
    let mut expressions = HashMap::new();
    let mut definitions = HashMap::new();
    let mut containment = HashMap::new();
    for (index, fact) in facts.iter().enumerate() {
        check_periodically(index, cancellation)?;
        ids.entry(fact.local_id())
            .and_modify(|entry| *entry = None)
            .or_insert(Some(fact));
        if metadata(fact)
            && let Some(parent) = fact.parent()
        {
            expressions
                .entry(parent)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(fact));
        }
    }
    for (index, site) in output.occurrences.values().enumerate() {
        check_periodically(index, cancellation)?;
        if site.role == OccurrenceRole::Definition
            && let OccurrenceTarget::Resolved { symbol } = &site.target
        {
            definitions
                .entry(*symbol)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(site));
        }
    }
    for (index, edge) in output.relations.values().enumerate() {
        check_periodically(index, cancellation)?;
        if edge.predicate == RelationPredicate::Contains
            && let (RelationEndpoint::Entity(parent), RelationEndpoint::Entity(child)) =
                (edge.subject, edge.object)
        {
            containment
                .entry((parent, child))
                .and_modify(|entry| *entry = None)
                .or_insert(Some(edge));
        }
    }
    for (index, definition) in facts.iter().enumerate() {
        check_periodically(index, cancellation)?;
        if !name(definition) {
            continue;
        }
        let Some(expression) = expressions.get(&definition.local_id()).copied().flatten() else {
            continue;
        };
        let lookup = |id| ids.get(&id).copied().flatten();
        let Some(declaration) = definition.parent().and_then(lookup) else {
            continue;
        };
        let Some(owner) = declaration.parent().and_then(lookup) else {
            continue;
        };
        let Some(field) = materialized.get(&declaration.local_id()) else {
            continue;
        };
        let Some(object) = materialized.get(&owner.local_id()) else {
            continue;
        };
        if !typescript_object_fields::computed_field(declaration)
            || !typescript_object_fields::shape(owner)
            || !child(definition, declaration)
            || !child(declaration, owner)
            || !expression_matches(lowering, expression, definition, cancellation)?
        {
            continue;
        }
        let source = lowering.source_for_span(declaration.span())?;
        let object_source = lowering.source_for_span(owner.span())?;
        let physical_name = lowering.coordinates.physical(definition.span())?;
        let Some(contains) = containment
            .get(&(object.record.id, field.record.id))
            .copied()
            .flatten()
        else {
            continue;
        };
        if field.record.kind != EntityKind::Field
            || field.record.language != "typescript"
            || field.record.provenance != output.provenance
            || field.record.evidence.source.as_ref() != Some(&source)
            || field.record.container != Some(ContainerRef::Entity(object.record.id))
            || field.direct_parent != ContainerRef::Entity(object.record.id)
            || field.definition_local_id != Some(definition.local_id())
            || output.entities.get(&field.record.id) != Some(&field.record)
            || object.record.kind != EntityKind::Struct
            || object.record.language != "typescript"
            || object.record.canonical_name != typescript_object_fields::NAME
            || object.record.flags != [EntityFlag::Synthetic]
            || object.record.provenance != output.provenance
            || object.record.evidence.source.as_ref() != Some(&object_source)
            || object.record.container != Some(ContainerRef::File(source.span().file()))
            || object.definition_local_id != Some(owner.local_id())
            || output.entities.get(&object.record.id) != Some(&object.record)
            || contains.provenance != output.provenance
            || contains.evidence.source.as_ref() != Some(&source)
        {
            continue;
        }
        let Some(own_definition) = definitions.get(&field.record.id).copied().flatten() else {
            continue;
        };
        if own_definition.source != lowering.source_for_span(definition.span())?
            || own_definition.source.span() != physical_name
            || own_definition.syntax_kind != definition.syntax_kind().as_str()
            || own_definition.enclosing != Some(object.record.id)
            || own_definition.provenance != output.provenance
            || own_definition.evidence.source.as_ref() != Some(&source)
        {
            continue;
        }
        let claim = new_symbol_identity_claim_envelope(
            &field.identity_claim,
            lowering.full_source.generation(),
            output.provenance,
            source.clone(),
        )
        .map_err(|_| provider_failure("typescript-object-key-expression-claim"))?;
        if output.extensions.get(&claim.id) != Some(&claim) {
            continue;
        }
        let payload = TypeScriptObjectKeyExpression {
            field: field.record.id,
            bracketed_name: physical_name,
            expression: lowering.coordinates.physical(expression.span())?,
            value: TypeScriptObjectKeyValue::Unevaluated,
        };
        let Ok(envelope) = new_typescript_object_key_expression_envelope(
            lowering.full_source.repository(),
            lowering.full_source.generation(),
            output.provenance,
            source.clone(),
            &payload,
        ) else {
            continue;
        };
        if !insert_optional_extension(
            envelope,
            output.extensions,
            output.extension_bytes,
            lowering.request.limits().ir(),
        )? {
            let gap = lowering.skipped_region(
                declaration.span(),
                FactDomain::Extensions,
                SkippedRegionReason::ResourceLimit,
                "typescript-object-key-expression-resource-limit",
                output.provenance,
            )?;
            insert_skipped_region(
                output.skipped,
                gap,
                lowering.request.limits().ir().max_skipped_regions,
                cancellation,
            )?;
        }
    }
    cancellation.check()?;
    Ok(())
}
