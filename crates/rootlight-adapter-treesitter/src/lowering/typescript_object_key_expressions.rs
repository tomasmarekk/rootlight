//! Retain the written expression of a computed object key independently of its value.
//! Native Field, Definition, owner and identity evidence must all survive before
//! source-expression metadata is admitted. A proved Parameter-member operation
//! records runtime key uncertainty independently from static identity proofs.

use rootlight_ir::{
    TypeScriptObjectKeyExpression, TypeScriptObjectKeyValue,
    new_typescript_object_key_expression_envelope,
};

use super::*;

const EXPRESSION: &str = "typescript.source_object_key_expression.signature";
const MEMBER_KEY: &str = "typescript.source_object_parameter_member_key.signature";
const RECEIVER: &str = "typescript.source_object_parameter_member_receiver.signature";
const MEMBER_NAME: &str = "typescript.source_object_parameter_member_name.signature";

pub(super) fn metadata(fact: &SyntaxFact) -> bool {
    matches!(
        fact.syntax_kind().as_str(),
        EXPRESSION | MEMBER_KEY | RECEIVER | MEMBER_NAME
    )
}

pub(super) struct Output<'a> {
    pub(super) provenance: FactId,
    pub(super) entities: &'a BTreeMap<SymbolId, EntityRecord>,
    pub(super) occurrences: &'a BTreeMap<FactId, OccurrenceRecord>,
    pub(super) relations: &'a BTreeMap<FactId, RelationRecord>,
    pub(super) extensions: &'a mut BTreeMap<FactId, ExtensionEnvelope>,
    pub(super) extension_bytes: &'a mut usize,
    pub(super) skipped: &'a mut BTreeMap<FactId, SkippedRegion>,
    pub(super) formal_receivers: Option<&'a typescript_formal_receivers::Targets>,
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

fn trivia_prefix<'a>(
    mut text: &'a str,
    cancellation: &Cancellation,
) -> Result<Option<&'a str>, AdapterError> {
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
                    return Ok(None);
                };
                text = &text[ch.len_utf8()..];
            }
        } else if let Some(after) = text.strip_prefix("//") {
            text = after;
            loop {
                cancellation.check()?;
                let Some(ch) = text.chars().next() else {
                    return Ok(None);
                };
                text = &text[ch.len_utf8()..];
                if matches!(ch, '\r' | '\n' | '\u{2028}' | '\u{2029}') {
                    break;
                }
            }
        } else {
            let Some(ch) = text.chars().next() else {
                return Ok(None);
            };
            if !ch.is_whitespace() && ch != '\u{feff}' {
                return Ok(Some(text));
            }
            text = &text[ch.len_utf8()..];
        }
    }
    Ok(Some(text))
}

fn trivia(text: &str, cancellation: &Cancellation) -> Result<bool, AdapterError> {
    Ok(trivia_prefix(text, cancellation)?.is_some_and(str::is_empty))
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

struct RuntimeProofs<'a> {
    parts: HashMap<(&'a str, u64), Option<&'a SyntaxFact>>,
    raw_references: HashMap<SourceSpan, Option<&'a SyntaxFact>>,
    references: HashMap<SourceSpan, Option<&'a OccurrenceRecord>>,
    symbols: HashMap<SymbolId, &'a MaterializedEntity>,
}

fn runtime_value(
    lowering: &Lowering<'_, '_>,
    definition: &SyntaxFact,
    expression: &SyntaxFact,
    proofs: &RuntimeProofs<'_>,
    definitions: &HashMap<SymbolId, Option<&OccurrenceRecord>>,
    output: &Output<'_>,
    cancellation: &Cancellation,
) -> Result<TypeScriptObjectKeyValue, AdapterError> {
    let fallback = TypeScriptObjectKeyValue::Unevaluated;
    let part = |label, parent| proofs.parts.get(&(label, parent)).copied().flatten();
    let Some(operation) = part(MEMBER_KEY, definition.local_id()) else {
        return Ok(fallback);
    };
    let Some(receiver) = part(RECEIVER, operation.local_id()) else {
        return Ok(fallback);
    };
    let Some(member) = part(MEMBER_NAME, operation.local_id()) else {
        return Ok(fallback);
    };
    if operation.kind() != SyntaxFactKind::Signature
        || receiver.kind() != SyntaxFactKind::Signature
        || member.kind() != SyntaxFactKind::Signature
        || operation.span() != expression.span()
        || !child(operation, definition)
        || !child(receiver, operation)
        || !child(member, operation)
        || receiver.span().start_byte() != operation.span().start_byte()
        || member.span().end_byte() != operation.span().end_byte()
        || receiver.span().end_byte() >= member.span().start_byte()
        || receiver.span().file() != operation.span().file()
        || member.span().file() != operation.span().file()
    {
        return Ok(fallback);
    }
    for witness in [receiver, member] {
        let text = lowering.text_for_span(witness.span())?;
        if text.contains('\\')
            || rootlight_adapter_sdk::canonical_ecmascript_identifier(
                text,
                lowering.request.limits().ir().max_string_bytes,
            )
            .is_none()
        {
            return Ok(fallback);
        }
    }
    let separator = SourceSpan::new(
        operation.span().file(),
        receiver.span().end_byte(),
        member.span().start_byte(),
    )
    .map_err(|_| provider_failure("typescript-object-key-member-span"))?;
    let Some(separator) = trivia_prefix(lowering.text_for_span(separator)?, cancellation)? else {
        return Ok(fallback);
    };
    let Some(separator) = separator.strip_prefix('.') else {
        return Ok(fallback);
    };
    if !trivia(separator, cancellation)? {
        return Ok(fallback);
    }
    let physical_receiver = lowering.coordinates.physical(receiver.span())?;
    let Some(raw_reference) = proofs
        .raw_references
        .get(&receiver.span())
        .copied()
        .flatten()
    else {
        return Ok(fallback);
    };
    let Some(reference) = proofs.references.get(&physical_receiver).copied().flatten() else {
        return Ok(fallback);
    };
    let Some(targets) = output.formal_receivers else {
        return Ok(fallback);
    };
    if reference.confidence != confidence(SYNTAX_CONFIDENCE)?
        || !targets.certifies_bound_receiver(
            raw_reference,
            physical_receiver,
            reference,
            cancellation,
        )?
    {
        return Ok(fallback);
    }
    let OccurrenceTarget::Resolved { symbol: target } = reference.target else {
        return Ok(fallback);
    };
    let Some(parameter) = proofs.symbols.get(&target).copied() else {
        return Ok(fallback);
    };
    let Some(ContainerRef::Entity(function_id)) = parameter.record.container else {
        return Ok(fallback);
    };
    let Some(function) = proofs.symbols.get(&function_id).copied() else {
        return Ok(fallback);
    };
    let Some(parameter_source) = parameter.record.evidence.source.as_ref() else {
        return Ok(fallback);
    };
    let Some(function_source) = function.record.evidence.source.as_ref() else {
        return Ok(fallback);
    };
    let Some(parameter_definition) = definitions.get(&target).copied().flatten() else {
        return Ok(fallback);
    };
    let Some(function_definition) = definitions.get(&function_id).copied().flatten() else {
        return Ok(fallback);
    };
    if parameter.record.kind != EntityKind::Parameter
        || parameter.record.language != "typescript"
        || parameter.record.tier != AnalysisTier::TierD
        || parameter.record.provenance != output.provenance
        || parameter.direct_parent != ContainerRef::Entity(function_id)
        || output.entities.get(&target) != Some(&parameter.record)
        || function.record.kind != EntityKind::Function
        || function.record.language != "typescript"
        || function.record.tier != AnalysisTier::TierD
        || function.record.provenance != output.provenance
        || output.entities.get(&function_id) != Some(&function.record)
        || reference.enclosing != Some(function_id)
        || parameter_source.repository() != lowering.full_source.repository()
        || parameter_source.generation() != lowering.full_source.generation()
        || parameter_source.content_hash() != lowering.full_source.content_hash()
        || function_source.repository() != lowering.full_source.repository()
        || function_source.generation() != lowering.full_source.generation()
        || function_source.content_hash() != lowering.full_source.content_hash()
        || !typescript_type_shapes::contains(function_source.span(), physical_receiver)
        || !typescript_type_shapes::contains(function_source.span(), parameter_source.span())
        || parameter_definition.enclosing != Some(function_id)
        || parameter_definition.evidence.source.as_ref() != Some(parameter_source)
        || parameter_definition.provenance != output.provenance
        || parameter_definition.syntax_kind != "typescript.identifier.definition"
        || function_definition.evidence.source.as_ref() != Some(function_source)
        || function_definition.provenance != output.provenance
    {
        return Ok(fallback);
    }
    let edge = lexical_reference_relation(reference, target)?;
    if output.relations.get(&edge.id) != Some(&edge) {
        return Ok(fallback);
    }
    for entity in [parameter, function] {
        let Some(source) = entity.record.evidence.source.clone() else {
            return Ok(fallback);
        };
        let claim = new_symbol_identity_claim_envelope(
            &entity.identity_claim,
            lowering.full_source.generation(),
            output.provenance,
            source,
        )
        .map_err(|_| provider_failure("typescript-object-key-runtime-claim"))?;
        if output.extensions.get(&claim.id) != Some(&claim) {
            return Ok(fallback);
        }
    }
    Ok(TypeScriptObjectKeyValue::RuntimeDependentParameterMember {
        parameter: target,
        receiver: physical_receiver,
        member_name: lowering.coordinates.physical(member.span())?,
    })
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
    let mut runtime = RuntimeProofs {
        parts: HashMap::new(),
        raw_references: HashMap::new(),
        references: HashMap::new(),
        symbols: HashMap::new(),
    };
    for (index, entity) in materialized.values().enumerate() {
        check_periodically(index, cancellation)?;
        runtime.symbols.insert(entity.record.id, entity);
    }
    for (index, fact) in facts.iter().enumerate() {
        check_periodically(index, cancellation)?;
        ids.entry(fact.local_id())
            .and_modify(|entry| *entry = None)
            .or_insert(Some(fact));
        if fact.syntax_kind().as_str() == EXPRESSION
            && let Some(parent) = fact.parent()
        {
            expressions
                .entry(parent)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(fact));
        }
        if matches!(
            fact.syntax_kind().as_str(),
            MEMBER_KEY | RECEIVER | MEMBER_NAME
        ) && let Some(parent) = fact.parent()
        {
            runtime
                .parts
                .entry((fact.syntax_kind().as_str(), parent))
                .and_modify(|entry| *entry = None)
                .or_insert(Some(fact));
        }
        if fact.kind() == SyntaxFactKind::Occurrence
            && fact.syntax_kind().as_str() == "typescript.identifier.reference"
        {
            runtime
                .raw_references
                .entry(fact.span())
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
        if site.role == OccurrenceRole::Reference
            && site.syntax_kind == "typescript.identifier.reference"
        {
            runtime
                .references
                .entry(site.source.span())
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
            value: runtime_value(
                lowering,
                definition,
                expression,
                &runtime,
                &definitions,
                &output,
                cancellation,
            )?,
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
        if insert_optional_extension(
            envelope,
            output.extensions,
            output.extension_bytes,
            lowering.request.limits().ir(),
        )? {
            if matches!(
                payload.value,
                TypeScriptObjectKeyValue::RuntimeDependentParameterMember { .. }
            ) {
                output.skipped.retain(|_, gap| {
                    !(gap.domain == FactDomain::Relations
                        && gap.reason == SkippedRegionReason::UnsupportedConstruct
                        && gap.detail == typescript_computed_fields::KEY_GAP
                        && gap.provenance == output.provenance
                        && gap.source == source
                        && gap.evidence.source.as_ref() == Some(&source))
                });
            }
        } else {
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
