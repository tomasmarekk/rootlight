//! Written computed members have source-declaration identity, not evaluated key identity.
//! Native owner certificates retain named routes and anonymous comparison patterns separately.

use super::typescript_type_shapes::{contains, lookup, rooted};
use super::*;

const NAME: &str = "<computed-property>";
pub(super) const KEY_GAP: &str = "typescript-computed-key-identity-unavailable";

pub(super) fn field(fact: &SyntaxFact) -> bool {
    fact.syntax_kind().as_str() == "typescript.computed_source_field.declaration"
}

pub(super) fn metadata(fact: &SyntaxFact) -> bool {
    matches!(
        fact.syntax_kind().as_str(),
        "typescript.computed_type_owner.signature" | "typescript.computed_type_body.signature"
    )
}

fn definition(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Occurrence
        && fact.syntax_kind().as_str() == "typescript.computed_source_field.definition"
}

struct Owner<'a> {
    fact: &'a SyntaxFact,
    body: &'a SyntaxFact,
    kind: EntityKind,
}

fn owner<'a>(field: &SyntaxFact, facts: &'a [SyntaxFact]) -> Option<Owner<'a>> {
    let body = lookup(facts, field.parent()?)?;
    if body.kind() != SyntaxFactKind::Signature
        || !contains(body.span(), field.span())
        || body.span() == field.span()
        || body.depth().checked_add(1) != Some(field.depth())
    {
        return None;
    }
    if typescript_type_shapes::role(body).is_some() {
        return Some(Owner {
            fact: body,
            body,
            kind: EntityKind::Struct,
        });
    }
    if body.syntax_kind().as_str() != "typescript.computed_type_body.signature" {
        return None;
    }
    let certificate = lookup(facts, body.parent()?)?;
    let fact = lookup(facts, certificate.parent()?)?;
    if certificate.kind() != SyntaxFactKind::Signature
        || certificate.syntax_kind().as_str() != "typescript.computed_type_owner.signature"
        || fact.kind() != SyntaxFactKind::Declaration
        || certificate.span() != fact.span()
        || fact.depth().checked_add(1) != Some(certificate.depth())
        || certificate.depth().checked_add(1) != Some(body.depth())
        || !contains(certificate.span(), body.span())
        || certificate.span() == body.span()
    {
        return None;
    }
    let kind = match fact.syntax_kind().as_str() {
        "typescript.type_alias.declaration" => EntityKind::TypeAlias,
        "typescript.interface.declaration" => EntityKind::Interface,
        "typescript.function.declaration" | "typescript.function_signature.declaration" => {
            EntityKind::Function
        }
        _ => return None,
    };
    Some(Owner { fact, body, kind })
}

fn named_definition(owner: &Owner<'_>, name: &SyntaxFact) -> bool {
    name.kind() == SyntaxFactKind::Occurrence
        && name.parent() == Some(owner.fact.local_id())
        && contains(owner.fact.span(), name.span())
        && match owner.kind {
            EntityKind::TypeAlias => matches!(
                name.syntax_kind().as_str(),
                "typescript.type_identifier.definition"
                    | "typescript.local_type_alias.type_identifier.definition"
            ),
            EntityKind::Function => {
                name.syntax_kind().as_str() == "typescript.identifier.definition"
            }
            EntityKind::Interface => {
                name.syntax_kind().as_str() == "typescript.type_identifier.definition"
            }
            _ => false,
        }
}

pub(super) fn resolve(
    lowering: &Lowering<'_, '_>,
    drafts: &mut HashMap<u64, EntityDraft>,
    refused: &mut BTreeSet<u64>,
    strings: &mut usize,
    cancellation: &Cancellation,
) -> Result<(), AdapterError> {
    let facts = lowering.coordinates.facts();
    let full = lowering
        .source_view
        .projected_span(lowering.full_source.span())?;
    let mut definitions = HashMap::new();
    let mut declarations = BTreeMap::new();
    for (index, fact) in facts.iter().enumerate() {
        check_periodically(index, cancellation)?;
        if definition(fact)
            && let Some(parent) = fact.parent()
        {
            definitions
                .entry(parent)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(fact));
        }
        if field(fact) {
            declarations
                .entry((fact.span().start_byte(), fact.span().end_byte()))
                .and_modify(|entry| *entry = None)
                .or_insert(Some(fact));
        }
    }
    let mut ordinals = HashMap::<u64, u64>::new();
    for declaration in declarations.into_values().flatten() {
        cancellation.check()?;
        let Some(owner) = owner(declaration, facts) else {
            refused.insert(declaration.local_id());
            continue;
        };
        // Reserve source order before admission. A refused earlier member must
        // not rename a later written declaration under the same accepted owner.
        let ordinal = ordinals.entry(owner.fact.local_id()).or_default();
        let position = *ordinal;
        *ordinal = ordinal
            .checked_add(1)
            .ok_or(SinkError::AccountingOverflow)?;
        let Some(name) = definitions.get(&declaration.local_id()).copied().flatten() else {
            refused.insert(declaration.local_id());
            continue;
        };
        let Some(parent) = drafts.get(&owner.fact.local_id()) else {
            refused.insert(declaration.local_id());
            continue;
        };
        let valid_parent = parent.language == "typescript"
            && parent.kind == owner.kind
            && parent.span == owner.fact.span()
            && if owner.kind == EntityKind::Struct {
                parent.synthetic && parent.definition_local_id == Some(owner.fact.local_id())
            } else {
                !parent.synthetic
                    && parent
                        .definition_local_id
                        .and_then(|id| lookup(facts, id))
                        .is_some_and(|name| named_definition(&owner, name))
            };
        if declaration.kind() != SyntaxFactKind::Declaration
            || !valid_parent
            || name.parent() != Some(declaration.local_id())
            || declaration.depth().checked_add(1) != Some(name.depth())
            || !contains(declaration.span(), name.span())
            || !contains(full, declaration.span())
            || !rooted(owner.body, facts, full, cancellation)?
        {
            refused.insert(declaration.local_id());
            continue;
        }
        let text = lowering.text_for_span(name.span())?;
        let identifier = text
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .map(str::trim);
        let valid_identifier = |text: &str| {
            !text.contains('\\')
                && rootlight_adapter_sdk::canonical_ecmascript_identifier(
                    text.trim(),
                    lowering.request.limits().ir().max_string_bytes,
                )
                .is_some()
        };
        let valid_name = identifier.is_some_and(|text| {
            if owner.kind == EntityKind::Interface
                && let Some((receiver, member)) = text.split_once('.')
            {
                valid_identifier(receiver) && valid_identifier(member)
            } else {
                valid_identifier(text)
            }
        });
        if !valid_name {
            refused.insert(declaration.local_id());
            continue;
        }
        let mut field = typescript_type_shapes::draft(
            declaration,
            NAME.to_owned(),
            EntityKind::Field,
            Some(name.local_id()),
        );
        field.synthetic = true;
        field.parent_entity = Some(parent.local_id);
        field.depth = parent
            .depth
            .checked_add(1)
            .ok_or(SinkError::AccountingOverflow)?;
        field.authored_display_span = Some(name.span());
        field.qualified_length = parent
            .qualified_length
            .checked_add(2)
            .and_then(|n| n.checked_add(NAME.len()))
            .ok_or(SinkError::AccountingOverflow)?;
        field.scope_identity = Some(blake3::derive_key(
            "rootlight.typescript-computed-source-member/1",
            &position.to_be_bytes(),
        ));
        for bytes in [
            field.language.len(),
            NAME.len(),
            text.len(),
            field.qualified_length,
        ] {
            account_string(strings, bytes, lowering.request.limits().ir())?;
        }
        if drafts.insert(field.local_id, field).is_some() {
            return Err(provider_failure("typescript-computed-member-duplicate"));
        }
    }
    Ok(())
}

pub(super) fn validate_owner(
    draft: &EntityDraft,
    lowering: &Lowering<'_, '_>,
    materialized: &HashMap<u64, MaterializedEntity>,
) -> Result<(), AdapterError> {
    let facts = lowering.coordinates.facts();
    let Some(declaration) = lookup(facts, draft.local_id).filter(|fact| field(fact)) else {
        return Ok(());
    };
    let witness = owner(declaration, facts)
        .ok_or_else(|| provider_failure("typescript-computed-owner-unavailable"))?;
    let owner = draft
        .parent_entity
        .filter(|id| *id == witness.fact.local_id())
        .and_then(|id| materialized.get(&id))
        .ok_or_else(|| provider_failure("typescript-computed-owner-unavailable"))?;
    let own_definition = if witness.kind == EntityKind::Struct {
        owner.definition_local_id == Some(witness.fact.local_id())
            && owner.record.flags == [EntityFlag::Synthetic]
            && owner.direct_parent == ContainerRef::File(lowering.full_source.span().file())
    } else {
        owner
            .definition_local_id
            .and_then(|id| lookup(facts, id))
            .is_some_and(|name| named_definition(&witness, name))
            && !owner.record.flags.contains(&EntityFlag::Synthetic)
    };
    if !draft.synthetic
        || draft.name != NAME
        || draft.scope_identity.is_none()
        || owner.record.kind != witness.kind
        || owner.record.language != "typescript"
        || !own_definition
        || owner.record.evidence.source.as_ref().map(SourceRef::span)
            != Some(lowering.coordinates.physical(witness.fact.span())?)
    {
        return Err(provider_failure("typescript-computed-owner-unavailable"));
    }
    Ok(())
}
