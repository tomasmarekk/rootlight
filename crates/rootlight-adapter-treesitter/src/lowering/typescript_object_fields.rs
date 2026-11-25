//! Object-expression members have source-owned structure without effective-key claims.
//!
//! Separate ordinals distinguish static, shorthand and computed members. Numeric names keep
//! their authored spelling without JavaScript property-key normalization.

use super::*;
use typescript_type_shapes::{contains, draft, lookup, rooted};

pub(super) const NAME: &str = "<object-literal>";
pub(super) const DEFINITION: &str = "typescript.source_object_shape.definition";
pub(super) const SOURCE_GAP: &str = "typescript-object-source-unavailable";
pub(super) const MEMBER_GAP: &str = "typescript-object-member-structure-unavailable";

fn javascript(fact: &SyntaxFact) -> bool {
    fact.syntax_kind().as_str().starts_with("javascript.")
}

pub(super) fn definition_label(fact: &SyntaxFact) -> &'static str {
    if javascript(fact) {
        "javascript.source_object_shape.definition"
    } else {
        DEFINITION
    }
}

pub(super) fn source_gap(fact: &SyntaxFact) -> &'static str {
    if javascript(fact) {
        "javascript-object-source-unavailable"
    } else {
        SOURCE_GAP
    }
}

pub(super) fn member_gap(fact: &SyntaxFact) -> &'static str {
    if javascript(fact) {
        "javascript-object-member-structure-unavailable"
    } else {
        MEMBER_GAP
    }
}

pub(super) fn shape(fact: &SyntaxFact) -> bool {
    matches!(
        fact.syntax_kind().as_str(),
        "typescript.source_object_shape.signature" | "javascript.source_object_shape.signature"
    )
}

pub(super) fn unavailable(fact: &SyntaxFact) -> bool {
    matches!(
        fact.syntax_kind().as_str(),
        "typescript.source_object_member_unavailable.signature"
            | "javascript.source_object_member_unavailable.signature"
    )
}

fn literal_metadata(fact: &SyntaxFact) -> bool {
    fact.syntax_kind().as_str() == "typescript.source_object_computed_literal.signature"
}

pub(super) fn method_owner(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && fact.syntax_kind().as_str() == "javascript.markdown_object_method_owner.signature"
}

pub(super) fn metadata(fact: &SyntaxFact) -> bool {
    shape(fact) || unavailable(fact) || literal_metadata(fact) || method_owner(fact)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum MemberKind {
    Static,
    Shorthand,
    Computed,
}

fn member_kind(fact: &SyntaxFact) -> Option<MemberKind> {
    match fact.syntax_kind().as_str() {
        "typescript.source_object_field.declaration"
        | "javascript.source_object_field.declaration" => Some(MemberKind::Static),
        "typescript.source_object_shorthand_field.declaration"
        | "javascript.source_object_shorthand_field.declaration" => Some(MemberKind::Shorthand),
        "typescript.source_object_computed_field.declaration" => Some(MemberKind::Computed),
        _ => None,
    }
}

pub(super) fn field(fact: &SyntaxFact) -> bool {
    member_kind(fact).is_some()
}

pub(super) fn computed_field(fact: &SyntaxFact) -> bool {
    member_kind(fact) == Some(MemberKind::Computed)
}

pub(super) fn name_definition(fact: &SyntaxFact) -> bool {
    matches!(
        fact.syntax_kind().as_str(),
        "typescript.source_object_field.property_identifier.definition"
            | "javascript.source_object_field.property_identifier.definition"
            | "typescript.source_object_field.string.definition"
            | "javascript.source_object_field.string.definition"
            | "typescript.source_object_field.number.definition"
            | "javascript.source_object_field.number.definition"
            | "typescript.source_object_shorthand_field.definition"
            | "javascript.source_object_shorthand_field.definition"
            | "typescript.source_object_computed_field.definition"
            | "typescript.source_object_computed_literal_field.definition"
    )
}

pub(super) struct Plan {
    pub(super) drafts: Vec<EntityDraft>,
    pub(super) refused: BTreeSet<u64>,
    pub(super) markdown_method_owners: BTreeMap<SourceSpan, Option<u64>>,
}

struct ReservedField<'a> {
    owner: Option<u64>,
    declaration: Option<&'a SyntaxFact>,
}

impl Plan {
    pub(super) fn new(
        lowering: &Lowering<'_, '_>,
        strings: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let facts = lowering.coordinates.facts();
        let full = lowering
            .source_view
            .projected_span(lowering.full_source.span())?;
        let mut bodies = BTreeMap::new();
        let mut fields = BTreeMap::new();
        let mut definitions = HashMap::new();
        let mut literals = HashMap::new();
        let mut plan = Self {
            drafts: Vec::new(),
            refused: BTreeSet::new(),
            markdown_method_owners: BTreeMap::new(),
        };
        let mut method_certificates = Vec::new();
        for (index, fact) in facts.iter().enumerate() {
            check_periodically(index, cancellation)?;
            if shape(fact) {
                bodies
                    .entry((fact.span().start_byte(), fact.span().end_byte()))
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(fact));
                plan.refused.insert(fact.local_id());
            } else if lowering.request.language().as_str() == "markdown" && method_owner(fact) {
                method_certificates
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                method_certificates.push(fact);
            } else if let Some(kind) = member_kind(fact) {
                fields
                    .entry((kind, fact.span().start_byte(), fact.span().end_byte()))
                    .and_modify(|entry: &mut ReservedField<'_>| {
                        if entry.owner != fact.parent() {
                            entry.owner = None;
                        }
                        entry.declaration = None;
                    })
                    .or_insert(ReservedField {
                        owner: fact.parent(),
                        declaration: Some(fact),
                    });
                plan.refused.insert(fact.local_id());
            } else if name_definition(fact)
                && let Some(parent) = fact.parent()
            {
                definitions
                    .entry(parent)
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(fact));
            } else if literal_metadata(fact)
                && let Some(parent) = fact.parent()
            {
                literals
                    .entry(parent)
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(fact));
            }
        }
        let mut owners = HashMap::new();
        let mut object_ordinal = 0_u64;
        for (_, body) in bodies {
            cancellation.check()?;
            let ordinal = object_ordinal;
            object_ordinal = ordinal
                .checked_add(1)
                .ok_or(SinkError::AccountingOverflow)?;
            let Some(body) = body else { continue };
            let Some(scope) = body.parent().and_then(|id| lookup(facts, id)) else {
                continue;
            };
            if body.kind() != SyntaxFactKind::Signature
                || scope.kind() != SyntaxFactKind::Scope
                || scope.syntax_kind().as_str()
                    != if javascript(body) {
                        "javascript.object.scope"
                    } else {
                        "typescript.object.scope"
                    }
                || scope.span() != body.span()
                || scope.depth().checked_add(1) != Some(body.depth())
                || !contains(full, body.span())
                || !rooted(body, facts, full, cancellation)?
            {
                continue;
            }
            let text = lowering.text_for_span(body.span())?;
            if !text.starts_with('{') || !text.ends_with('}') {
                continue;
            }
            let mut object = draft(
                body,
                NAME.to_owned(),
                EntityKind::Struct,
                Some(body.local_id()),
            );
            object.language = if javascript(body) {
                "javascript"
            } else {
                "typescript"
            }
            .to_owned();
            object.synthetic = true;
            object.scope_identity = Some(source_identity(
                if javascript(body) {
                    "rootlight.javascript-source-object-shape/1"
                } else {
                    "rootlight.typescript-source-object-shape/1"
                },
                ordinal,
            ));
            account(&object, strings, lowering.request.limits().ir())?;
            owners.insert(body.local_id(), body);
            plan.refused.remove(&body.local_id());
            plan.drafts.push(object);
        }
        for certificate in method_certificates {
            cancellation.check()?;
            if let Some(owner) = certificate.parent().and_then(|id| owners.get(&id))
                && javascript(owner)
                && owner.span().start_byte() < certificate.span().start_byte()
                && certificate.span().end_byte() < owner.span().end_byte()
                && contains(owner.span(), certificate.span())
                && owner.depth().checked_add(1) == Some(certificate.depth())
            {
                plan.markdown_method_owners
                    .entry(certificate.span())
                    .and_modify(|prior| *prior = None)
                    .or_insert(Some(owner.local_id()));
            }
        }
        let mut field_ordinals = HashMap::<(u64, MemberKind), u64>::new();
        for ((kind, _, _), reserved) in fields {
            cancellation.check()?;
            let Some(owner) = reserved.owner.and_then(|id| owners.get(&id).copied()) else {
                continue;
            };
            let position = field_ordinals.entry((owner.local_id(), kind)).or_default();
            let ordinal = *position;
            *position = position
                .checked_add(1)
                .ok_or(SinkError::AccountingOverflow)?;
            let Some(declaration) = reserved.declaration else {
                continue;
            };
            let Some(definition) = definitions.get(&declaration.local_id()).copied().flatten()
            else {
                continue;
            };
            let correct_name = match kind {
                MemberKind::Shorthand => {
                    matches!(
                        definition.syntax_kind().as_str(),
                        "typescript.source_object_shorthand_field.definition"
                            | "javascript.source_object_shorthand_field.definition"
                    ) && definition.span() == declaration.span()
                }
                MemberKind::Computed => {
                    matches!(
                        definition.syntax_kind().as_str(),
                        "typescript.source_object_computed_field.definition"
                            | "typescript.source_object_computed_literal_field.definition"
                    ) && definition.span().end_byte() < declaration.span().end_byte()
                }
                MemberKind::Static => {
                    matches!(
                        definition.syntax_kind().as_str(),
                        "typescript.source_object_field.property_identifier.definition"
                            | "javascript.source_object_field.property_identifier.definition"
                            | "typescript.source_object_field.string.definition"
                            | "javascript.source_object_field.string.definition"
                            | "typescript.source_object_field.number.definition"
                            | "javascript.source_object_field.number.definition"
                    ) && definition.span().end_byte() < declaration.span().end_byte()
                }
            };
            if !correct_name
                || javascript(owner) != javascript(declaration)
                || javascript(declaration) != javascript(definition)
                || declaration.kind() != SyntaxFactKind::Declaration
                || definition.kind() != SyntaxFactKind::Occurrence
                || owner.depth().checked_add(1) != Some(declaration.depth())
                || declaration.depth().checked_add(1) != Some(definition.depth())
                || !contains(owner.span(), declaration.span())
                || owner.span() == declaration.span()
                || !contains(declaration.span(), definition.span())
                || definition.span().start_byte() != declaration.span().start_byte()
                || definition.span().start_byte() >= definition.span().end_byte()
            {
                continue;
            }
            let text = lowering.text_for_span(definition.span())?;
            let literal_name = if definition.syntax_kind().as_str()
                == "typescript.source_object_computed_literal_field.definition"
            {
                match literals.get(&definition.local_id()).copied().flatten() {
                    Some(literal) => decoded_literal(lowering, definition, literal, cancellation)?,
                    None => None,
                }
            } else {
                None
            };
            let known_literal = literal_name.is_some();
            let name = match definition.syntax_kind().as_str() {
                "typescript.source_object_computed_field.definition"
                | "typescript.source_object_computed_literal_field.definition" => (text
                    .starts_with('[')
                    && text.ends_with(']')
                    && text.len() > 2
                    && text.len() <= lowering.request.limits().ir().max_string_bytes)
                    .then(|| literal_name.unwrap_or_else(|| "<computed-property>".to_owned())),
                "typescript.source_object_field.string.definition"
                | "javascript.source_object_field.string.definition" => {
                    rootlight_adapter_sdk::decode_ecmascript_string_literal_with_owned_limit(
                        text,
                        lowering.request.limits().ir().max_string_bytes,
                        cancellation,
                    )?
                    .0
                }
                "typescript.source_object_field.property_identifier.definition"
                | "javascript.source_object_field.property_identifier.definition"
                | "typescript.source_object_shorthand_field.definition"
                | "javascript.source_object_shorthand_field.definition" => {
                    if text.contains('\\') {
                        None
                    } else {
                        rootlight_adapter_sdk::canonical_ecmascript_identifier(
                            text,
                            lowering.request.limits().ir().max_string_bytes,
                        )
                        .map(|name| name.into_owned())
                    }
                }
                "typescript.source_object_field.number.definition"
                | "javascript.source_object_field.number.definition" => (text
                    .as_bytes()
                    .first()
                    .is_some_and(|byte| byte.is_ascii_digit() || *byte == b'.')
                    && text.len() <= lowering.request.limits().ir().max_string_bytes
                    && text.is_ascii()
                    && !text
                        .bytes()
                        .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control()))
                .then(|| text.to_owned()),
                _ => None,
            };
            let Some(name) =
                name.filter(|name| !name.is_empty() && !name.chars().any(char::is_control))
            else {
                continue;
            };
            let mut member = draft(
                declaration,
                name,
                EntityKind::Field,
                Some(definition.local_id()),
            );
            member.language = if javascript(owner) {
                "javascript"
            } else {
                "typescript"
            }
            .to_owned();
            member.parent_entity = Some(owner.local_id());
            member.synthetic = kind == MemberKind::Computed && !known_literal;
            member.scope_identity = Some(source_identity(
                match kind {
                    MemberKind::Static if javascript(owner) => {
                        "rootlight.javascript-source-object-field/1"
                    }
                    MemberKind::Static => "rootlight.typescript-source-object-field/1",
                    MemberKind::Shorthand if javascript(owner) => {
                        "rootlight.javascript-source-object-shorthand-field/1"
                    }
                    MemberKind::Shorthand => "rootlight.typescript-source-object-shorthand-field/1",
                    MemberKind::Computed => "rootlight.typescript-source-object-computed-field/1",
                },
                ordinal,
            ));
            member.qualified_length = NAME
                .len()
                .checked_add(2)
                .and_then(|length| length.checked_add(member.name.len()))
                .ok_or(SinkError::AccountingOverflow)?;
            if matches!(
                definition.syntax_kind().as_str(),
                "typescript.source_object_field.string.definition"
                    | "javascript.source_object_field.string.definition"
                    | "typescript.source_object_computed_field.definition"
                    | "typescript.source_object_computed_literal_field.definition"
            ) {
                member.authored_display_span = Some(definition.span());
                account_string(
                    strings,
                    text.len().saturating_sub(member.name.len()),
                    lowering.request.limits().ir(),
                )?;
            }
            account(&member, strings, lowering.request.limits().ir())?;
            plan.refused.remove(&declaration.local_id());
            plan.drafts.push(member);
        }
        Ok(plan)
    }
}

fn decoded_literal(
    lowering: &Lowering<'_, '_>,
    name: &SyntaxFact,
    literal: &SyntaxFact,
    cancellation: &Cancellation,
) -> Result<Option<String>, AdapterError> {
    if name
        .span()
        .end_byte()
        .saturating_sub(name.span().start_byte())
        > lowering.request.limits().ir().max_string_bytes as u64
        || literal.kind() != SyntaxFactKind::Signature
        || name.depth().checked_add(1) != Some(literal.depth())
        || literal.parent() != Some(name.local_id())
        || !contains(name.span(), literal.span())
        || name.span().start_byte() >= literal.span().start_byte()
        || literal.span().end_byte() >= name.span().end_byte()
    {
        return Ok(None);
    }
    let prefix = SourceSpan::new(
        name.span().file(),
        name.span().start_byte(),
        literal.span().start_byte(),
    )
    .map_err(|_| provider_failure("typescript-object-literal-span"))?;
    if !literal_prefix(lowering.text_for_span(prefix)?, cancellation)? {
        return Ok(None);
    }
    let (decoded, _) = rootlight_adapter_sdk::decode_ecmascript_string_literal_with_owned_limit(
        lowering.text_for_span(literal.span())?,
        lowering.request.limits().ir().max_string_bytes,
        cancellation,
    )?;
    Ok(decoded.filter(|name| !name.is_empty() && !name.chars().any(char::is_control)))
}

// The CST proves the erased-wrapper route. This independent prefix fence keeps
// an altered companion from selecting a string inside an assertion's type.
fn literal_prefix(text: &str, cancellation: &Cancellation) -> Result<bool, AdapterError> {
    let Some(mut rest) = text.strip_prefix('[') else {
        return Ok(false);
    };
    while !rest.is_empty() {
        cancellation.check()?;
        if rest.starts_with("/*") {
            rest = &rest[2..];
            loop {
                cancellation.check()?;
                if let Some(after) = rest.strip_prefix("*/") {
                    rest = after;
                    break;
                }
                let Some(ch) = rest.chars().next() else {
                    return Ok(false);
                };
                rest = &rest[ch.len_utf8()..];
            }
        } else if rest.starts_with("//") {
            rest = &rest[2..];
            loop {
                cancellation.check()?;
                let Some(ch) = rest.chars().next() else {
                    return Ok(false);
                };
                rest = &rest[ch.len_utf8()..];
                if matches!(ch, '\r' | '\n' | '\u{2028}' | '\u{2029}') {
                    break;
                }
            }
        } else {
            let Some(ch) = rest.chars().next() else {
                return Ok(false);
            };
            if ch != '(' && !ch.is_whitespace() && ch != '\u{feff}' {
                return Ok(false);
            }
            rest = &rest[ch.len_utf8()..];
        }
    }
    Ok(true)
}

fn source_identity(domain: &str, ordinal: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(domain);
    hasher.update(&ordinal.to_be_bytes());
    *hasher.finalize().as_bytes()
}

fn account(
    draft: &EntityDraft,
    strings: &mut usize,
    limits: &rootlight_ir::IrLimits,
) -> Result<(), AdapterError> {
    for size in [
        draft.language.len(),
        draft.name.len(),
        draft.name.len(),
        draft.qualified_length,
    ] {
        account_string(strings, size, limits)?;
    }
    Ok(())
}

pub(super) fn bind_markdown_method_owner(
    owner: u64,
    enclosing: Option<u64>,
    drafts: &mut HashMap<u64, EntityDraft>,
    lowering: &Lowering<'_, '_>,
    strings: &mut usize,
    cancellation: &Cancellation,
) -> Result<Option<u64>, AdapterError> {
    let facts = lowering.coordinates.facts();
    let limits = lowering.request.limits().ir();
    let Some(fact) = lookup(facts, owner) else {
        return Ok(None);
    };
    let Some(shape) = drafts.get(&owner) else {
        return Ok(None);
    };
    let Some(module) = markdown_guest_module(shape, enclosing, drafts, facts, cancellation)? else {
        return Ok(None);
    };
    let depth = drafts
        .get(&module)
        .and_then(|module| module.depth.checked_add(1))
        .ok_or(SinkError::AccountingOverflow)?;
    bind_markdown_owner(
        fact,
        enclosing,
        drafts,
        facts,
        strings,
        limits,
        cancellation,
    )?;
    if let Some(shape) = drafts.get_mut(&owner)
        && shape.parent_entity == Some(module)
    {
        // The shape's lexical fact has an extra scope layer. Its materialized
        // entity must precede the method while remaining inside the guest module.
        shape.depth = depth;
        return Ok(Some(owner));
    }
    Ok(None)
}

fn markdown_guest_module(
    shape: &EntityDraft,
    mut enclosing: Option<u64>,
    drafts: &HashMap<u64, EntityDraft>,
    facts: &[SyntaxFact],
    cancellation: &Cancellation,
) -> Result<Option<u64>, AdapterError> {
    let label = if shape.language == "javascript" {
        "javascript.file.module"
    } else {
        "typescript.file.module"
    };
    while let Some(owner) = enclosing.and_then(|id| drafts.get(&id)) {
        cancellation.check()?;
        if owner.kind == EntityKind::Module
            && owner.language == shape.language
            && lookup(facts, owner.local_id).is_some_and(|fact| {
                fact.syntax_kind().as_str() == label && fact.span() == owner.span
            })
        {
            let fence = owner.parent_entity.and_then(|id| lookup(facts, id));
            return Ok((contains(owner.span, shape.span)
                && fence.is_some_and(|fact| {
                    fact.syntax_kind().as_str() == "markdown.code_block.module"
                        && contains(fact.span(), owner.span)
                }))
            .then_some(owner.local_id));
        }
        enclosing = owner.parent_entity;
    }
    Ok(None)
}

pub(super) fn bind_markdown_owner(
    fact: &SyntaxFact,
    enclosing: Option<u64>,
    drafts: &mut HashMap<u64, EntityDraft>,
    facts: &[SyntaxFact],
    strings: &mut usize,
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<(), AdapterError> {
    let Some(draft) = drafts.get(&fact.local_id()) else {
        return Ok(());
    };
    let parent = if shape(fact) {
        markdown_guest_module(draft, enclosing, drafts, facts, cancellation)?
    } else {
        draft.parent_entity.filter(|id| {
            drafts
                .get(id)
                .is_some_and(|owner| owner.parent_entity.is_some())
        })
    };
    let Some(parent) = parent.and_then(|id| drafts.get(&id)) else {
        return Ok(());
    };
    let parent_id = parent.local_id;
    let qualified_length = checked_add(checked_add(parent.qualified_length, 2)?, draft.name.len())?;
    account_string(
        strings,
        qualified_length
            .checked_sub(draft.qualified_length)
            .ok_or(SinkError::AccountingOverflow)?,
        limits,
    )?;
    let draft = drafts
        .get_mut(&fact.local_id())
        .ok_or_else(|| provider_failure("typescript-source-object-owner"))?;
    draft.parent_entity = Some(parent_id);
    draft.qualified_length = qualified_length;
    Ok(())
}

pub(super) fn validate_owner(
    draft: &EntityDraft,
    lowering: &Lowering<'_, '_>,
    materialized: &HashMap<u64, MaterializedEntity>,
) -> Result<(), AdapterError> {
    let facts = lowering.coordinates.facts();
    let Some(declaration) = lookup(facts, draft.local_id) else {
        return Ok(());
    };
    if shape(declaration)
        && let Some(parent) = draft.parent_entity
    {
        let module = materialized
            .get(&parent)
            .filter(|entity| {
                entity.record.kind == EntityKind::Module && entity.record.language == draft.language
            })
            .ok_or_else(|| provider_failure("typescript-source-object-owner"))?;
        let owner = lookup(facts, parent)
            .filter(|fact| contains(fact.span(), declaration.span()))
            .ok_or_else(|| provider_failure("typescript-source-object-owner"))?;
        if module.record.evidence.source.as_ref().map(SourceRef::span)
            != Some(lowering.coordinates.physical(owner.span())?)
        {
            return Err(provider_failure("typescript-source-object-owner"));
        }
    }
    if !field(declaration) {
        return Ok(());
    }
    let owner = declaration
        .parent()
        .and_then(|id| lookup(facts, id))
        .filter(|fact| shape(fact))
        .ok_or_else(|| provider_failure("typescript-source-object-owner"))?;
    let actual = draft
        .parent_entity
        .filter(|id| *id == owner.local_id())
        .and_then(|id| materialized.get(&id))
        .ok_or_else(|| provider_failure("typescript-source-object-owner"))?;
    if actual.record.kind != EntityKind::Struct
        || actual.record.language != draft.language
        || actual.record.language
            != if javascript(owner) {
                "javascript"
            } else {
                "typescript"
            }
        || actual.record.canonical_name != NAME
        || actual.record.flags != [EntityFlag::Synthetic]
        || actual.definition_local_id != Some(owner.local_id())
        || actual.record.evidence.source.as_ref().map(SourceRef::span)
            != Some(lowering.coordinates.physical(owner.span())?)
        || !contains(owner.span(), declaration.span())
    {
        return Err(provider_failure("typescript-source-object-owner"));
    }
    Ok(())
}
