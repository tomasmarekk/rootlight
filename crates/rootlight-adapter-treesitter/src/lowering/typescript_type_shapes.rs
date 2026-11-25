//! Source-owned anonymous type literals retain written structure without value bindings.

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    Literal,
    Pattern,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Literal => "<type-literal>",
            Self::Pattern => "<type-pattern>",
        }
    }

    pub(super) fn definition(self) -> &'static str {
        match self {
            Self::Literal => "typescript.source_type_shape.definition",
            Self::Pattern => "typescript.pattern_type_shape.definition",
        }
    }
}

pub(super) fn role(fact: &SyntaxFact) -> Option<Role> {
    match fact.syntax_kind().as_str() {
        "typescript.source_type_shape.signature" => Some(Role::Literal),
        "typescript.pattern_type_shape.signature" => Some(Role::Pattern),
        _ => None,
    }
}

pub(super) fn field(fact: &SyntaxFact) -> bool {
    fact.syntax_kind().as_str() == "typescript.source_shape_field.declaration"
}

pub(super) fn method_owner(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && fact.syntax_kind().as_str() == "typescript.source_shape_method_owner.signature"
}

pub(super) fn named_method_metadata(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && matches!(
            fact.syntax_kind().as_str(),
            "typescript.named_interface_method.signature"
                | "typescript.named_alias_method.signature"
        )
}

pub(super) fn name_reference(fact: &SyntaxFact) -> bool {
    matches!(
        fact.syntax_kind().as_str(),
        "typescript.source_shape.property_identifier.reference"
            | "typescript.source_shape.string.reference"
    )
}

pub(super) fn direct_quoted_interface_property_owner(
    declaration: &SyntaxFact,
    definition: &SyntaxFact,
    selected: Option<u64>,
    drafts: &HashMap<u64, EntityDraft>,
    facts: &[SyntaxFact],
) -> bool {
    let Some(parent) = declaration
        .parent()
        .filter(|parent| Some(*parent) == selected)
        .and_then(|parent| lookup(facts, parent))
    else {
        return false;
    };
    declaration.kind() == SyntaxFactKind::Declaration
        && declaration.syntax_kind().as_str() == "typescript.field.declaration"
        && definition.kind() == SyntaxFactKind::Occurrence
        && definition.parent() == Some(declaration.local_id())
        && definition.span().start_byte() < definition.span().end_byte()
        && contains(declaration.span(), definition.span())
        && parent.kind() == SyntaxFactKind::Declaration
        && parent.syntax_kind().as_str() == "typescript.interface.declaration"
        && contains(parent.span(), declaration.span())
        && parent.span() != declaration.span()
        && drafts.get(&parent.local_id()).is_some_and(|owner| {
            owner.kind == EntityKind::Interface
                && owner.language == "typescript"
                && owner
                    .definition_local_id
                    .and_then(|id| lookup(facts, id))
                    .is_some_and(|name| {
                        name.kind() == SyntaxFactKind::Occurrence
                            && name.parent() == Some(parent.local_id())
                            && name.syntax_kind().as_str()
                                == "typescript.type_identifier.definition"
                            && contains(parent.span(), name.span())
                            && name.span().end_byte() <= declaration.span().start_byte()
                    })
        })
}

pub(super) fn direct_alias_owner(
    declaration: &SyntaxFact,
    definition: Option<&SyntaxFact>,
    selected: Option<u64>,
    drafts: &HashMap<u64, EntityDraft>,
    facts: &[SyntaxFact],
) -> bool {
    if !definition.is_some_and(|fact| {
        fact.syntax_kind().as_str() == "typescript.type_alias.property_identifier.definition"
    }) {
        return true;
    }
    let Some(parent) = declaration
        .parent()
        .and_then(|id| lookup(facts, id))
        .filter(|fact| fact.kind() == SyntaxFactKind::Declaration)
    else {
        // Function-type return paths retain their existing separate owner proof.
        return true;
    };
    parent.syntax_kind().as_str() == "typescript.type_alias.declaration"
        && selected == Some(parent.local_id())
        && drafts.get(&parent.local_id()).is_some_and(|owner| {
            owner.kind == EntityKind::TypeAlias
                && owner
                    .definition_local_id
                    .and_then(|id| lookup(facts, id))
                    .is_some_and(|name| {
                        name.kind() == SyntaxFactKind::Occurrence
                            && name.parent() == Some(parent.local_id())
                            && matches!(
                                name.syntax_kind().as_str(),
                                "typescript.type_identifier.definition"
                                    | "typescript.local_type_alias.type_identifier.definition"
                            )
                    })
        })
}

pub(super) fn contains(outer: SourceSpan, inner: SourceSpan) -> bool {
    outer.file() == inner.file()
        && outer.start_byte() <= inner.start_byte()
        && inner.end_byte() <= outer.end_byte()
}

pub(super) fn lookup(facts: &[SyntaxFact], id: u64) -> Option<&SyntaxFact> {
    facts
        .binary_search_by_key(&id, SyntaxFact::local_id)
        .ok()
        .map(|index| &facts[index])
}

pub(super) fn rooted(
    fact: &SyntaxFact,
    facts: &[SyntaxFact],
    full: SourceSpan,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let mut child = fact;
    let mut module = None;
    for _ in 0..=fact.depth() {
        cancellation.check()?;
        let Some(parent) = child.parent().and_then(|id| lookup(facts, id)) else {
            return Ok(false);
        };
        if parent.depth() >= child.depth()
            || !contains(full, parent.span())
            || !contains(parent.span(), child.span())
        {
            return Ok(false);
        }
        if parent.kind() == SyntaxFactKind::Module {
            module = Some(parent.span());
        }
        if parent.kind() == SyntaxFactKind::Root {
            return Ok(parent.parent().is_none() && parent.span() == full && module == Some(full));
        }
        child = parent;
    }
    Ok(false)
}

pub(super) struct Plan {
    pub(super) drafts: Vec<EntityDraft>,
    pub(super) refused: BTreeSet<u64>,
    pub(super) method_owners: BTreeMap<u64, u64>,
}

pub(super) fn validate_owner(
    draft: &EntityDraft,
    lowering: &Lowering<'_, '_>,
    materialized: &HashMap<u64, MaterializedEntity>,
    method_owners: &BTreeMap<u64, u64>,
) -> Result<(), AdapterError> {
    let facts = lowering.coordinates.facts();
    let metadata = if let Some(&owner) = method_owners.get(&draft.local_id) {
        if draft.kind != EntityKind::Method {
            return Err(provider_failure("typescript-source-shape-method-owner"));
        }
        lookup(facts, owner).filter(|fact| role(fact) == Some(Role::Literal))
    } else if let Some(declaration) = lookup(facts, draft.local_id).filter(|fact| field(fact)) {
        declaration
            .parent()
            .and_then(|id| lookup(facts, id))
            .filter(|fact| role(fact).is_some())
    } else {
        return Ok(());
    }
    .ok_or_else(|| provider_failure("typescript-source-shape-owner"))?;
    let owner = draft
        .parent_entity
        .filter(|id| *id == metadata.local_id())
        .and_then(|id| materialized.get(&id))
        .ok_or_else(|| provider_failure("typescript-source-shape-owner"))?;
    if owner.record.kind != EntityKind::Struct
        || owner.record.language != "typescript"
        || owner.record.flags != [EntityFlag::Synthetic]
        || owner.direct_parent != ContainerRef::File(lowering.full_source.span().file())
        || owner.definition_local_id != Some(metadata.local_id())
        || owner.record.evidence.source.as_ref().map(SourceRef::span)
            != Some(lowering.coordinates.physical(metadata.span())?)
        || !contains(metadata.span(), draft.span)
    {
        return Err(provider_failure("typescript-source-shape-owner"));
    }
    Ok(())
}

impl Plan {
    pub(super) fn new(
        lowering: &Lowering<'_, '_>,
        total_strings: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let facts = lowering.coordinates.facts();
        let full = lowering
            .source_view
            .projected_span(lowering.full_source.span())?;
        let mut bodies = BTreeMap::new();
        let mut definitions = HashMap::new();
        let mut method_certificates = BTreeMap::new();
        for (index, fact) in facts.iter().enumerate() {
            check_periodically(index, cancellation)?;
            if matches!(
                fact.syntax_kind().as_str(),
                "typescript.source_shape.property_identifier.definition"
                    | "typescript.source_shape.string.definition"
            ) && let Some(parent) = fact.parent()
            {
                definitions
                    .entry(parent)
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(fact));
            }
            if method_owner(fact) {
                method_certificates
                    .entry(fact.span())
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(fact));
            }
            if let Some(role) = role(fact) {
                let key = (fact.span().start_byte(), fact.span().end_byte());
                bodies
                    .entry(key)
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some((fact, role)));
            }
        }
        let mut plan = Self {
            drafts: Vec::new(),
            refused: BTreeSet::new(),
            method_owners: BTreeMap::new(),
        };
        let mut shapes = HashMap::new();
        let mut ordinals = [0u64; 2];
        for (_, body) in bodies {
            cancellation.check()?;
            let Some((fact, role)) = body else {
                continue;
            };
            let slot = usize::from(role == Role::Pattern);
            let ordinal = ordinals[slot];
            ordinals[slot] = ordinal
                .checked_add(1)
                .ok_or(SinkError::AccountingOverflow)?;
            if fact.kind() != SyntaxFactKind::Signature
                || !contains(full, fact.span())
                || !rooted(fact, facts, full, cancellation)?
            {
                plan.refused.insert(fact.local_id());
                continue;
            }
            let text = lowering.text_for_span(fact.span())?;
            if !text.starts_with('{') || !text.ends_with('}') {
                plan.refused.insert(fact.local_id());
                continue;
            }
            let mut hasher =
                blake3::Hasher::new_derive_key("rootlight.typescript-source-type-shape/1");
            hasher.update(&[u8::try_from(slot).map_err(|_| SinkError::AccountingOverflow)?]);
            hasher.update(&ordinal.to_be_bytes());
            let name = role.name();
            let mut draft = draft(
                fact,
                name.to_owned(),
                EntityKind::Struct,
                Some(fact.local_id()),
            );
            draft.synthetic = true;
            draft.scope_identity = Some(*hasher.finalize().as_bytes());
            account(&draft, total_strings, lowering.request.limits().ir())?;
            shapes.insert(fact.local_id(), fact);
            plan.drafts.push(draft);
        }
        if !method_certificates.is_empty() {
            let mut method_declarations = BTreeMap::new();
            for (index, declaration) in facts.iter().enumerate() {
                check_periodically(index, cancellation)?;
                if declaration.kind() == SyntaxFactKind::Declaration
                    && declaration.syntax_kind().as_str()
                        == "typescript.method_signature.declaration"
                    && let Some(Some(certificate)) = method_certificates.get(&declaration.span())
                    && let Some(owner) = certificate.parent().and_then(|id| shapes.get(&id))
                    && role(owner) == Some(Role::Literal)
                    && contains(owner.span(), declaration.span())
                    && owner.span().start_byte() < declaration.span().start_byte()
                    && declaration.span().end_byte() < owner.span().end_byte()
                    && owner.depth().checked_add(1) == Some(certificate.depth())
                {
                    method_declarations
                        .entry(declaration.span())
                        .and_modify(|entry| *entry = None)
                        .or_insert(Some((declaration.local_id(), owner.local_id())));
                }
            }
            // The certificate joins the materialized body and the ordinary
            // declaration without changing the method's lexical fact ancestry.
            for entry in method_declarations.into_values().flatten() {
                cancellation.check()?;
                plan.method_owners.insert(entry.0, entry.1);
            }
        }
        let mut names = BTreeMap::new();
        let mut duplicates = BTreeSet::new();
        for (index, declaration) in facts.iter().enumerate() {
            check_periodically(index, cancellation)?;
            if !field(declaration) {
                continue;
            }
            let Some(owner) = declaration.parent().and_then(|id| shapes.get(&id).copied()) else {
                plan.refused.insert(declaration.local_id());
                continue;
            };
            let Some(definition) = definitions.get(&declaration.local_id()).copied().flatten()
            else {
                plan.refused.insert(declaration.local_id());
                continue;
            };
            if declaration.kind() != SyntaxFactKind::Declaration
                || definition.kind() != SyntaxFactKind::Occurrence
                || !contains(owner.span(), declaration.span())
                || owner.span() == declaration.span()
                || !contains(declaration.span(), definition.span())
                || owner.depth().checked_add(1) != Some(declaration.depth())
                || declaration.depth().checked_add(1) != Some(definition.depth())
                || definition.span().start_byte() >= definition.span().end_byte()
            {
                plan.refused.insert(declaration.local_id());
                continue;
            }
            let text = lowering.text_for_span(definition.span())?;
            let name = if text.contains('\\') {
                None
            } else if definition.syntax_kind().as_str()
                == "typescript.source_shape.string.definition"
            {
                rootlight_adapter_sdk::decode_ecmascript_string_literal_with_owned_limit(
                    text,
                    lowering.request.limits().ir().max_string_bytes,
                    cancellation,
                )?
                .0
            } else {
                rootlight_adapter_sdk::canonical_ecmascript_identifier(
                    text,
                    lowering.request.limits().ir().max_string_bytes,
                )
                .map(|name| name.into_owned())
            };
            let Some(name) =
                name.filter(|name| !name.is_empty() && !name.chars().any(char::is_control))
            else {
                plan.refused.insert(declaration.local_id());
                continue;
            };
            let key = (owner.local_id(), name.clone());
            if let Some(previous) = names.insert(key, declaration.local_id()) {
                duplicates.insert(previous);
                duplicates.insert(declaration.local_id());
            }
            let mut field = draft(
                declaration,
                name,
                EntityKind::Field,
                Some(definition.local_id()),
            );
            if definition.syntax_kind().as_str() == "typescript.source_shape.string.definition" {
                field.authored_display_span = Some(definition.span());
                account_string(
                    total_strings,
                    text.len().saturating_sub(field.name.len()),
                    lowering.request.limits().ir(),
                )?;
            }
            field.parent_entity = Some(owner.local_id());
            field.qualified_length = role(owner)
                .ok_or_else(|| provider_failure("typescript-source-shape-role"))?
                .name()
                .len()
                .checked_add(2)
                .and_then(|length| length.checked_add(field.name.len()))
                .ok_or(SinkError::AccountingOverflow)?;
            account(&field, total_strings, lowering.request.limits().ir())?;
            plan.drafts.push(field);
        }
        plan.refused.extend(duplicates);
        plan.drafts
            .retain(|draft| !plan.refused.contains(&draft.local_id));
        Ok(plan)
    }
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

pub(super) fn draft(
    fact: &SyntaxFact,
    name: String,
    kind: EntityKind,
    definition: Option<u64>,
) -> EntityDraft {
    let length = name.len();
    EntityDraft {
        local_id: fact.local_id(),
        parent_entity: None,
        lexical_module: None,
        scope_identity: None,
        data_identity: None,
        data_root_entity: None,
        data_qualified_name: None,
        scope_collision_guard: None,
        qualified_prefix: None,
        synthetic: false,
        is_test: false,
        definition_local_id: definition,
        span: fact.span(),
        depth: fact.depth(),
        kind,
        name,
        authored_display_span: None,
        signature: String::new(),
        identity_discriminator: None,
        signature_evidence: None,
        signature_span: None,
        language: "typescript".to_owned(),
        qualified_length: length,
    }
}
