//! Expression-object certificates describe written members, not runtime values.
//! Only new facts acquire the source-shape owner; existing value and method
//! captures retain their original lexical parents.

use rootlight_adapter_sdk::canonical_ecmascript_identifier;
use tree_sitter::Node;

use super::{AdapterError, Cancellation, QueryCandidate, StructuralRole};

pub(in crate::query_pack) enum Capture {
    Other,
    Refused,
    Candidate(QueryCandidate),
}

fn clean(node: Node<'_>, source: &[u8]) -> bool {
    !node.is_error()
        && !node.is_missing()
        && !node.has_error()
        && node.start_byte() < node.end_byte()
        && source.get(node.byte_range()).is_some()
}

fn object(node: Node<'_>, source: &[u8]) -> bool {
    node.kind() == "object"
        && clean(node, source)
        && node
            .child(0)
            .is_some_and(|open| open.kind() == "{" && !open.is_missing())
        && node
            .child_count()
            .checked_sub(1)
            .and_then(|index| u32::try_from(index).ok())
            .and_then(|index| node.child(index))
            .is_some_and(|close| close.kind() == "}" && !close.is_missing())
}

fn pair(node: Node<'_>) -> Option<Node<'_>> {
    (node.kind() == "pair"
        && node
            .parent()
            .is_some_and(|parent| parent.kind() == "object"))
    .then_some(node)
}

fn static_key(node: Node<'_>) -> Option<Node<'_>> {
    pair(node)?
        .child_by_field_name("key")
        .filter(|key| matches!(key.kind(), "property_identifier" | "string" | "number"))
}

fn admitted_pair(
    node: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    let Some(key) = static_key(node) else {
        return Ok(false);
    };
    let Some(value) = node.child_by_field_name("value") else {
        return Ok(false);
    };
    if !clean(node, source)
        || !clean(key, source)
        || !clean(value, source)
        || !node.parent().is_some_and(|body| object(body, source))
        || node.start_byte() != key.start_byte()
        || key.end_byte() > value.start_byte()
        || value.end_byte() != node.end_byte()
    {
        return Ok(false);
    }
    if key.kind() == "property_identifier" {
        let Some(raw) = source.get(key.byte_range()) else {
            return Ok(false);
        };
        for chunk in raw.chunks(256) {
            cancellation.check()?;
            if chunk.contains(&b'\\') {
                return Ok(false);
            }
        }
        return Ok(std::str::from_utf8(raw)
            .ok()
            .and_then(|text| canonical_ecmascript_identifier(text, text.len()))
            .is_some());
    }
    // The CST certifies a primitive token. Materialization owns bounded string
    // decoding; numeric spelling remains source identity, not ToPropertyKey.
    Ok(true)
}

fn computed_key(node: Node<'_>) -> Option<Node<'_>> {
    pair(node)?
        .child_by_field_name("key")
        .filter(|key| key.kind() == "computed_property_name")
}

fn admitted_computed_pair(
    node: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    let Some(key) = computed_key(node) else {
        return Ok(false);
    };
    let Some(value) = node.child_by_field_name("value") else {
        return Ok(false);
    };
    if !clean(node, source)
        || !clean(key, source)
        || !clean(value, source)
        || !node.parent().is_some_and(|body| object(body, source))
        || node.start_byte() != key.start_byte()
        || key.end_byte() > value.start_byte()
        || value.end_byte() != node.end_byte()
        || !key
            .child(0)
            .is_some_and(|open| open.kind() == "[" && !open.is_missing())
        || !key
            .child_count()
            .checked_sub(1)
            .and_then(|index| u32::try_from(index).ok())
            .and_then(|index| key.child(index))
            .is_some_and(|close| close.kind() == "]" && !close.is_missing())
    {
        return Ok(false);
    }
    let mut expression = None;
    for index in 0..key.named_child_count() {
        cancellation.check()?;
        let Some(child) = u32::try_from(index)
            .ok()
            .and_then(|index| key.named_child(index))
        else {
            return Ok(false);
        };
        if child.kind() == "comment" {
            continue;
        }
        if expression.is_some()
            || !clean(child, source)
            || child.start_byte() <= key.start_byte()
            || child.end_byte() >= key.end_byte()
        {
            return Ok(false);
        }
        expression = Some(child);
    }
    Ok(expression.is_some())
}

pub(in crate::query_pack) fn spread_candidates(
    node: Node<'_>,
    role: StructuralRole,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<[QueryCandidate; 2]>, AdapterError> {
    if role != StructuralRole::Signature
        || node.kind() != "spread_element"
        || !clean(node, source)
        || !node.parent().is_some_and(|parent| object(parent, source))
        || !node
            .child(0)
            .is_some_and(|ellipsis| ellipsis.kind() == "..." && !ellipsis.is_missing())
    {
        return Ok(None);
    }
    let mut operand = None;
    for index in 0..node.named_child_count() {
        cancellation.check()?;
        let Some(child) = u32::try_from(index)
            .ok()
            .and_then(|index| node.named_child(index))
        else {
            return Ok(None);
        };
        if child.kind() == "comment" {
            continue;
        }
        if operand.is_some()
            || !clean(child, source)
            || child.start_byte() <= node.start_byte()
            || child.end_byte() != node.end_byte()
        {
            return Ok(None);
        }
        operand = Some(child);
    }
    let Some(operand) = operand else {
        return Ok(None);
    };
    let depth = super::super::native_depth(node, cancellation)?;
    Ok(Some([
        QueryCandidate {
            start: node.start_byte(),
            end: node.end_byte(),
            role,
            syntax: "typescript.source_object_spread",
            required: true,
            native_depth: depth,
        },
        QueryCandidate {
            start: operand.start_byte(),
            end: operand.end_byte(),
            role,
            syntax: "typescript.source_object_spread_operand",
            required: true,
            native_depth: depth
                .checked_add(1)
                .ok_or(rootlight_adapter_sdk::SinkError::AccountingOverflow)?,
        },
    ]))
}

pub(in crate::query_pack) fn key_expression_candidate(
    node: Node<'_>,
    role: StructuralRole,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<QueryCandidate>, AdapterError> {
    if role != StructuralRole::Signature || node.kind() == "comment" {
        return Ok(None);
    }
    let Some(key) = node
        .parent()
        .filter(|key| key.kind() == "computed_property_name")
    else {
        return Ok(None);
    };
    let Some(owner) = key
        .parent()
        .filter(|owner| computed_key(*owner) == Some(key))
    else {
        return Ok(None);
    };
    if !admitted_computed_pair(owner, source, cancellation)? {
        return Ok(None);
    }
    Ok(Some(QueryCandidate {
        start: node.start_byte(),
        end: node.end_byte(),
        role,
        syntax: "typescript.source_object_key_expression",
        required: true,
        native_depth: super::super::native_depth(key, cancellation)?
            .checked_add(1)
            .ok_or(rootlight_adapter_sdk::SinkError::AccountingOverflow)?,
    }))
}

pub(in crate::query_pack) fn parameter_member_candidates(
    node: Node<'_>,
    role: StructuralRole,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<[QueryCandidate; 3]>, AdapterError> {
    if role != StructuralRole::Signature || node.kind() != "member_expression" {
        return Ok(None);
    }
    let Some(key) = node
        .parent()
        .filter(|key| key.kind() == "computed_property_name")
    else {
        return Ok(None);
    };
    let Some(owner) = key
        .parent()
        .filter(|owner| computed_key(*owner) == Some(key))
    else {
        return Ok(None);
    };
    let Some(receiver) = node
        .child_by_field_name("object")
        .filter(|receiver| receiver.kind() == "identifier")
    else {
        return Ok(None);
    };
    let Some(member) = node
        .child_by_field_name("property")
        .filter(|member| member.kind() == "property_identifier")
    else {
        return Ok(None);
    };
    if !admitted_computed_pair(owner, source, cancellation)?
        || receiver.start_byte() != node.start_byte()
        || member.end_byte() != node.end_byte()
    {
        return Ok(None);
    }
    let mut part = 0;
    for index in 0..node.child_count() {
        cancellation.check()?;
        let Some(child) = u32::try_from(index)
            .ok()
            .and_then(|index| node.child(index))
        else {
            return Ok(None);
        };
        if child.kind() == "comment" {
            continue;
        }
        let expected = match part {
            0 => child == receiver,
            1 => child.kind() == ".",
            2 => child == member,
            _ => false,
        };
        if !expected || !clean(child, source) {
            return Ok(None);
        }
        part += 1;
    }
    if part != 3 {
        return Ok(None);
    }
    let depth = super::super::native_depth(key, cancellation)?
        .checked_add(1)
        .ok_or(rootlight_adapter_sdk::SinkError::AccountingOverflow)?;
    let child_depth = depth
        .checked_add(1)
        .ok_or(rootlight_adapter_sdk::SinkError::AccountingOverflow)?;
    Ok(Some([
        QueryCandidate {
            start: node.start_byte(),
            end: node.end_byte(),
            role,
            syntax: "typescript.source_object_parameter_member_key",
            required: true,
            native_depth: depth,
        },
        QueryCandidate {
            start: receiver.start_byte(),
            end: receiver.end_byte(),
            role,
            syntax: "typescript.source_object_parameter_member_receiver",
            required: true,
            native_depth: child_depth,
        },
        QueryCandidate {
            start: member.start_byte(),
            end: member.end_byte(),
            role,
            syntax: "typescript.source_object_parameter_member_name",
            required: true,
            native_depth: child_depth,
        },
    ]))
}

fn literal_key<'tree>(
    key: Node<'tree>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<Node<'tree>>, AdapterError> {
    let Some(owner) = key
        .parent()
        .filter(|owner| computed_key(*owner) == Some(key))
    else {
        return Ok(None);
    };
    if !admitted_computed_pair(owner, source, cancellation)? {
        return Ok(None);
    }
    let mut current = key;
    for _ in 0..128 {
        cancellation.check()?;
        if current.kind() == "string" {
            return Ok(Some(current));
        }
        let required = match current.kind() {
            "computed_property_name" => 1,
            "parenthesized_expression" if current.child_by_field_name("type").is_none() => 1,
            "as_expression" => 2,
            _ => return Ok(None),
        };
        let mut first = None;
        let mut count = 0_usize;
        for index in 0..current.named_child_count() {
            cancellation.check()?;
            let Some(child) = u32::try_from(index)
                .ok()
                .and_then(|index| current.named_child(index))
            else {
                return Ok(None);
            };
            if child.kind() == "comment" {
                continue;
            }
            count += 1;
            if count > required {
                return Ok(None);
            }
            first.get_or_insert(child);
        }
        if count != required {
            return Ok(None);
        }
        let Some(next) = first else { return Ok(None) };
        current = next;
    }
    Ok(None)
}

fn shorthand(node: Node<'_>) -> bool {
    node.kind() == "shorthand_property_identifier"
        && node
            .parent()
            .is_some_and(|parent| parent.kind() == "object")
}

fn admitted_shorthand(
    node: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    if !shorthand(node)
        || !clean(node, source)
        || !node.parent().is_some_and(|body| object(body, source))
    {
        return Ok(false);
    }
    let Some(raw) = source.get(node.byte_range()) else {
        return Ok(false);
    };
    for chunk in raw.chunks(256) {
        cancellation.check()?;
        if chunk.contains(&b'\\') {
            return Ok(false);
        }
    }
    Ok(std::str::from_utf8(raw)
        .ok()
        .and_then(|text| canonical_ecmascript_identifier(text, text.len()))
        .is_some())
}

pub(in crate::query_pack) fn capture(
    node: Node<'_>,
    role: StructuralRole,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Capture, AdapterError> {
    cancellation.check()?;
    if role == StructuralRole::Signature
        && let Some(key) = node
            .parent()
            .filter(|key| key.kind() == "computed_property_name")
        && key
            .parent()
            .is_some_and(|owner| computed_key(owner) == Some(key))
    {
        let Some(literal) = literal_key(key, source, cancellation)? else {
            return Ok(Capture::Refused);
        };
        // Only this new certificate flattens erased wrappers. Its private depth
        // names the bracket owner, while its source span remains the literal.
        let native_depth = super::super::native_depth(key, cancellation)?
            .checked_add(1)
            .ok_or(rootlight_adapter_sdk::SinkError::AccountingOverflow)?;
        return Ok(Capture::Candidate(QueryCandidate {
            start: literal.start_byte(),
            end: literal.end_byte(),
            role,
            syntax: "typescript.source_object_computed_literal",
            required: true,
            native_depth,
        }));
    }
    let syntax = if role == StructuralRole::Signature && node.kind() == "object" {
        if !object(node, source) {
            return Ok(Capture::Refused);
        }
        "typescript.source_object_shape"
    } else if role == StructuralRole::Declaration && shorthand(node) {
        if !node.parent().is_some_and(|body| object(body, source)) {
            return Ok(Capture::Refused);
        }
        "typescript.source_object_shorthand_field"
    } else if role == StructuralRole::Definition && shorthand(node) {
        if !admitted_shorthand(node, source, cancellation)? {
            return Ok(Capture::Refused);
        }
        "typescript.source_object_shorthand_field"
    } else if role == StructuralRole::Declaration && computed_key(node).is_some() {
        if !node.parent().is_some_and(|body| object(body, source)) {
            return Ok(Capture::Refused);
        }
        "typescript.source_object_computed_field"
    } else if role == StructuralRole::Definition
        && node
            .parent()
            .and_then(pair)
            .is_some_and(|owner| computed_key(owner) == Some(node))
    {
        if !admitted_computed_pair(
            node.parent().expect("checked pair parent"),
            source,
            cancellation,
        )? {
            return Ok(Capture::Refused);
        }
        if literal_key(node, source, cancellation)?.is_some() {
            "typescript.source_object_computed_literal_field"
        } else {
            "typescript.source_object_computed_field"
        }
    } else if role == StructuralRole::Declaration && static_key(node).is_some() {
        if !node.parent().is_some_and(|body| object(body, source)) {
            return Ok(Capture::Refused);
        }
        // Reserve every static source declaration before companion admission,
        // including duplicate names and peers with an unavailable certificate.
        "typescript.source_object_field"
    } else if role == StructuralRole::Definition
        && node.parent().and_then(pair).is_some_and(|owner| {
            owner.child_by_field_name("key") == Some(node) && static_key(owner) == Some(node)
        })
    {
        if !admitted_pair(
            node.parent().expect("checked pair parent"),
            source,
            cancellation,
        )? {
            return Ok(Capture::Refused);
        }
        match node.kind() {
            "property_identifier" => "typescript.source_object_field.property_identifier",
            "string" => "typescript.source_object_field.string",
            "number" => "typescript.source_object_field.number",
            _ => unreachable!("static key kinds were checked"),
        }
    } else if role == StructuralRole::Signature
        && node
            .parent()
            .is_some_and(|parent| parent.kind() == "object")
    {
        if !node.parent().is_some_and(|body| object(body, source))
            || matches!(node.kind(), "comment" | "method_definition")
            || admitted_pair(node, source, cancellation)?
            || admitted_shorthand(node, source, cancellation)?
            || admitted_computed_pair(node, source, cancellation)?
        {
            return Ok(Capture::Refused);
        }
        "typescript.source_object_member_unavailable"
    } else {
        return Ok(Capture::Other);
    };
    Ok(Capture::Candidate(QueryCandidate {
        start: node.start_byte(),
        end: node.end_byte(),
        role,
        syntax,
        required: true,
        native_depth: super::super::native_depth(node, cancellation)?,
    }))
}

/// Admit JavaScript's written static and shorthand fields.
/// Other expression members keep explicit source gaps and independent value captures.
pub(in crate::query_pack) fn javascript_capture(
    node: Node<'_>,
    role: StructuralRole,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Capture, AdapterError> {
    cancellation.check()?;
    let syntax = if matches!(role, StructuralRole::Scope | StructuralRole::Signature)
        && node.kind() == "object"
    {
        if !object(node, source) {
            return Ok(Capture::Refused);
        }
        if role == StructuralRole::Scope {
            "javascript.object"
        } else {
            "javascript.source_object_shape"
        }
    } else if role == StructuralRole::Declaration && shorthand(node) {
        if !node.parent().is_some_and(|body| object(body, source)) {
            return Ok(Capture::Refused);
        }
        "javascript.source_object_shorthand_field"
    } else if role == StructuralRole::Definition && shorthand(node) {
        if !admitted_shorthand(node, source, cancellation)? {
            return Ok(Capture::Refused);
        }
        "javascript.source_object_shorthand_field"
    } else if role == StructuralRole::Declaration && static_key(node).is_some() {
        if !node.parent().is_some_and(|body| object(body, source)) {
            return Ok(Capture::Refused);
        }
        "javascript.source_object_field"
    } else if role == StructuralRole::Definition
        && node.parent().and_then(pair).is_some_and(|owner| {
            owner.child_by_field_name("key") == Some(node) && static_key(owner) == Some(node)
        })
    {
        if !admitted_pair(
            node.parent().expect("checked pair parent"),
            source,
            cancellation,
        )? {
            return Ok(Capture::Refused);
        }
        match node.kind() {
            "property_identifier" => "javascript.source_object_field.property_identifier",
            "string" => "javascript.source_object_field.string",
            "number" => "javascript.source_object_field.number",
            _ => unreachable!("static key kinds were checked"),
        }
    } else if role == StructuralRole::Signature
        && node
            .parent()
            .is_some_and(|parent| parent.kind() == "object")
    {
        if !node.parent().is_some_and(|body| object(body, source))
            || matches!(node.kind(), "comment" | "method_definition")
            || admitted_pair(node, source, cancellation)?
            || admitted_shorthand(node, source, cancellation)?
        {
            return Ok(Capture::Refused);
        }
        // Computed keys and spreads keep a gap for unavailable member structure.
        "javascript.source_object_member_unavailable"
    } else {
        return Ok(Capture::Other);
    };
    Ok(Capture::Candidate(QueryCandidate {
        start: node.start_byte(),
        end: node.end_byte(),
        role,
        syntax,
        required: true,
        native_depth: super::super::native_depth(node, cancellation)?,
    }))
}
