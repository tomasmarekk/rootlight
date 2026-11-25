//! Preserve identifier and member effects with native operation evidence.
//! The written name or subscript anchors a potential effect while target binding and
//! operation legality remain unavailable.

use crate::{
    GrammarFamily,
    query_pack::{QueryCandidate, StructuralRole},
};
use rootlight_adapter_sdk::{AdapterError, SyntaxFact, SyntaxFactKind};
use rootlight_cancel::Cancellation;
use rootlight_ir::OccurrenceRole;
use tree_sitter::Node;

const IDENTIFIER_GAP: &str = "ecmascript-identifier-effect-binding-and-legality-unavailable";
const MEMBER_GAP: &str = "ecmascript-member-effect-binding-and-legality-unavailable";
const MEMBER_METADATA: [&str; 2] = [
    "javascript.member_effect.signature",
    "typescript.member_effect.signature",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Assignment,
    Prefix,
    Postfix,
    Delete,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EffectTarget {
    Identifier,
    Dot,
    Subscript,
}

impl EffectTarget {
    fn operations(self) -> &'static [Operation] {
        match self {
            Self::Identifier => &OPERATIONS,
            Self::Dot | Self::Subscript => &MEMBER_OPERATIONS,
        }
    }

    fn parent_distance(self) -> usize {
        match self {
            Self::Dot => 2,
            Self::Identifier | Self::Subscript => 1,
        }
    }
}

struct Operation {
    token: &'static str,
    form: Form,
    names: [&'static str; 4],
    subscript_names: Option<[&'static str; 4]>,
}

impl Operation {
    fn reads_target(&self) -> bool {
        self.token != "=" && self.form != Form::Delete
    }

    fn names_for(&self, target: EffectTarget) -> Option<&[&'static str; 4]> {
        match target {
            EffectTarget::Subscript => self.subscript_names.as_ref(),
            EffectTarget::Identifier | EffectTarget::Dot => Some(&self.names),
        }
    }
}

macro_rules! role_names {
    ($category:literal, $name:literal) => {
        [
            concat!("javascript.unproved_", $category, "_", $name, "_write"),
            concat!("javascript.unproved_", $category, "_", $name, "_read"),
            concat!("typescript.unproved_", $category, "_", $name, "_write"),
            concat!("typescript.unproved_", $category, "_", $name, "_read"),
        ]
    };
}

macro_rules! operation {
    ($token:literal, $form:ident, $name:literal) => {
        Operation {
            token: $token,
            form: Form::$form,
            names: role_names!("identifier", $name),
            subscript_names: None,
        }
    };
    (member, $token:literal, $form:ident, $name:literal) => {
        Operation {
            token: $token,
            form: Form::$form,
            names: role_names!("member", $name),
            subscript_names: Some(role_names!("member_subscript", $name)),
        }
    };
}
const OPERATIONS: [Operation; 20] = [
    operation!("=", Assignment, "assign"),
    operation!("+=", Assignment, "add"),
    operation!("-=", Assignment, "subtract"),
    operation!("*=", Assignment, "multiply"),
    operation!("/=", Assignment, "divide"),
    operation!("%=", Assignment, "remainder"),
    operation!("**=", Assignment, "exponent"),
    operation!("<<=", Assignment, "shift_left"),
    operation!(">>=", Assignment, "shift_right"),
    operation!(">>>=", Assignment, "shift_unsigned"),
    operation!("&=", Assignment, "bit_and"),
    operation!("^=", Assignment, "bit_xor"),
    operation!("|=", Assignment, "bit_or"),
    operation!("&&=", Assignment, "logical_and"),
    operation!("||=", Assignment, "logical_or"),
    operation!("??=", Assignment, "nullish"),
    operation!("++", Prefix, "prefix_increment"),
    operation!("++", Postfix, "postfix_increment"),
    operation!("--", Prefix, "prefix_decrement"),
    operation!("--", Postfix, "postfix_decrement"),
];

// Logical assignments are conditional and remain outside this operation bank.
const MEMBER_OPERATIONS: [Operation; 18] = [
    operation!(member, "=", Assignment, "assign"),
    operation!(member, "+=", Assignment, "add"),
    operation!(member, "-=", Assignment, "subtract"),
    operation!(member, "*=", Assignment, "multiply"),
    operation!(member, "/=", Assignment, "divide"),
    operation!(member, "%=", Assignment, "remainder"),
    operation!(member, "**=", Assignment, "exponent"),
    operation!(member, "<<=", Assignment, "shift_left"),
    operation!(member, ">>=", Assignment, "shift_right"),
    operation!(member, ">>>=", Assignment, "shift_unsigned"),
    operation!(member, "&=", Assignment, "bit_and"),
    operation!(member, "^=", Assignment, "bit_xor"),
    operation!(member, "|=", Assignment, "bit_or"),
    operation!(member, "++", Prefix, "prefix_increment"),
    operation!(member, "++", Postfix, "postfix_increment"),
    operation!(member, "--", Prefix, "prefix_decrement"),
    operation!(member, "--", Postfix, "postfix_decrement"),
    operation!(member, "delete", Delete, "delete"),
];

fn operation_base(base: &str) -> Option<(usize, EffectTarget)> {
    let (_, name) = base.split_once(".unproved_")?;
    let target = if name.starts_with("member_subscript_") {
        EffectTarget::Subscript
    } else if name.starts_with("member_") {
        EffectTarget::Dot
    } else {
        EffectTarget::Identifier
    };
    target.operations().iter().find_map(|operation| {
        operation
            .names_for(target)?
            .iter()
            .enumerate()
            .find(|(index, name)| {
                base == **name && (index.is_multiple_of(2) || operation.reads_target())
            })
            .map(|(index, _)| (index, target))
    })
}

/// Keeps the closed source-effect name bank in the mandatory identity scan.
pub(crate) fn required_reference(candidate: QueryCandidate) -> bool {
    candidate.required
        && candidate.role == StructuralRole::Reference
        && (crate::ecmascript_value_loads::labels(candidate.syntax).is_some()
            || operation_base(candidate.syntax).is_some())
}

/// Returns the source effect role only for closed native occurrence labels.
pub(crate) fn role(fact: &SyntaxFact) -> Option<OccurrenceRole> {
    if fact.kind() != SyntaxFactKind::Occurrence {
        return None;
    }
    label_role(fact.syntax_kind().as_str())
}

/// Decodes the closed operator/action label bank without inferring target binding.
pub(crate) fn label_role(label: &str) -> Option<OccurrenceRole> {
    let base = label.strip_suffix(".reference")?;
    if let Some(effect) = crate::ecmascript_value_loads::labels(base) {
        return Some(effect.role);
    }
    operation_base(base).map(|(index, _)| {
        if index.is_multiple_of(2) {
            OccurrenceRole::Write
        } else {
            OccurrenceRole::Read
        }
    })
}

/// Identifies the required full-operation witness of a native syntax fact.
pub(crate) fn metadata(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature && metadata_label(fact.syntax_kind().as_str())
}

/// Identifies exact full-operation metadata labels for both source languages.
pub(crate) fn metadata_label(label: &str) -> bool {
    metadata_key(label).is_some()
}

pub(crate) fn metadata_key(label: &str) -> Option<&'static str> {
    [
        "javascript.identifier_effect.signature",
        "typescript.identifier_effect.signature",
        "javascript.value_consumption.signature",
        "typescript.value_consumption.signature",
        MEMBER_METADATA[0],
        MEMBER_METADATA[1],
    ]
    .into_iter()
    .find(|candidate| *candidate == label)
}

/// Returns the witness label and native child distance for one closed effect.
pub(crate) fn operation_parent(label: &str) -> Option<(&'static str, usize)> {
    let base = label.strip_suffix(".reference")?;
    if let Some(effect) = crate::ecmascript_value_loads::labels(base) {
        return Some((effect.witness, effect.distance));
    }
    let (index, target) = operation_base(base)?;
    if target != EffectTarget::Identifier {
        return Some((MEMBER_METADATA[index / 2], target.parent_distance()));
    }
    Some((
        if index < 2 {
            "javascript.identifier_effect.signature"
        } else {
            "typescript.identifier_effect.signature"
        },
        1,
    ))
}

/// Returns the unresolved relation detail for a recognized source effect.
pub(crate) fn gap(label: &str) -> &'static str {
    if let Some(effect) = label
        .strip_suffix(".reference")
        .and_then(crate::ecmascript_value_loads::labels)
    {
        return if effect.lexical {
            "ecmascript-identifier-value-binding-unavailable"
        } else {
            "ecmascript-member-value-binding-unavailable"
        };
    }

    if label.strip_suffix(".reference").is_some_and(|base| {
        operation_base(base).is_some_and(|(_, target)| target != EffectTarget::Identifier)
    }) {
        MEMBER_GAP
    } else {
        IDENTIFIER_GAP
    }
}

/// Selects direct identifiers and member targets for source-effect validation.
pub(crate) fn reserved(node: Node<'_>, role: StructuralRole) -> bool {
    if role != StructuralRole::Signature {
        return false;
    }
    let field = match node.kind() {
        "assignment_expression" | "augmented_assignment_expression" => "left",
        "update_expression" => "argument",
        "unary_expression" => {
            return node
                .child_by_field_name("operator")
                .is_some_and(|operator| operator.kind() == "delete")
                && node.child_by_field_name("argument").is_some_and(|target| {
                    matches!(target.kind(), "member_expression" | "subscript_expression")
                });
        }
        _ => return false,
    };
    node.child_by_field_name(field).is_some_and(|name| {
        matches!(
            name.kind(),
            "identifier" | "undefined" | "member_expression" | "subscript_expression"
        )
    })
}

/// Authenticates native fields, token order and complete source before emitting effects.
///
/// Returns no facts for recovered or unsupported operations. Cancellation and
/// accounting failures abort extraction rather than retaining a partial operation.
pub(crate) fn capture(
    family: GrammarFamily,
    node: Node<'_>,
    source: &[u8],
    cancel: &Cancellation,
) -> Result<Option<[Option<QueryCandidate>; 3]>, AdapterError> {
    cancel.check()?;
    let offset = match family {
        GrammarFamily::JavaScript => 0,
        GrammarFamily::TypeScript => 2,
        _ => return Ok(None),
    };
    if node.is_missing() || node.has_error() || source.get(node.byte_range()).is_none() {
        return Ok(None);
    }
    let field = match node.kind() {
        "assignment_expression" | "augmented_assignment_expression" => "left",
        "update_expression" | "unary_expression" => "argument",
        _ => return Ok(None),
    };
    let Some(target) = node
        .child_by_field_name(field)
        .filter(|target| !target.is_missing() && !target.has_error())
    else {
        return Ok(None);
    };
    let kind = match target.kind() {
        "identifier" | "undefined" => EffectTarget::Identifier,
        "member_expression" => EffectTarget::Dot,
        "subscript_expression" => EffectTarget::Subscript,
        _ => return Ok(None),
    };
    let Some([first, second, third]) = written_children(node, cancel)? else {
        return Ok(None);
    };
    let (form, operator) = match node.kind() {
        "unary_expression"
            if third.is_none()
                && second == Some(target)
                && first == node.child_by_field_name("operator") =>
        {
            (Form::Delete, first)
        }
        "update_expression" if third.is_none() && second == Some(target) => (Form::Prefix, first),
        "update_expression" if third.is_none() && first == Some(target) => (Form::Postfix, second),
        "assignment_expression" | "augmented_assignment_expression"
            if first == Some(target)
                && third.is_some()
                && third == node.child_by_field_name("right") =>
        {
            (Form::Assignment, second)
        }
        _ => return Ok(None),
    };
    let Some(operator) = operator else {
        return Ok(None);
    };
    let Some(operation) = kind
        .operations()
        .iter()
        .find(|item| item.form == form && item.token == operator.kind())
    else {
        return Ok(None);
    };
    if (node.kind() == "assignment_expression") != (operation.token == "=")
        || source.get(operator.byte_range()) != Some(operation.token.as_bytes())
    {
        return Ok(None);
    }
    let Some(names) = operation.names_for(kind) else {
        return Ok(None);
    };
    let anchor = match kind {
        EffectTarget::Identifier => Some(target),
        EffectTarget::Dot | EffectTarget::Subscript => {
            member_anchor(target, kind, family, operation, source, cancel)?
        }
    };
    let Some(anchor) = anchor else {
        return Ok(None);
    };
    let Some(raw_name) = source
        .get(anchor.byte_range())
        .and_then(|raw| std::str::from_utf8(raw).ok())
    else {
        return Ok(None);
    };
    if kind != EffectTarget::Subscript
        && rootlight_adapter_sdk::canonical_ecmascript_identifier(raw_name, raw_name.len())
            .is_none()
    {
        return Ok(None);
    }
    let mut ancestor = node;
    let mut depth = 0usize;
    while let Some(parent) = ancestor.parent() {
        cancel.check()?;
        if parent.is_missing() || parent.is_error() {
            return Ok(None);
        }
        depth = depth
            .checked_add(1)
            .ok_or(rootlight_adapter_sdk::SinkError::AccountingOverflow)?;
        ancestor = parent;
    }
    let make = |node: Node<'_>, role, syntax, native_depth| QueryCandidate {
        start: node.start_byte(),
        end: node.end_byte(),
        role,
        syntax,
        required: true,
        native_depth,
    };
    let anchor_depth = depth
        .checked_add(kind.parent_distance())
        .ok_or(rootlight_adapter_sdk::SinkError::AccountingOverflow)?;
    let metadata = match (kind == EffectTarget::Identifier, family) {
        (true, GrammarFamily::JavaScript) => "javascript.identifier_effect",
        (true, _) => "typescript.identifier_effect",
        (false, GrammarFamily::JavaScript) => "javascript.member_effect",
        (false, _) => "typescript.member_effect",
    };
    Ok(Some([
        Some(make(node, StructuralRole::Signature, metadata, depth)),
        Some(make(
            anchor,
            StructuralRole::Reference,
            names[offset],
            anchor_depth,
        )),
        operation.reads_target().then(|| {
            make(
                anchor,
                StructuralRole::Reference,
                names[offset + 1],
                anchor_depth,
            )
        }),
    ]))
}

// Check each receiver link so a plain terminal cannot inherit an optional or private access.
fn member_anchor<'tree>(
    mut member: Node<'tree>,
    kind: EffectTarget,
    family: GrammarFamily,
    operation: &Operation,
    source: &[u8],
    cancel: &Cancellation,
) -> Result<Option<Node<'tree>>, AdapterError> {
    let anchor = if kind == EffectTarget::Subscript {
        Some(member)
    } else {
        member.child_by_field_name("property")
    };
    let punctuation = |token, expected| written_token_is(token, expected, source);
    loop {
        let Some(object) = member.child_by_field_name("object") else {
            return Ok(None);
        };
        let valid_access = match member.kind() {
            "member_expression" => {
                let Some([left, dot, property]) = written_children(member, cancel)? else {
                    return Ok(None);
                };
                left == Some(object)
                    && punctuation(dot, ".")
                    && property == member.child_by_field_name("property")
                    && property.is_some_and(|name| name.kind() == "property_identifier")
            }
            "subscript_expression" => {
                let Some([left, open, index, close]) = written_children(member, cancel)? else {
                    return Ok(None);
                };
                left == Some(object)
                    && punctuation(open, "[")
                    && index.is_some()
                    && index == member.child_by_field_name("index")
                    && punctuation(close, "]")
            }
            _ => false,
        };
        if !valid_access {
            return Ok(None);
        }
        if operation.token == "="
            && object.kind() == "parenthesized_expression"
            && grouped_assignment_or_logical(object, source, cancel)?
        {
            // The written property belongs to the outer assignment. Its
            // receiver comes from an evaluated expression with unknown binding.
            return Ok(anchor);
        }
        let object = if operation.token == "=" && object.kind() == "call_expression" {
            let Some([Some(callee), Some(arguments)]) = written_children(object, cancel)? else {
                return Ok(None);
            };
            if object.child_by_field_name("function") != Some(callee)
                || object.child_by_field_name("arguments") != Some(arguments)
                || arguments.kind() != "arguments"
                || !source
                    .get(arguments.byte_range())
                    .is_some_and(|raw| raw.starts_with(b"(") && raw.ends_with(b")"))
            {
                return Ok(None);
            }
            // Continue through the callee's access chain so an optional
            // receiver cannot qualify as an ordinary property write.
            callee
        } else {
            object
        };
        // TypeScript erases `as` and postfix non-null assertions. Check the
        // underlying receiver chain through their exact written grouping.
        let mut candidate = object;
        let mut asserted = false;
        while family == GrammarFamily::TypeScript
            && matches!(
                candidate.kind(),
                "parenthesized_expression" | "as_expression" | "non_null_expression"
            )
        {
            let Some([first, second, third]) = written_children(candidate, cancel)? else {
                return Ok(None);
            };
            let inner = match candidate.kind() {
                "parenthesized_expression"
                    if punctuation(first, "(") && punctuation(third, ")") =>
                {
                    second
                }
                "as_expression" if punctuation(second, "as") && third.is_some() => {
                    asserted = true;
                    first
                }
                "non_null_expression" if punctuation(second, "!") && third.is_none() => {
                    asserted = true;
                    first
                }
                _ => None,
            };
            let Some(inner) = inner else {
                return Ok(None);
            };
            candidate = inner;
        }
        let receiver = if asserted { candidate } else { object };
        match receiver.kind() {
            "identifier" | "this" => return Ok(anchor),
            "super" if operation.form != Form::Delete => return Ok(anchor),
            "member_expression" | "subscript_expression" => member = receiver,
            _ => return Ok(None),
        }
    }
}

fn grouped_assignment_or_logical(
    mut receiver: Node<'_>,
    source: &[u8],
    cancel: &Cancellation,
) -> Result<bool, AdapterError> {
    while receiver.kind() == "parenthesized_expression" {
        let Some([open, Some(inner), close]) = written_children(receiver, cancel)? else {
            return Ok(false);
        };
        if !written_token_is(open, "(", source) || !written_token_is(close, ")", source) {
            return Ok(false);
        }
        receiver = inner;
    }
    let Some([Some(left), Some(operator), Some(right)]) = written_children(receiver, cancel)?
    else {
        return Ok(false);
    };
    if receiver.child_by_field_name("left") != Some(left)
        || receiver.child_by_field_name("right") != Some(right)
    {
        return Ok(false);
    }
    let allowed = match receiver.kind() {
        "assignment_expression" => operator.kind() == "=",
        "binary_expression" => {
            receiver.child_by_field_name("operator") == Some(operator)
                && matches!(operator.kind(), "&&" | "||" | "??")
        }
        _ => false,
    };
    Ok(allowed && written_token_is(Some(operator), operator.kind(), source))
}

fn written_token_is(token: Option<Node<'_>>, expected: &str, source: &[u8]) -> bool {
    token.is_some_and(|token| {
        token.kind() == expected && source.get(token.byte_range()) == Some(expected.as_bytes())
    })
}

fn written_children<'tree, const N: usize>(
    node: Node<'tree>,
    cancel: &Cancellation,
) -> Result<Option<[Option<Node<'tree>>; N]>, AdapterError> {
    let mut children = [None; N];
    let mut count = 0usize;
    for index in 0..node.child_count() {
        cancel.check()?;
        let Some(child) = u32::try_from(index)
            .ok()
            .and_then(|index| node.child(index))
        else {
            return Ok(None);
        };
        if child.kind() == "comment" {
            continue;
        }
        if child.is_missing() || child.is_error() || count == children.len() {
            return Ok(None);
        }
        children[count] = Some(child);
        count += 1;
    }
    Ok(Some(children))
}
