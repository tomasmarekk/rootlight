//! Preserve identifier and dotted-member effects with native operation evidence.
//! The written target name anchors a potential effect while target binding and
//! assignment legality remain unavailable.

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
const MEMBER_NAMES: [&str; 2] = [
    "javascript.unproved_member_assign_write",
    "typescript.unproved_member_assign_write",
];
const MEMBER_METADATA: [&str; 2] = [
    "javascript.member_effect.signature",
    "typescript.member_effect.signature",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Assignment,
    Prefix,
    Postfix,
}

struct Operation {
    token: &'static str,
    form: Form,
    names: [&'static str; 4],
}
macro_rules! operation {
    ($token:literal, $form:ident, $name:literal) => {
        operation!("identifier", $token, $form, $name)
    };
    ($category:literal, $token:literal, $form:ident, $name:literal) => {
        Operation {
            token: $token,
            form: Form::$form,
            names: [
                concat!("javascript.unproved_", $category, "_", $name, "_write"),
                concat!("javascript.unproved_", $category, "_", $name, "_read"),
                concat!("typescript.unproved_", $category, "_", $name, "_write"),
                concat!("typescript.unproved_", $category, "_", $name, "_read"),
            ],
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

const MEMBER_UPDATES: [Operation; 4] = [
    operation!("member", "++", Prefix, "prefix_increment"),
    operation!("member", "++", Postfix, "postfix_increment"),
    operation!("member", "--", Prefix, "prefix_decrement"),
    operation!("member", "--", Postfix, "postfix_decrement"),
];

// These operators eagerly read their target before writing; logical assignment is conditional.
const MEMBER_EAGER_COMPOUNDS: [Operation; 12] = [
    operation!("member", "+=", Assignment, "add"),
    operation!("member", "-=", Assignment, "subtract"),
    operation!("member", "*=", Assignment, "multiply"),
    operation!("member", "/=", Assignment, "divide"),
    operation!("member", "%=", Assignment, "remainder"),
    operation!("member", "**=", Assignment, "exponent"),
    operation!("member", "<<=", Assignment, "shift_left"),
    operation!("member", ">>=", Assignment, "shift_right"),
    operation!("member", ">>>=", Assignment, "shift_unsigned"),
    operation!("member", "&=", Assignment, "bit_and"),
    operation!("member", "^=", Assignment, "bit_xor"),
    operation!("member", "|=", Assignment, "bit_or"),
];

fn member_operation(base: &str) -> Option<usize> {
    MEMBER_NAMES.iter().position(|name| *name == base)
}

fn operation_base(base: &str) -> Option<(&Operation, usize, bool)> {
    for (operation, member) in OPERATIONS
        .iter()
        .map(|operation| (operation, false))
        .chain(MEMBER_UPDATES.iter().map(|operation| (operation, true)))
        .chain(
            MEMBER_EAGER_COMPOUNDS
                .iter()
                .map(|operation| (operation, true)),
        )
    {
        for (index, name) in operation.names.iter().enumerate() {
            if base == *name && (index.is_multiple_of(2) || operation.token != "=") {
                return Some((operation, index, member));
            }
        }
    }
    None
}

/// Keeps the closed source-effect name bank in the mandatory identity scan.
pub(crate) fn required_reference(candidate: QueryCandidate) -> bool {
    candidate.required
        && candidate.role == StructuralRole::Reference
        && (member_operation(candidate.syntax).is_some()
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
    if member_operation(base).is_some() {
        return Some(OccurrenceRole::Write);
    }
    operation_base(base).map(|(_, index, _)| {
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
    matches!(
        label,
        "javascript.identifier_effect.signature" | "typescript.identifier_effect.signature"
    ) || MEMBER_METADATA.contains(&label)
}

/// Returns the witness label and native child distance for one closed effect.
pub(crate) fn operation_parent(label: &str) -> Option<(&'static str, usize)> {
    let base = label.strip_suffix(".reference")?;
    if let Some(index) = member_operation(base) {
        return Some((MEMBER_METADATA[index], 2));
    }
    let (_, index, member) = operation_base(base)?;
    if member {
        return Some((MEMBER_METADATA[index / 2], 2));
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
    if label.strip_suffix(".reference").is_some_and(|base| {
        member_operation(base).is_some()
            || operation_base(base).is_some_and(|(_, _, member)| member)
    }) {
        MEMBER_GAP
    } else {
        IDENTIFIER_GAP
    }
}

/// Selects direct identifiers and source effects on a plain dotted member chain.
pub(crate) fn reserved(node: Node<'_>, role: StructuralRole) -> bool {
    role == StructuralRole::Signature
        && match node.kind() {
            "assignment_expression" => node.child_by_field_name("left").is_some_and(|target| {
                matches!(
                    target.kind(),
                    "identifier" | "undefined" | "member_expression"
                )
            }),
            "augmented_assignment_expression" => {
                node.child_by_field_name("left").is_some_and(|name| {
                    matches!(
                        name.kind(),
                        "identifier" | "undefined" | "member_expression"
                    )
                })
            }
            "update_expression" => node.child_by_field_name("argument").is_some_and(|name| {
                matches!(
                    name.kind(),
                    "identifier" | "undefined" | "member_expression"
                )
            }),
            _ => false,
        }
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
    let update = node.kind() == "update_expression";
    let compound = node.kind() == "augmented_assignment_expression";
    let Some(target) = node
        .child_by_field_name(if update { "argument" } else { "left" })
        .filter(|target| !target.is_missing() && !target.has_error())
    else {
        return Ok(None);
    };
    let member = (update || compound || node.kind() == "assignment_expression")
        && target.kind() == "member_expression";
    let name = if member {
        let Some(name) = dotted_member_name(target, source, cancel)? else {
            return Ok(None);
        };
        name
    } else if matches!(target.kind(), "identifier" | "undefined") {
        target
    } else {
        return Ok(None);
    };
    let Some(raw_name) = source
        .get(name.byte_range())
        .and_then(|raw| std::str::from_utf8(raw).ok())
    else {
        return Ok(None);
    };
    if rootlight_adapter_sdk::canonical_ecmascript_identifier(raw_name, raw_name.len()).is_none() {
        return Ok(None);
    }
    let right = if update {
        None
    } else {
        node.child_by_field_name("right")
    };
    if !update && right.is_none() {
        return Ok(None);
    }
    let Some([first, second, third]) = written_children(node, cancel)? else {
        return Ok(None);
    };
    let (form, operator) = if update && third.is_none() && second == Some(target) {
        (Form::Prefix, first)
    } else if update && third.is_none() && first == Some(target) {
        (Form::Postfix, second)
    } else if !update && first == Some(target) && third == right {
        (Form::Assignment, second)
    } else {
        return Ok(None);
    };
    let Some(operator) = operator else {
        return Ok(None);
    };
    let operations = if member && update {
        &MEMBER_UPDATES[..]
    } else if member && compound {
        &MEMBER_EAGER_COMPOUNDS[..]
    } else {
        &OPERATIONS[..]
    };
    let Some(operation) = operations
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
    let name_depth = depth
        .checked_add(if member { 2 } else { 1 })
        .ok_or(rootlight_adapter_sdk::SinkError::AccountingOverflow)?;
    if member {
        let index = offset / 2;
        return Ok(Some([
            Some(make(
                node,
                StructuralRole::Signature,
                if index == 0 {
                    "javascript.member_effect"
                } else {
                    "typescript.member_effect"
                },
                depth,
            )),
            Some(make(
                name,
                StructuralRole::Reference,
                if operation.token != "=" {
                    operation.names[offset]
                } else {
                    MEMBER_NAMES[index]
                },
                name_depth,
            )),
            (operation.token != "=").then(|| {
                make(
                    name,
                    StructuralRole::Reference,
                    operation.names[offset + 1],
                    name_depth,
                )
            }),
        ]));
    }
    Ok(Some([
        Some(make(
            node,
            StructuralRole::Signature,
            if offset == 0 {
                "javascript.identifier_effect"
            } else {
                "typescript.identifier_effect"
            },
            depth,
        )),
        Some(make(
            name,
            StructuralRole::Reference,
            operation.names[offset],
            name_depth,
        )),
        (operation.token != "=").then(|| {
            make(
                name,
                StructuralRole::Reference,
                operation.names[offset + 1],
                name_depth,
            )
        }),
    ]))
}

// The native member field may also carry optional or private access. Walk
// the receiver chain so those forms cannot borrow an outer plain dot.
fn dotted_member_name<'tree>(
    mut member: Node<'tree>,
    source: &[u8],
    cancel: &Cancellation,
) -> Result<Option<Node<'tree>>, AdapterError> {
    let name = member.child_by_field_name("property");
    loop {
        let (Some(object), Some(property), Some(children)) = (
            member.child_by_field_name("object"),
            member.child_by_field_name("property"),
            written_children(member, cancel)?,
        ) else {
            return Ok(None);
        };
        if property.kind() != "property_identifier"
            || children[0] != Some(object)
            || !children[1]
                .is_some_and(|dot| dot.kind() == "." && source.get(dot.byte_range()) == Some(b"."))
            || children[2] != Some(property)
        {
            return Ok(None);
        }
        match object.kind() {
            "identifier" | "this" | "super" => return Ok(name),
            "member_expression" => member = object,
            _ => return Ok(None),
        }
    }
}

fn written_children<'tree>(
    node: Node<'tree>,
    cancel: &Cancellation,
) -> Result<Option<[Option<Node<'tree>>; 3]>, AdapterError> {
    let mut children = [None; 3];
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
