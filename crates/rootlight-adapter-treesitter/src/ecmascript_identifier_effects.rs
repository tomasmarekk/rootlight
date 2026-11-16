//! Preserve direct identifier assignment and update effects without target proof.
//! Full native operations authenticate operators; these occurrences describe
//! potential source effects, including conditional logical assignments.

use crate::{
    GrammarFamily,
    query_pack::{QueryCandidate, StructuralRole},
};
use rootlight_adapter_sdk::{AdapterError, SyntaxFact, SyntaxFactKind};
use rootlight_cancel::Cancellation;
use rootlight_ir::OccurrenceRole;
use tree_sitter::Node;

pub(crate) const GAP: &str = "ecmascript-identifier-effect-binding-and-legality-unavailable";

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
        Operation {
            token: $token,
            form: Form::$form,
            names: [
                concat!("javascript.unproved_identifier_", $name, "_write"),
                concat!("javascript.unproved_identifier_", $name, "_read"),
                concat!("typescript.unproved_identifier_", $name, "_write"),
                concat!("typescript.unproved_identifier_", $name, "_read"),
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

fn operation(label: &str) -> Option<(&Operation, usize)> {
    operation_base(label.strip_suffix(".reference")?)
}

fn operation_base(base: &str) -> Option<(&Operation, usize)> {
    for operation in &OPERATIONS {
        for (index, name) in operation.names.iter().enumerate() {
            if base == *name && (index.is_multiple_of(2) || operation.token != "=") {
                return Some((operation, index));
            }
        }
    }
    None
}

/// Keeps the closed source-effect name bank in the mandatory identity scan.
pub(crate) fn required_reference(candidate: QueryCandidate) -> bool {
    candidate.required
        && candidate.role == StructuralRole::Reference
        && operation_base(candidate.syntax).is_some()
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
    operation(label).map(|(_, index)| {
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
    )
}

/// Requires an effect label and full-operation witness from the same language.
pub(crate) fn matches_operation(label: &str, metadata: &str) -> bool {
    operation(label).is_some_and(|(_, index)| {
        metadata
            == if index < 2 {
                "javascript.identifier_effect.signature"
            } else {
                "typescript.identifier_effect.signature"
            }
    })
}

/// Selects direct Identifier operations while leaving binding and member targets alone.
pub(crate) fn reserved(node: Node<'_>, role: StructuralRole) -> bool {
    role == StructuralRole::Signature
        && match node.kind() {
            "assignment_expression" | "augmented_assignment_expression" => node
                .child_by_field_name("left")
                .is_some_and(|name| matches!(name.kind(), "identifier" | "undefined")),
            "update_expression" => node
                .child_by_field_name("argument")
                .is_some_and(|name| matches!(name.kind(), "identifier" | "undefined")),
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
    let Some(name) = node
        .child_by_field_name(if update { "argument" } else { "left" })
        .filter(|name| {
            matches!(name.kind(), "identifier" | "undefined")
                && !name.is_missing()
                && !name.has_error()
        })
    else {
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
    let (form, operator) = if update && count == 2 && children[1] == Some(name) {
        (Form::Prefix, children[0])
    } else if update && count == 2 && children[0] == Some(name) {
        (Form::Postfix, children[1])
    } else if !update && count == 3 && children[0] == Some(name) && children[2] == right {
        (Form::Assignment, children[1])
    } else {
        return Ok(None);
    };
    let Some(operator) = operator else {
        return Ok(None);
    };
    let Some(operation) = OPERATIONS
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
        .checked_add(1)
        .ok_or(rootlight_adapter_sdk::SinkError::AccountingOverflow)?;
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
