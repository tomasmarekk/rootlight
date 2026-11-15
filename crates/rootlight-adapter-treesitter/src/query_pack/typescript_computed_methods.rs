//! Computed object methods own source declarations without asserting evaluated keys.

use rootlight_adapter_sdk::AdapterError;
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::{QueryCandidate, StructuralRole};

pub(super) enum Capture {
    Other,
    Refused,
    Candidate(QueryCandidate),
}

fn method(node: Node<'_>) -> Option<Node<'_>> {
    let candidate = if node.kind() == "method_definition" {
        node
    } else if node.kind() == "computed_property_name" {
        node.parent()?
    } else if node.parent()?.kind() == "computed_property_name" {
        node.parent()?.parent()?
    } else {
        node.parent()?
    };
    (candidate.kind() == "method_definition"
        && candidate
            .parent()
            .is_some_and(|parent| parent.kind() == "object")
        && candidate
            .child_by_field_name("name")
            .is_some_and(|name| name.kind() == "computed_property_name"))
    .then_some(candidate)
}

pub(super) fn capture(
    node: Node<'_>,
    role: StructuralRole,
    source: &[u8],
    maximum_nodes: usize,
    cancellation: &Cancellation,
) -> Result<Capture, AdapterError> {
    cancellation.check()?;
    let Some(method) = method(node) else {
        return Ok(Capture::Other);
    };
    let Some(name) = method.child_by_field_name("name") else {
        return Ok(Capture::Other);
    };
    let mut expression = None;
    for child in name.named_children(&mut name.walk()) {
        cancellation.check()?;
        if child.kind() != "comment" && expression.replace(child).is_some() {
            return Ok(Capture::Refused);
        }
    }
    let syntax = if node == method && role == StructuralRole::Declaration {
        // Reserve the route even when its certificate later refuses malformed syntax.
        return Ok(Capture::Candidate(QueryCandidate {
            start: node.start_byte(),
            end: node.end_byte(),
            role,
            syntax: "typescript.computed_source_method",
            required: true,
            native_depth: 0,
        }));
    } else if node == name && role == StructuralRole::Definition {
        "typescript.computed_source_method"
    } else if role == StructuralRole::Signature && method.child_by_field_name("body") == Some(node)
    {
        "typescript.computed_method_body"
    } else if role == StructuralRole::Signature && expression == Some(node) {
        "typescript.computed_method_evaluation"
    } else {
        return Ok(Capture::Other);
    };
    let Some(parameters) = method.child_by_field_name("parameters") else {
        return Ok(Capture::Refused);
    };
    let Some(body) = method.child_by_field_name("body") else {
        return Ok(Capture::Refused);
    };
    if method.has_error()
        || method.is_missing()
        || expression.is_none()
        || parameters.kind() != "formal_parameters"
        || body.kind() != "statement_block"
        || name.end_byte() > parameters.start_byte()
        || parameters.end_byte() > body.start_byte()
        || body.end_byte() != method.end_byte()
        || source.get(method.byte_range()).is_none()
    {
        return Ok(Capture::Refused);
    }
    let mut cursor = method.walk();
    let mut visited = 0usize;
    loop {
        cancellation.check()?;
        if visited >= maximum_nodes {
            return Ok(Capture::Refused);
        }
        visited += 1;
        let current = cursor.node();
        if current.is_error() || current.is_missing() {
            return Ok(Capture::Refused);
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return Ok(Capture::Candidate(QueryCandidate {
                    start: node.start_byte(),
                    end: node.end_byte(),
                    role,
                    syntax,
                    required: true,
                    native_depth: 0,
                }));
            }
        }
    }
}
