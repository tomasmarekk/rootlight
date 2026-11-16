//! Identify written object assignments without declaring their target names.
//! Existing identifier references keep their original lexical parentage.

use super::{AdapterError, Cancellation, QueryCandidate, StructuralRole};
use tree_sitter::Node;

pub(super) fn required_reference(
    node: Node<'_>,
    source: &[u8],
    cancel: &Cancellation,
) -> Result<bool, AdapterError> {
    let mut current = node;
    while let Some(parent) = current.parent() {
        cancel.check()?;
        if current.kind() == "object_pattern"
            && parent.kind() == "assignment_expression"
            && parent.child_by_field_name("left") == Some(current)
        {
            return Ok(capture(parent, StructuralRole::Signature, source, cancel)?.is_some());
        }
        current = parent;
    }
    Ok(false)
}

pub(super) fn reserved(node: Node<'_>, role: StructuralRole) -> bool {
    role == StructuralRole::Signature
        && (node.kind() == "assignment_expression"
            && node
                .child_by_field_name("left")
                .is_some_and(|left| left.kind() == "object_pattern")
            || node.kind() == "object_pattern"
                && node.parent().is_some_and(|parent| {
                    parent.kind() == "assignment_expression"
                        && parent.child_by_field_name("left") == Some(node)
                }))
}

pub(super) fn capture(
    node: Node<'_>,
    role: StructuralRole,
    source: &[u8],
    cancel: &Cancellation,
) -> Result<Option<QueryCandidate>, AdapterError> {
    if role != StructuralRole::Signature {
        return Ok(None);
    }
    let assignment = if node.kind() == "assignment_expression" {
        node
    } else if node.kind() == "object_pattern" {
        let Some(parent) = node.parent().filter(|parent| {
            parent.kind() == "assignment_expression"
                && parent.child_by_field_name("left") == Some(node)
        }) else {
            return Ok(None);
        };
        parent
    } else {
        return Ok(None);
    };
    let Some(pattern) = assignment
        .child_by_field_name("left")
        .filter(|left| left.kind() == "object_pattern")
    else {
        return Ok(None);
    };
    let Some(right) = assignment.child_by_field_name("right") else {
        return Ok(None);
    };
    if assignment.has_error()
        || assignment.is_missing()
        || pattern.has_error()
        || right.has_error()
        || assignment.start_byte() != pattern.start_byte()
        || assignment.end_byte() != right.end_byte()
        || source.get(assignment.byte_range()).is_none()
    {
        return Ok(None);
    }
    let mut part = 0;
    for i in 0..assignment.child_count() {
        cancel.check()?;
        let Some(child) = u32::try_from(i).ok().and_then(|i| assignment.child(i)) else {
            return Ok(None);
        };
        if child.kind() == "comment" {
            continue;
        }
        let valid = match part {
            0 => child == pattern,
            1 => child.kind() == "=",
            2 => child == right,
            _ => false,
        };
        if !valid || child.is_missing() || child.is_error() {
            return Ok(None);
        }
        part += 1;
    }
    if part != 3 {
        return Ok(None);
    }
    let mut count = 0;
    for i in 0..pattern.named_child_count() {
        cancel.check()?;
        let Some(child) = u32::try_from(i).ok().and_then(|i| pattern.named_child(i)) else {
            return Ok(None);
        };
        if child.kind() == "comment" {
            continue;
        }
        if child.is_missing() || child.has_error() {
            return Ok(None);
        }
        count += 1;
    }
    if count == 0 {
        return Ok(None);
    }
    Ok(Some(QueryCandidate {
        start: node.start_byte(),
        end: node.end_byte(),
        role,
        syntax: if node == assignment {
            "typescript.assignment_write"
        } else {
            "typescript.assignment_write_pattern"
        },
        required: true,
        native_depth: super::native_depth(node, cancel)?,
    }))
}
