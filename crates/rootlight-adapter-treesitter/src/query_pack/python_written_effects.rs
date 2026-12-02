//! Emit written target positions independent of runtime assignment or dispatch.

use rootlight_adapter_sdk::AdapterError;
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::{QueryCandidate, StructuralRole};

enum Target<'tree> {
    Leaf(Node<'tree>),
    Container,
    Ignore,
}

fn alias<'tree>(node: Node<'tree>, field: &str) -> Option<Node<'tree>> {
    node.child_by_field_name(field)
        .filter(|value| value.kind() == "as_pattern")?
        .child_by_field_name("alias")
}

fn capture(node: Node<'_>, syntax: &'static str) -> QueryCandidate {
    QueryCandidate {
        start: node.start_byte(),
        end: node.end_byte(),
        role: StructuralRole::Reference,
        syntax,
        required: false,
        native_depth: 0,
    }
}

fn assignment_target(node: Node<'_>) -> Target<'_> {
    match node.kind() {
        "identifier" | "keyword_identifier" | "subscript" => Target::Leaf(node),
        "attribute" => node
            .child_by_field_name("attribute")
            .map_or(Target::Ignore, Target::Leaf),
        "pattern_list"
        | "tuple_pattern"
        | "list_pattern"
        | "list_splat_pattern"
        | "tuple"
        | "list"
        | "list_splat"
        | "parenthesized_expression"
        | "as_pattern_target" => Target::Container,
        _ => Target::Ignore,
    }
}

fn match_target<'tree>(node: Node<'tree>, field: Option<&str>, source: &[u8]) -> Target<'tree> {
    let parent = node.parent().map(|parent| parent.kind());
    let leaf = match node.kind() {
        "dotted_name"
            if field != Some("key")
                && parent != Some("class_pattern")
                && node.named_child_count() == 1 =>
        {
            node.named_child(0)
        }
        "identifier" if matches!(parent, Some("as_pattern" | "splat_pattern")) => Some(node),
        "case_pattern" | "class_pattern" | "keyword_pattern" | "as_pattern" | "splat_pattern"
        | "list_pattern" | "tuple_pattern" | "dict_pattern" | "union_pattern" => {
            return Target::Container;
        }
        _ => None,
    };
    leaf.filter(|node| source.get(node.byte_range()) != Some(b"_"))
        .map_or(Target::Ignore, Target::Leaf)
}

pub(super) fn record(
    statement: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
    emit: &mut impl FnMut(QueryCandidate) -> Result<(), AdapterError>,
) -> Result<(), AdapterError> {
    if statement.kind() == "case_clause" {
        let mut cursor = statement.walk();
        for pattern in statement.named_children(&mut cursor) {
            cancellation.check()?;
            if pattern.kind() == "case_pattern" {
                walk_targets(
                    pattern,
                    false,
                    |node, field| match_target(node, field, source),
                    cancellation,
                    emit,
                )?;
            }
        }
        return Ok(());
    }
    let target = match statement.kind() {
        "assignment" if statement.child_by_field_name("right").is_none() => None,
        "assignment" | "augmented_assignment" | "for_statement" | "for_in_clause" => {
            statement.child_by_field_name("left")
        }
        "named_expression" => statement.child_by_field_name("name"),
        "with_item" => alias(statement, "value"),
        "except_clause" => statement
            .child_by_field_name("alias")
            .or_else(|| alias(statement, "value")),
        _ => None,
    };
    let Some(target) = target else {
        return Ok(());
    };
    walk_targets(
        target,
        statement.kind() == "augmented_assignment",
        |node, _| assignment_target(node),
        cancellation,
        emit,
    )
}

fn walk_targets<'tree>(
    target: Node<'tree>,
    augmented: bool,
    classify: impl Fn(Node<'tree>, Option<&str>) -> Target<'tree>,
    cancellation: &Cancellation,
    emit: &mut impl FnMut(QueryCandidate) -> Result<(), AdapterError>,
) -> Result<(), AdapterError> {
    let mut walk = target.walk();
    loop {
        cancellation.check()?;
        let node = walk.node();
        if node.is_named() && !node.is_missing() && !node.has_error() {
            match classify(node, walk.field_name()) {
                Target::Container if walk.goto_first_child() => continue,
                Target::Leaf(leaf) if !leaf.has_error() && !leaf.is_missing() => {
                    emit(capture(leaf, "python.written_store"))?;
                    if augmented {
                        emit(capture(leaf, "python.augmented_target_load"))?;
                    }
                }
                _ => {}
            }
        }
        loop {
            if walk.goto_next_sibling() {
                break;
            }
            if !walk.goto_parent() {
                return Ok(());
            }
        }
    }
}
