//! Emit written assignment and expression-use positions from the native tree.

use rootlight_adapter_sdk::AdapterError;
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::{QueryCandidate, StructuralRole};

pub(crate) fn first_comprehension_clause(
    scope: Node<'_>,
    clause: Node<'_>,
    mut visit: impl FnMut() -> Result<bool, AdapterError>,
) -> Result<bool, AdapterError> {
    let mut children = scope.walk();
    for child in scope.named_children(&mut children) {
        if !visit()? {
            return Ok(false);
        }
        if child.kind() == "for_in_clause" {
            return Ok(child == clause);
        }
    }
    Ok(false)
}

enum Target<'tree> {
    Leaf(Node<'tree>),
    Container,
    Ignore,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum AssignmentAccess {
    Write,
    ReadWrite,
}

pub(super) fn lexical_assignment(
    mut node: Node<'_>,
    cancel: &Cancellation,
) -> Result<Option<AssignmentAccess>, AdapterError> {
    if node.kind() != "identifier" {
        return Ok(None);
    }
    while let Some(parent) = node.parent() {
        cancel.check()?;
        match parent.kind() {
            "assignment" | "augmented_assignment" => {
                if parent.child_by_field_name("left") != Some(node)
                    || parent.child_by_field_name("right").is_none()
                {
                    return Ok(None);
                }
                return Ok(Some(if parent.kind() == "augmented_assignment" {
                    AssignmentAccess::ReadWrite
                } else {
                    AssignmentAccess::Write
                }));
            }
            "pattern_list"
            | "tuple_pattern"
            | "list_pattern"
            | "list_splat_pattern"
            | "tuple"
            | "list"
            | "list_splat"
            | "parenthesized_expression" => node = parent,
            _ => return Ok(None),
        }
    }
    Ok(None)
}

fn alias<'tree>(node: Node<'tree>, field: &str) -> Option<Node<'tree>> {
    node.child_by_field_name(field)
        .filter(|value| value.kind() == "as_pattern")?
        .child_by_field_name("alias")
}

pub(super) fn exception_alias(statement: Node<'_>) -> Option<Node<'_>> {
    statement
        .child_by_field_name("alias")
        .or_else(|| alias(statement, "value"))
}

/// Distinguish a written capture from a pattern value, type or keyword label.
pub(super) fn branch_capture(
    name: Node<'_>,
    source: &[u8],
    cancel: &Cancellation,
) -> Result<bool, AdapterError> {
    let Some(parent) = name.parent() else {
        return Ok(false);
    };
    if parent.kind() == "except_clause" {
        return Ok(exception_alias(parent) == Some(name));
    }
    if parent.kind() == "as_pattern_target"
        && let Some(clause) = parent.parent().and_then(|alias| alias.parent())
        && clause.kind() == "except_clause"
    {
        return Ok(exception_alias(clause) == Some(parent));
    }
    let capture = if parent.kind() == "dotted_name" {
        parent
    } else {
        name
    };
    if !matches!(match_target(capture, None, source), Target::Leaf(site) if site == name) {
        return Ok(false);
    }
    let mut node = capture;
    while let Some(scope) = node.parent() {
        cancel.check()?;
        match scope.kind() {
            "case_clause" => return Ok(node.kind() == "case_pattern"),
            "dict_pattern" if node.kind() == "dotted_name" => return Ok(false),
            "case_pattern" | "as_pattern" | "splat_pattern" | "class_pattern" | "union_pattern"
            | "keyword_pattern" | "list_pattern" | "tuple_pattern" | "dict_pattern" => node = scope,
            _ => return Ok(false),
        }
    }
    Ok(false)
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
    if statement.kind() == "identifier" {
        if written_identifier_load(statement, cancellation)? {
            emit(capture(statement, "python.written_name_load"))?;
        }
        return Ok(());
    }
    if matches!(
        statement.kind(),
        "attribute" | "member_type" | "subscript" | "generic_type" | "dotted_name"
    ) {
        return record_expression_read(statement, cancellation, emit);
    }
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
        "except_clause" => exception_alias(statement),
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

pub(crate) fn written_identifier_load(
    identifier: Node<'_>,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    let Some(parent) = identifier.parent() else {
        return Ok(false);
    };
    if identifier.is_missing() || identifier.has_error() {
        return Ok(false);
    }
    let load = match parent.kind() {
        "call"
        | "argument_list"
        | "subscript"
        | "slice"
        | "interpolation"
        | "format_expression"
        | "binary_operator"
        | "unary_operator"
        | "boolean_operator"
        | "not_operator"
        | "comparison_operator"
        | "conditional_expression"
        | "pair"
        | "tuple"
        | "list"
        | "set"
        | "list_splat"
        | "dictionary_splat"
        | "expression_list"
        | "parenthesized_expression"
        | "expression_statement"
        | "return_statement"
        | "raise_statement"
        | "assert_statement"
        | "yield"
        | "await"
        | "if_clause"
        | "lambda"
        | "with_item"
        | "list_comprehension"
        | "set_comprehension"
        | "generator_expression"
        | "decorator" => true,
        "attribute" => parent.child_by_field_name("object") == Some(identifier),
        "keyword_argument" => parent.child_by_field_name("value") == Some(identifier),
        "except_clause" => {
            let mut cursor = parent.walk();
            parent
                .children_by_field_name("value", &mut cursor)
                .any(|value| value == identifier)
        }
        "assignment" | "augmented_assignment" | "for_statement" | "for_in_clause" => {
            parent.child_by_field_name("right") == Some(identifier)
        }
        "while_statement" | "if_statement" | "elif_clause" | "match_statement" => {
            ["condition", "subject"]
                .into_iter()
                .any(|field| parent.child_by_field_name(field) == Some(identifier))
        }
        "function_definition"
        | "class_definition"
        | "default_parameter"
        | "typed_default_parameter"
        | "named_expression" => parent.child_by_field_name("name") != Some(identifier),
        "as_pattern" => parent
            .child_by_field_name("alias")
            .is_some_and(|alias| alias != identifier),
        "dotted_name" => parent.parent().is_some_and(|owner| {
            (owner.kind() == "class_pattern"
                || parent.named_child_count() > 1
                    && matches!(
                        owner.kind(),
                        "case_pattern" | "union_pattern" | "dict_pattern" | "keyword_pattern"
                    ))
                && parent.named_child(0) == Some(identifier)
        }),
        "type" | "generic_type" | "splat_type" => {
            return written_type_load(identifier, cancellation);
        }
        _ => false,
    };
    if load {
        return evaluates_as_read(identifier, cancellation);
    }
    Ok(false)
}

fn written_type_load(
    mut node: Node<'_>,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    while let Some(parent) = node.parent() {
        cancellation.check()?;
        match parent.kind() {
            "type" | "generic_type" | "splat_type" | "member_type" | "union_type" => {}
            "constrained_type" if parent.named_child(0) != Some(node) => return Ok(true),
            "constrained_type" => {}
            "type_parameter" => {
                if parent.parent().is_some_and(|owner| {
                    if owner.child_by_field_name("type_parameters") == Some(parent) {
                        return true;
                    }
                    owner.kind() == "generic_type"
                        && owner.parent().is_some_and(|wrapper| {
                            wrapper.kind() == "type"
                                && wrapper.parent().is_some_and(|alias| {
                                    alias.kind() == "type_alias_statement"
                                        && alias.child_by_field_name("left") == Some(wrapper)
                                })
                        })
                }) {
                    return Ok(false);
                }
            }
            "type_alias_statement" => return Ok(parent.child_by_field_name("left") != Some(node)),
            _ => break,
        }
        node = parent;
    }
    Ok(true)
}

fn record_expression_read(
    expression: Node<'_>,
    cancellation: &Cancellation,
    emit: &mut impl FnMut(QueryCandidate) -> Result<(), AdapterError>,
) -> Result<(), AdapterError> {
    if expression.has_error() || expression.is_missing() {
        return Ok(());
    }
    if expression.kind() == "dotted_name" {
        if expression.parent().is_some_and(|parent| {
            matches!(
                parent.kind(),
                "case_pattern"
                    | "class_pattern"
                    | "union_pattern"
                    | "dict_pattern"
                    | "keyword_pattern"
            )
        }) {
            let mut cursor = expression.walk();
            for name in expression
                .named_children(&mut cursor)
                .filter(|child| child.kind() == "identifier")
                .skip(1)
            {
                cancellation.check()?;
                emit(capture(name, "python.written_expression_load"))?;
            }
        }
        return Ok(());
    }
    if !evaluates_as_read(expression, cancellation)? {
        return Ok(());
    }
    let site = match expression.kind() {
        "attribute" => expression.child_by_field_name("attribute"),
        "member_type" => {
            let mut cursor = expression.walk();
            expression
                .named_children(&mut cursor)
                .find(|member| member.kind() == "identifier")
        }
        _ => Some(expression),
    };
    if let Some(site) = site {
        emit(capture(site, "python.written_expression_load"))?;
    }
    Ok(())
}

fn evaluates_as_read(
    mut node: Node<'_>,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    while let Some(parent) = node.parent() {
        cancellation.check()?;
        match parent.kind() {
            "assignment"
            | "augmented_assignment"
            | "for_statement"
            | "for_in_clause"
            | "type_alias_statement" => return Ok(parent.child_by_field_name("left") != Some(node)),
            "delete_statement" => return Ok(false),
            "as_pattern" => return Ok(parent.child_by_field_name("alias") != Some(node)),
            "type"
            | "expression_list"
            | "pattern_list"
            | "tuple_pattern"
            | "list_pattern"
            | "list_splat_pattern"
            | "tuple"
            | "list"
            | "list_splat"
            | "parenthesized_expression"
            | "as_pattern_target" => node = parent,
            // A receiver or index inside another expression is evaluated even
            // when the outer attribute or subscription is a binding target.
            _ => return Ok(true),
        }
    }
    Ok(true)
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
