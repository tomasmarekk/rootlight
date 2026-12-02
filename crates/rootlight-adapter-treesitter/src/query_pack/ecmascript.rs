//! Native ECMAScript binding and reference classification.
//! Pattern ancestry distinguishes declarations from assignments; native type
//! tokens and export fields keep lexical names separate from public aliases.

use super::{AdapterError, Cancellation, GrammarFamily, QueryCandidate, StructuralRole};
use tree_sitter::Node;

pub(super) mod object_fields;
pub(super) mod type_shapes;

/// Classify the complete native callee field without proving its binding.
/// Member callees retain their receiver requirement; syntax is not binding proof.
pub(super) fn invocation_syntax(family: GrammarFamily, node: Node<'_>) -> Option<&'static str> {
    let invocation = node.parent()?;
    let typescript = match family {
        GrammarFamily::TypeScript => true,
        GrammarFamily::JavaScript => false,
        _ => return None,
    };
    if invocation.kind() == "new_expression"
        && invocation.child_by_field_name("constructor") == Some(node)
    {
        return Some(if typescript {
            "typescript.unproved_constructor"
        } else {
            "javascript.unproved_constructor"
        });
    }
    if invocation.kind() != "call_expression"
        || invocation.child_by_field_name("function") != Some(node)
    {
        return None;
    }
    if node.kind() == "identifier" {
        return Some(if typescript {
            "typescript.call"
        } else {
            "javascript.call"
        });
    }
    let member = node.kind() == "member_expression"
        && node
            .child_by_field_name("property")
            .is_some_and(|property| property.kind() == "property_identifier");
    Some(match (typescript, member) {
        (true, true) => "typescript.member_call",
        (false, true) => "javascript.member_call",
        (true, false) => "typescript.unproved_invocation",
        (false, false) => "javascript.unproved_invocation",
    })
}

pub(super) fn const_callable_initializer(
    value: Node<'_>,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    if !matches!(
        value.kind(),
        "arrow_function" | "function_expression" | "generator_function"
    ) || value.child_by_field_name("body").is_none()
        || value.has_error()
    {
        return Ok(false);
    }
    let Some(binding) = value.parent() else {
        return Ok(false);
    };
    let Some(statement) = binding.parent() else {
        return Ok(false);
    };
    let mut scope = statement.parent();
    while let Some(node) = scope {
        cancellation.check()?;
        if node.kind() == "ambient_declaration" {
            return Ok(false);
        }
        scope = node.parent();
    }
    Ok(binding.kind() == "variable_declarator"
        && binding.child_by_field_name("value") == Some(value)
        && binding
            .child_by_field_name("name")
            .is_some_and(|node| node.kind() == "identifier")
        && statement.kind() == "lexical_declaration"
        && statement
            .child_by_field_name("kind")
            .is_some_and(|node| node.kind() == "const"))
}

pub(super) fn assigned_callable(
    value: Node<'_>,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    Ok(
        matches!(value.kind(), "arrow_function" | "function_expression")
            && !value.has_error()
            && value.child_by_field_name("body").is_some()
            && value.parent().is_some_and(|assignment| {
                assignment.kind() == "assignment_expression"
                    && assignment.child_by_field_name("right") == Some(value)
                    && assignment
                        .child_by_field_name("left")
                        .is_some_and(|target| {
                            matches!(
                                target.kind(),
                                "identifier" | "member_expression" | "subscript_expression"
                            )
                        })
            }),
    )
}

pub(crate) fn transparent_value(wrapper: Node<'_>) -> Option<Node<'_>> {
    if !matches!(
        wrapper.kind(),
        "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
    ) {
        return None;
    }
    let mut cursor = wrapper.walk();
    wrapper
        .named_children(&mut cursor)
        .find(|node| !node.is_extra())
}

pub(super) fn returned_factory_callable(
    value: Node<'_>,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    if !matches!(value.kind(), "arrow_function" | "function_expression")
        || value.child_by_field_name("body").is_none()
        || value.has_error()
    {
        return Ok(false);
    }
    let mut carrier = value;
    while let Some(wrapper) = carrier.parent() {
        cancellation.check()?;
        if transparent_value(wrapper) != Some(carrier) {
            break;
        }
        carrier = wrapper;
    }
    let Some((statement, body, factory)) = (|| {
        let immediate = carrier.parent()?;
        let statement = match immediate.kind() {
            "return_statement" => immediate,
            "ternary_expression"
                if immediate.child_by_field_name("consequence") == Some(carrier)
                    || immediate.child_by_field_name("alternative") == Some(carrier) =>
            {
                immediate.parent()?
            }
            "pair" if immediate.child_by_field_name("value") == Some(carrier) => {
                let object = immediate.parent()?;
                if object.kind() != "object" {
                    return None;
                }
                object.parent()?
            }
            _ => return None,
        };
        let body = statement.parent()?;
        let factory = body.parent()?;
        Some((statement, body, factory))
    })() else {
        return Ok(false);
    };
    if statement.kind() != "return_statement"
        || !matches!(
            factory.kind(),
            "function_declaration" | "function_expression" | "arrow_function"
        )
        || factory.child_by_field_name("body") != Some(body)
    {
        return Ok(false);
    }
    let mut next = statement.next_named_sibling();
    while next.is_some_and(|node| node.is_extra()) {
        cancellation.check()?;
        next = next.and_then(|node| node.next_named_sibling());
    }
    Ok(next.is_none())
}

pub(super) fn invocation_in_argument_callback(
    callee: Node<'_>,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let mut child = callee;
    while let Some(parent) = child.parent() {
        cancellation.check()?;
        if parent.has_error() || parent.is_missing() {
            return Ok(false);
        }
        match parent.kind() {
            "arrow_function" | "function_expression" | "generator_function" => {
                if parent.child_by_field_name("name").is_some()
                    || parent.child_by_field_name("body") != Some(child)
                {
                    return Ok(false);
                }
                let mut expression = parent;
                while let Some(wrapper) = expression.parent() {
                    cancellation.check()?;
                    match wrapper.kind() {
                        "parenthesized_expression"
                        | "as_expression"
                        | "satisfies_expression"
                        | "non_null_expression" => {
                            let mut cursor = wrapper.walk();
                            if wrapper
                                .named_children(&mut cursor)
                                .find(|node| !node.is_extra())
                                != Some(expression)
                            {
                                return Ok(false);
                            }
                            expression = wrapper;
                        }
                        "arguments" => {
                            return Ok(wrapper.parent().is_some_and(|invocation| {
                                matches!(invocation.kind(), "call_expression" | "new_expression")
                                    && invocation.child_by_field_name("arguments") == Some(wrapper)
                            }));
                        }
                        _ => return Ok(false),
                    }
                }
                return Ok(false);
            }
            "function_declaration"
            | "generator_function_declaration"
            | "method_definition"
            | "class_body"
            | "class_static_block"
            | "type_annotation"
            | "type_query" => {
                return Ok(false);
            }
            _ => child = parent,
        }
    }
    Ok(false)
}

pub(super) fn runtime_import_literal<'tree>(
    keyword: Node<'tree>,
    cancellation: &Cancellation,
) -> Result<Option<Node<'tree>>, AdapterError> {
    cancellation.check()?;
    let Some(call) = keyword.parent().filter(|call| {
        keyword.kind() == "import"
            && call.kind() == "call_expression"
            && call.child_by_field_name("function") == Some(keyword)
            && !call.has_error()
    }) else {
        return Ok(None);
    };
    if !is_runtime_value(call, cancellation)? {
        return Ok(None);
    }
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return Ok(None);
    };
    let mut cursor = arguments.walk();
    let mut operands = arguments
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    let (Some(literal), None) = (operands.next(), operands.next()) else {
        return Ok(None);
    };
    Ok((literal.kind() == "string" && !literal.is_missing()).then_some(literal))
}

pub(crate) fn is_runtime_value(
    mut node: Node<'_>,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    // The TypeScript parser also uses call_expression for import types and type queries.
    while let Some(parent) = node.parent() {
        cancellation.check()?;
        if matches!(
            parent.kind(),
            "type_alias_declaration"
                | "type_annotation"
                | "type_arguments"
                | "type_query"
                | "interface_declaration"
                | "type_parameters"
        ) {
            return Ok(false);
        }
        if matches!(parent.kind(), "as_expression" | "satisfies_expression") {
            let mut cursor = parent.walk();
            if parent
                .named_children(&mut cursor)
                .find(|child| !child.is_extra())
                != Some(node)
            {
                return Ok(false);
            }
        }
        node = parent;
    }
    Ok(true)
}

pub(super) fn immediately_invoked_callable<'tree>(
    mut callee: Node<'tree>,
    cancellation: &Cancellation,
) -> Result<Option<Node<'tree>>, AdapterError> {
    while callee.kind() == "parenthesized_expression" {
        cancellation.check()?;
        if callee.has_error() {
            return Ok(None);
        }
        let mut cursor = callee.walk();
        let mut operands = callee
            .named_children(&mut cursor)
            .filter(|child| !child.is_extra());
        let (Some(operand), None) = (operands.next(), operands.next()) else {
            return Ok(None);
        };
        callee = operand;
    }
    cancellation.check()?;
    Ok(
        (matches!(callee.kind(), "arrow_function" | "function_expression")
            && !callee.has_error()
            && callee
                .child_by_field_name("body")
                .is_some_and(|body| !body.is_missing()))
        .then_some(callee),
    )
}

pub(super) fn typescript_interface_header(
    name: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<QueryCandidate>, AdapterError> {
    cancellation.check()?;
    let Some(owner) = name.parent() else {
        return Ok(None);
    };
    if name.kind() != "type_identifier"
        || name.is_missing()
        || name.has_error()
        || owner.kind() != "interface_declaration"
        || owner.is_missing()
        || owner.is_error()
        || owner.has_error()
        || owner.child_by_field_name("name") != Some(name)
    {
        return Ok(None);
    }
    let Some(body) = owner.child_by_field_name("body") else {
        return Ok(None);
    };
    let Some(last_child) = body
        .child_count()
        .checked_sub(1)
        .and_then(|index| u32::try_from(index).ok())
    else {
        return Ok(None);
    };
    if body.kind() != "interface_body"
        || body.is_missing()
        || body.is_error()
        || body.has_error()
        || body.parent() != Some(owner)
        || !owner
            .child(0)
            .is_some_and(|keyword| keyword.kind() == "interface" && !keyword.is_missing())
        || !body
            .child(0)
            .is_some_and(|open| open.kind() == "{" && !open.is_missing())
        || !body
            .child(last_child)
            .is_some_and(|close| close.kind() == "}" && !close.is_missing())
        || owner.start_byte() >= name.start_byte()
        || name.end_byte() > body.start_byte()
        || body.end_byte() != owner.end_byte()
        || source.get(owner.byte_range()).is_none()
    {
        return Ok(None);
    }
    let mut current = owner;
    while let Some(parent) = current.parent() {
        cancellation.check()?;
        if parent.is_error() || parent.is_missing() {
            return Ok(None);
        }
        current = parent;
    }
    // Native body fields avoid braces inside generic constraints and defaults.
    let start = owner.start_byte();
    let mut end = body.start_byte();
    while end > start {
        cancellation.check()?;
        let Some(byte) = source.get(end - 1) else {
            return Ok(None);
        };
        if !byte.is_ascii_whitespace() {
            break;
        }
        end -= 1;
    }
    if end < name.end_byte() {
        return Ok(None);
    }
    Ok(Some(QueryCandidate {
        start,
        end,
        role: StructuralRole::Signature,
        syntax: "typescript.interface_header",
        required: false,
        native_depth: 0,
    }))
}

pub(super) fn typescript_heritage(node: Node<'_>) -> Option<QueryCandidate> {
    let clause = node.parent()?;
    let syntax = match clause.kind() {
        "extends_clause" => "typescript.heritage_value_base",
        "extends_type_clause" => "typescript.heritage_type_base",
        "implements_clause" => "typescript.heritage_implemented_type",
        _ => return None,
    };
    if node.is_missing() || node.is_extra() || node.has_error() {
        return None;
    }
    let owner = clause.parent()?;
    let valid_owner = match owner.kind() {
        "interface_declaration" => clause.kind() == "extends_type_clause",
        "class_heritage" => {
            clause.kind() != "extends_type_clause"
                && owner.parent().is_some_and(|parent| {
                    matches!(
                        parent.kind(),
                        "class_declaration" | "abstract_class_declaration" | "class"
                    )
                })
        }
        _ => false,
    };
    if !valid_owner {
        return None;
    }
    let base = if node.kind() == "generic_type" {
        node.child_by_field_name("name")?
    } else {
        node
    };
    Some(QueryCandidate {
        start: base.start_byte(),
        end: base.end_byte(),
        role: StructuralRole::Signature,
        syntax,
        required: true,
        native_depth: 0,
    })
}

pub(super) fn typescript_class_or_enum_header(
    name: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<QueryCandidate>, AdapterError> {
    cancellation.check()?;
    let Some(owner) = name.parent() else {
        return Ok(None);
    };
    let (name_kind, body_kind, keyword, syntax) = match owner.kind() {
        "class_declaration" | "abstract_class_declaration" | "class" => (
            "type_identifier",
            "class_body",
            "class",
            "typescript.class_header",
        ),
        "enum_declaration" => ("identifier", "enum_body", "enum", "typescript.enum_header"),
        _ => return Ok(None),
    };
    if name.kind() != name_kind
        || name.is_missing()
        || name.has_error()
        || owner.is_missing()
        || owner.is_error()
        || owner.has_error()
        || owner.child_by_field_name("name") != Some(name)
    {
        return Ok(None);
    }
    let Some(body) = owner.child_by_field_name("body") else {
        return Ok(None);
    };
    let Some(last_child) = body
        .child_count()
        .checked_sub(1)
        .and_then(|index| u32::try_from(index).ok())
    else {
        return Ok(None);
    };
    if body.kind() != body_kind
        || body.is_missing()
        || body.is_error()
        || body.has_error()
        || body.parent() != Some(owner)
        || !body
            .child(0)
            .is_some_and(|open| open.kind() == "{" && !open.is_missing())
        || !body
            .child(last_child)
            .is_some_and(|close| close.kind() == "}" && !close.is_missing())
        || owner.start_byte() >= name.start_byte()
        || name.end_byte() > body.start_byte()
        || body.start_byte() >= body.end_byte()
        || body.end_byte() > owner.end_byte()
        || source.get(owner.byte_range()).is_none()
    {
        return Ok(None);
    }
    // Decorators can precede the keyword; only direct native children prove it.
    let mut has_keyword = false;
    for index in 0..owner.child_count() {
        cancellation.check()?;
        let Some(child) = u32::try_from(index)
            .ok()
            .and_then(|index| owner.child(index))
        else {
            return Ok(None);
        };
        if child == name {
            break;
        }
        has_keyword |=
            child.kind() == keyword && !child.is_missing() && child.end_byte() <= name.start_byte();
    }
    if !has_keyword {
        return Ok(None);
    }
    let mut current = owner;
    while let Some(parent) = current.parent() {
        cancellation.check()?;
        if parent.is_error() || parent.is_missing() {
            return Ok(None);
        }
        current = parent;
    }
    // Native body fields exclude braces in decorators, constraints and heritage;
    // a trailing automatic semicolon does not belong to the written header.
    let start = owner.start_byte();
    let mut end = body.start_byte();
    while end > start {
        cancellation.check()?;
        let Some(byte) = source.get(end - 1) else {
            return Ok(None);
        };
        if !byte.is_ascii_whitespace() {
            break;
        }
        end -= 1;
    }
    if end < name.end_byte() {
        return Ok(None);
    }
    Ok(Some(QueryCandidate {
        start,
        end,
        role: StructuralRole::Signature,
        syntax,
        required: false,
        native_depth: 0,
    }))
}

pub(super) fn typescript_named_class_expression(
    node: Node<'_>,
    role: StructuralRole,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<QueryCandidate>, AdapterError> {
    cancellation.check()?;
    let owner = if node.kind() == "class" {
        node
    } else {
        let Some(owner) = node.parent() else {
            return Ok(None);
        };
        owner
    };
    if owner.kind() != "class" {
        return Ok(None);
    }
    // Decorators do not remove the generic owner's lexical boundary.
    if role == StructuralRole::Scope
        && node == owner
        && owner.child_by_field_name("type_parameters").is_some()
    {
        return typescript_generic_class_expression_scope(owner, source, cancellation);
    }
    let Some(name) = owner.child_by_field_name("name") else {
        return Ok(None);
    };
    if !matches!(
        role,
        StructuralRole::Declaration
            | StructuralRole::Scope
            | StructuralRole::Definition
            | StructuralRole::Signature
    ) || (matches!(role, StructuralRole::Declaration | StructuralRole::Scope) && node != owner)
        || (matches!(role, StructuralRole::Definition | StructuralRole::Signature) && node != name)
    {
        return Ok(None);
    }
    let Some(header) = typescript_class_or_enum_header(name, source, cancellation)? else {
        return Ok(None);
    };
    if role == StructuralRole::Signature {
        return Ok(Some(header));
    }
    cancellation.check()?;
    Ok(Some(QueryCandidate {
        start: node.start_byte(),
        end: node.end_byte(),
        role,
        syntax: if role == StructuralRole::Definition {
            "typescript.class_expression.type_identifier"
        } else {
            "typescript.class_expression"
        },
        // The internal name must never survive admission without its local scope.
        required: role == StructuralRole::Scope,
        native_depth: 0,
    }))
}

fn typescript_generic_class_expression_scope(
    owner: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<QueryCandidate>, AdapterError> {
    cancellation.check()?;
    let Some(parameters) = owner.child_by_field_name("type_parameters") else {
        return Ok(None);
    };
    let Some(body) = owner.child_by_field_name("body") else {
        return Ok(None);
    };
    let Some(last) = body
        .child_count()
        .checked_sub(1)
        .and_then(|index| u32::try_from(index).ok())
    else {
        return Ok(None);
    };
    if owner.kind() != "class"
        || parameters.kind() != "type_parameters"
        || parameters.parent() != Some(owner)
        || body.kind() != "class_body"
        || body.parent() != Some(owner)
        || [owner, parameters, body]
            .iter()
            .any(|node| node.is_missing() || node.is_error() || node.has_error())
        || !body
            .child(0)
            .is_some_and(|open| open.kind() == "{" && !open.is_missing())
        || !body
            .child(last)
            .is_some_and(|close| close.kind() == "}" && !close.is_missing())
        || parameters.end_byte() > body.start_byte()
        || body.end_byte() != owner.end_byte()
        || source.get(owner.byte_range()).is_none()
    {
        return Ok(None);
    }
    let mut current = owner;
    while let Some(parent) = current.parent() {
        cancellation.check()?;
        if parent.is_missing() || parent.is_error() {
            return Ok(None);
        }
        current = parent;
    }
    Ok(Some(QueryCandidate {
        start: owner.start_byte(),
        end: owner.end_byte(),
        role: StructuralRole::Scope,
        syntax: "typescript.class_expression",
        required: true,
        native_depth: 0,
    }))
}

pub(super) fn is_typescript_member_capture(node: Node<'_>, role: StructuralRole) -> bool {
    match (role, node.kind()) {
        (StructuralRole::Declaration, "public_field_definition" | "enum_assignment") => true,
        (StructuralRole::Declaration | StructuralRole::Definition, "property_identifier") => {
            node.parent().is_some_and(|parent| {
                parent.kind() == "enum_body"
                    || (role == StructuralRole::Definition
                        && matches!(parent.kind(), "public_field_definition" | "enum_assignment"))
            })
        }
        _ => false,
    }
}

pub(super) fn typescript_member(
    node: Node<'_>,
    role: StructuralRole,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<QueryCandidate>, AdapterError> {
    cancellation.check()?;
    if !is_typescript_member_capture(node, role) {
        return Ok(None);
    }
    let (member, name) = if node.kind() == "property_identifier" {
        let Some(parent) = node.parent() else {
            return Ok(None);
        };
        (
            if parent.kind() == "enum_body" {
                node
            } else {
                parent
            },
            node,
        )
    } else {
        let Some(name) = node.child_by_field_name("name") else {
            return Ok(None);
        };
        (node, name)
    };
    let Some(body) = member.parent() else {
        return Ok(None);
    };
    let syntax = match (member.kind(), body.kind()) {
        ("public_field_definition", "class_body") => "typescript.field",
        ("enum_assignment" | "property_identifier", "enum_body") => "typescript.enum_value",
        _ => return Ok(None),
    };
    if name.kind() != "property_identifier"
        || name.is_missing()
        || name.has_error()
        || member.is_missing()
        || member.has_error()
        || name.start_byte() >= name.end_byte()
        || member.start_byte() > name.start_byte()
        || name.end_byte() > member.end_byte()
        || body.start_byte() >= member.start_byte()
        || member.end_byte() >= body.end_byte()
        || source.get(member.byte_range()).is_none()
    {
        return Ok(None);
    }
    if member == name {
        // Bare enum names have no declaration wrapper and may repeat the name field.
        let mut cursor = body.walk();
        cancellation.check()?;
        if cursor
            .goto_first_child_for_byte(name.start_byte())
            .is_none()
            || cursor.node() != name
            || cursor.field_name() != Some("name")
        {
            return Ok(None);
        }
    } else if member.child_by_field_name("name") != Some(name) {
        return Ok(None);
    }
    let Some(owner) = body.parent() else {
        return Ok(None);
    };
    if owner.child_by_field_name("body") != Some(body)
        || !matches!(
            (member.kind(), owner.kind()),
            (
                "public_field_definition",
                "class_declaration" | "abstract_class_declaration" | "class"
            ) | (
                "enum_assignment" | "property_identifier",
                "enum_declaration"
            )
        )
    {
        return Ok(None);
    }
    let Some(owner_name) = owner.child_by_field_name("name") else {
        return Ok(None);
    };
    // The written-header fence admits only clean named owners with real body
    // braces; anonymous and recovered class expressions cannot donate an owner.
    if typescript_class_or_enum_header(owner_name, source, cancellation)?.is_none() {
        return Ok(None);
    }
    cancellation.check()?;
    Ok(Some(QueryCandidate {
        start: node.start_byte(),
        end: node.end_byte(),
        role,
        syntax: if role == StructuralRole::Definition {
            "typescript.property_identifier"
        } else {
            syntax
        },
        required: false,
        native_depth: 0,
    }))
}

#[derive(Clone, Copy)]
pub(super) enum BindingKind {
    Parameter,
    Variable,
    Import { type_only: bool },
}

pub(super) fn binding_signature_syntax(
    family: GrammarFamily,
    node: Node<'_>,
) -> Option<&'static str> {
    if family == GrammarFamily::TypeScript
        && let Some(parent) = node.parent()
        && parent.kind() == "conditional_type"
    {
        if parent.child_by_field_name("right") == Some(node) {
            return Some("typescript.conditional_right");
        }
        if parent.child_by_field_name("consequence") == Some(node) {
            return Some("typescript.conditional_consequence");
        }
    }
    let hoisted = (node.kind() == "variable_declarator"
        && node
            .parent()
            .is_some_and(|parent| parent.kind() == "variable_declaration"))
        || (node.kind() == "for_in_statement"
            && node
                .child_by_field_name("kind")
                .is_some_and(|kind| kind.kind() == "var"));
    hoisted.then_some(if family == GrammarFamily::TypeScript {
        "typescript.hoisted_binding"
    } else {
        "javascript.hoisted_binding"
    })
}

pub(super) fn is_foreign_import_name(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == "import_specifier"
            && parent.child_by_field_name("alias").is_some()
            && parent.child_by_field_name("name") == Some(node)
    })
}

pub(super) fn is_static_expression_object_key(node: Node<'_>) -> bool {
    if node.kind() != "property_identifier" {
        return false;
    }
    let Some(pair) = node.parent().filter(|parent| parent.kind() == "pair") else {
        return false;
    };
    pair.child_by_field_name("key") == Some(node)
        && pair
            .parent()
            .is_some_and(|parent| parent.kind() == "object")
}

pub(super) fn qualified_reference_syntax(
    family: GrammarFamily,
    node: Node<'_>,
    cancellation: &Cancellation,
) -> Result<Option<&'static str>, AdapterError> {
    let typescript = family == GrammarFamily::TypeScript;
    if matches!(
        node.kind(),
        "member_expression" | "nested_identifier" | "nested_type_identifier"
    ) {
        return Ok(Some(if typescript {
            "typescript.member_path"
        } else {
            "javascript.member_path"
        }));
    }
    let member = node.parent().is_some_and(|parent| {
        matches!(parent.kind(), "member_expression" | "nested_identifier")
            && parent.child_by_field_name("property") == Some(node)
            || parent.kind() == "nested_type_identifier"
                && parent.child_by_field_name("name") == Some(node)
    });
    let mut current = node;
    let mut type_namespace = false;
    let mut type_name = false;
    let mut type_query = false;
    while let Some(parent) = current.parent() {
        cancellation.check()?;
        match parent.kind() {
            "member_expression" | "nested_identifier" => {
                if parent.child_by_field_name("object") != Some(current)
                    && parent.child_by_field_name("property") != Some(current)
                {
                    break;
                }
            }
            "nested_type_identifier" => {
                type_namespace = parent.child_by_field_name("module") == Some(current);
                type_name = parent.child_by_field_name("name") == Some(current);
                break;
            }
            "type_query" => {
                type_query = true;
                break;
            }
            _ => break,
        }
        current = parent;
    }
    Ok(
        match (typescript, member, type_name, type_namespace, type_query) {
            (true, true, true, _, _) => Some("typescript.type_member_name"),
            (true, true, _, true, _) => Some("typescript.type_namespace_member"),
            (true, true, _, _, true) => Some("typescript.type_query_member_name"),
            (true, false, _, true, _) => Some("typescript.type_namespace_root"),
            (true, false, _, _, true) => Some("typescript.type_query_value"),
            (true, true, _, _, _) => Some("typescript.member_name"),
            (false, true, _, _, _) => Some("javascript.member_name"),
            _ => None,
        },
    )
}

pub(super) fn import_signature_syntax(
    family: GrammarFamily,
    node: Node<'_>,
) -> Option<&'static str> {
    let parent = node.parent()?;
    let role = if node.kind() == "import_specifier" {
        "specifier"
    } else if parent.kind() == "import_statement"
        && parent.child_by_field_name("source") == Some(node)
    {
        "source"
    } else if parent.kind() == "import_clause" && node.kind() == "identifier" {
        "default"
    } else if parent.kind() == "namespace_import" {
        "namespace"
    } else if parent.kind() == "import_specifier"
        && parent.child_by_field_name("name") == Some(node)
    {
        "name"
    } else {
        return None;
    };
    match (family == GrammarFamily::TypeScript, role) {
        (true, "specifier") => Some("typescript.import_specifier"),
        (false, "specifier") => Some("javascript.import_specifier"),
        (true, "source") => Some("typescript.import_source"),
        (false, "source") => Some("javascript.import_source"),
        (true, "default") => Some("typescript.import_default"),
        (false, "default") => Some("javascript.import_default"),
        (true, "namespace") => Some("typescript.import_namespace"),
        (false, "namespace") => Some("javascript.import_namespace"),
        (true, "name") => Some("typescript.import_name"),
        (false, "name") => Some("javascript.import_name"),
        _ => None,
    }
}

pub(super) fn umd_namespace_export_capture(
    node: Node<'_>,
    role: StructuralRole,
) -> Option<(Node<'_>, &'static str)> {
    // The paired TypeScript query matches the direct export-as-namespace tokens.
    let (statement, syntax) = match role {
        StructuralRole::Declaration => (node, "typescript.umd_namespace_export"),
        StructuralRole::Definition if node.kind() == "identifier" => {
            (node.parent()?, "typescript.umd_namespace_export_name")
        }
        _ => return None,
    };
    (statement.kind() == "export_statement"
        && statement
            .parent()
            .is_some_and(|parent| parent.kind() == "program"))
    .then_some((statement, syntax))
}

pub(super) fn typescript_quoted_module_capture(
    node: Node<'_>,
    role: StructuralRole,
) -> Option<(Node<'_>, Node<'_>)> {
    let (ambient, module) = match role {
        StructuralRole::Declaration if node.kind() == "ambient_declaration" => {
            let mut cursor = node.walk();
            let module = node
                .named_children(&mut cursor)
                .find(|child| child.kind() == "module")?;
            (node, module)
        }
        StructuralRole::Definition if node.kind() == "string" => {
            let module = node.parent()?;
            if module.child_by_field_name("name") != Some(node) {
                return None;
            }
            (module.parent()?, module)
        }
        _ => return None,
    };
    if ambient.kind() != "ambient_declaration"
        || ambient.parent()?.kind() != "program"
        || module.kind() != "module"
        || module.child_by_field_name("body")?.kind() != "statement_block"
    {
        return None;
    }
    let name = module.child_by_field_name("name")?;
    (name.kind() == "string").then_some((ambient, name))
}

#[derive(Clone, Copy)]
pub(super) enum TypeScriptModuleSyntax {
    External,
    Script,
    Unobserved,
}

pub(super) fn typescript_module_syntax(
    root: Node<'_>,
    maximum_nodes: usize,
    cancellation: &Cancellation,
) -> Result<TypeScriptModuleSyntax, AdapterError> {
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor).take(maximum_nodes) {
        cancellation.check()?;
        if child.has_error() {
            continue;
        }
        if child.kind() == "import_statement" {
            return Ok(TypeScriptModuleSyntax::External);
        }
        if child.kind() == "export_statement" {
            let mut tokens = child.walk();
            for token in child.children(&mut tokens) {
                cancellation.check()?;
                if !token.is_extra() && token.kind() != "export" {
                    // A standalone UMD namespace declaration supplies no external-module marker.
                    if token.kind() != "as" {
                        return Ok(TypeScriptModuleSyntax::External);
                    }
                    break;
                }
            }
        }
    }
    // An import.meta expression can be the file's only external-module marker.
    let mut cursor = root.walk();
    for _ in 0..maximum_nodes {
        cancellation.check()?;
        let node = cursor.node();
        if node.kind() == "meta_property"
            && !node.has_error()
            && node
                .child(0)
                .is_some_and(|keyword| keyword.kind() == "import")
        {
            return Ok(TypeScriptModuleSyntax::External);
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            cancellation.check()?;
            if !cursor.goto_parent() {
                // A malformed or partially visited tree cannot prove script mode.
                return Ok(if root.has_error() {
                    TypeScriptModuleSyntax::Unobserved
                } else {
                    TypeScriptModuleSyntax::Script
                });
            }
        }
    }
    Ok(TypeScriptModuleSyntax::Unobserved)
}

/// Certify the runtime operand of a written module-level default value.
pub(super) fn default_export_operand(
    family: GrammarFamily,
    outer: Node<'_>,
    cancellation: &Cancellation,
) -> Result<Option<QueryCandidate>, AdapterError> {
    if !matches!(
        outer.kind(),
        "as_expression" | "object" | "parenthesized_expression"
    ) || outer.has_error()
        || outer.is_missing()
        || outer.parent().is_none_or(|statement| {
            statement.has_error()
                || statement
                    .parent()
                    .is_none_or(|scope| scope.kind() != "program")
        })
        || !matches!(
            export_signature_syntax(family, outer, cancellation)?,
            Some("typescript.default_export_value" | "javascript.default_export_value")
        )
    {
        return Ok(None);
    }
    let mut operand = outer;
    for _ in 0..128 {
        cancellation.check()?;
        let children = match operand.kind() {
            "as_expression" if family == GrammarFamily::TypeScript => 2,
            "parenthesized_expression" if operand.child_by_field_name("type").is_none() => 1,
            kind => {
                let syntax = match (family, kind) {
                    (GrammarFamily::TypeScript, "identifier") => {
                        "typescript.default_export_identifier"
                    }
                    (GrammarFamily::TypeScript, "object") => "typescript.default_export_object",
                    (GrammarFamily::JavaScript, "object") => "javascript.default_export_object",
                    (GrammarFamily::TypeScript, "arrow_function") => {
                        "typescript.default_export_arrow"
                    }
                    (GrammarFamily::JavaScript, "arrow_function") => {
                        "javascript.default_export_arrow"
                    }
                    _ => return Ok(None),
                };
                return Ok(Some(QueryCandidate {
                    start: operand.start_byte(),
                    end: operand.end_byte(),
                    role: StructuralRole::Signature,
                    syntax,
                    required: true,
                    native_depth: super::native_depth(operand, cancellation)?,
                }));
            }
        };
        let mut cursor = operand.walk();
        let mut found = operand
            .named_children(&mut cursor)
            .filter(|node| node.kind() != "comment");
        let Some(first) = found.next() else {
            return Ok(None);
        };
        for _ in 1..children {
            cancellation.check()?;
            if found.next().is_none() {
                return Ok(None);
            }
        }
        if found.next().is_some() {
            return Ok(None);
        }
        operand = first;
    }
    Ok(None)
}

pub(super) fn export_signature_syntax(
    family: GrammarFamily,
    node: Node<'_>,
    cancellation: &Cancellation,
) -> Result<Option<&'static str>, AdapterError> {
    if node
        .parent()
        .is_some_and(|parent| parent.kind() == "namespace_export")
    {
        return Ok(Some(if family == GrammarFamily::TypeScript {
            "typescript.export_namespace_name"
        } else {
            "javascript.export_namespace_name"
        }));
    }
    if node.kind() == "export_statement" {
        let mut clause = false;
        let mut namespace = false;
        let mut malformed = false;
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            cancellation.check()?;
            clause |= child.kind() == "export_clause";
            namespace |= child.kind() == "namespace_export";
            malformed |= child.has_error() || child.is_missing();
        }
        let unsupported = malformed
            || node
                .parent()
                .is_none_or(|parent| parent.kind() != "program");
        let type_only = has_type_modifier(node, cancellation)?;
        if namespace && !unsupported {
            return Ok(Some(
                match (family == GrammarFamily::TypeScript, type_only) {
                    (true, true) => "typescript.export_type_namespace_statement",
                    (true, false) => "typescript.export_namespace_statement",
                    (false, true) => "javascript.export_type_namespace_statement",
                    (false, false) => "javascript.export_namespace_statement",
                },
            ));
        }
        return Ok(Some(
            match (
                family == GrammarFamily::TypeScript,
                unsupported,
                clause,
                type_only,
            ) {
                (true, true, _, _) => "typescript.export_unsupported_statement",
                (false, true, _, _) => "javascript.export_unsupported_statement",
                (true, false, true, _) => "typescript.export_reexport_statement",
                (false, false, true, _) => "javascript.export_reexport_statement",
                (true, false, false, true) => "typescript.export_type_star_statement",
                (false, false, false, true) => "javascript.export_type_star_statement",
                (true, false, false, false) => "typescript.export_star_statement",
                (false, false, false, false) => "javascript.export_star_statement",
            },
        ));
    }
    if node.parent().is_some_and(|parent| {
        parent.kind() == "export_statement" && parent.child_by_field_name("source") == Some(node)
    }) {
        return Ok(Some(if family == GrammarFamily::TypeScript {
            "typescript.export_source"
        } else {
            "javascript.export_source"
        }));
    }
    let specifier = if node.kind() == "export_specifier" {
        Some(node)
    } else {
        node.parent()
            .filter(|parent| parent.kind() == "export_specifier")
    };
    if let Some(specifier) = specifier {
        let Some(statement) = specifier.parent().and_then(|clause| clause.parent()) else {
            return Ok(None);
        };
        let role = if node != specifier {
            if specifier.child_by_field_name("name") == Some(node) {
                "name"
            } else {
                "alias"
            }
        } else if statement
            .parent()
            .is_none_or(|parent| parent.kind() != "program")
        {
            "unsupported"
        } else if statement.child_by_field_name("source").is_some() {
            if has_type_modifier(specifier, cancellation)?
                || has_type_modifier(statement, cancellation)?
            {
                "remote_type"
            } else {
                "remote"
            }
        } else if has_type_modifier(specifier, cancellation)?
            || has_type_modifier(statement, cancellation)?
        {
            "type"
        } else {
            "local"
        };
        return Ok(Some(match (family == GrammarFamily::TypeScript, role) {
            (true, "name") => "typescript.export_binding_name",
            (false, "name") => "javascript.export_binding_name",
            (true, "alias") => "typescript.export_binding_alias",
            (false, "alias") => "javascript.export_binding_alias",
            (true, "type") => "typescript.export_type_specifier",
            (false, "type") => "javascript.export_type_specifier",
            (true, "local") => "typescript.export_local_specifier",
            (false, "local") => "javascript.export_local_specifier",
            (true, "remote") => "typescript.export_remote_specifier",
            (false, "remote") => "javascript.export_remote_specifier",
            (true, "remote_type") => "typescript.export_remote_type_specifier",
            (false, "remote_type") => "javascript.export_remote_type_specifier",
            (true, _) => "typescript.export_unsupported_specifier",
            (false, _) => "javascript.export_unsupported_specifier",
        }));
    }
    let Some(parent) = node
        .parent()
        .filter(|parent| parent.kind() == "export_statement")
    else {
        return Ok(None);
    };
    let mut cursor = parent.walk();
    for child in parent.children(&mut cursor) {
        cancellation.check()?;
        if child.kind() != "default" || child.is_named() {
            continue;
        }
        let declaration = parent.child_by_field_name("declaration") == Some(node);
        if !declaration && parent.child_by_field_name("value") != Some(node) {
            return Ok(None);
        }
        if family == GrammarFamily::TypeScript && !declaration && node.kind() == "identifier" {
            return Ok(Some("typescript.default_export_identifier"));
        }
        if !declaration
            && !parent.has_error()
            && parent
                .parent()
                .is_some_and(|scope| scope.kind() == "program")
        {
            let source_binding = match (family, node.kind()) {
                (GrammarFamily::TypeScript, "arrow_function") => {
                    Some("typescript.default_export_arrow")
                }
                (GrammarFamily::JavaScript, "arrow_function") => {
                    Some("javascript.default_export_arrow")
                }
                (GrammarFamily::TypeScript, "array" | "call_expression" | "ternary_expression") => {
                    Some("typescript.default_export_expression")
                }
                _ => None,
            };
            if source_binding.is_some() {
                return Ok(source_binding);
            }
        }
        return Ok(Some(
            match (family == GrammarFamily::TypeScript, declaration) {
                (true, true) => "typescript.default_export_declaration",
                (false, true) => "javascript.default_export_declaration",
                (true, false) => "typescript.default_export_value",
                (false, false) => "javascript.default_export_value",
            },
        ));
    }
    Ok(
        (parent.child_by_field_name("declaration") == Some(node)).then_some(
            if family == GrammarFamily::TypeScript {
                "typescript.export_named_declaration"
            } else {
                "javascript.export_named_declaration"
            },
        ),
    )
}

pub(super) fn export_reference_syntax(
    family: GrammarFamily,
    node: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<&'static str>, AdapterError> {
    if family == GrammarFamily::TypeScript
        && typescript_export_assignment_operand(node, source, cancellation)?
    {
        return Ok(Some("typescript.export_assignment_operand"));
    }
    if node
        .parent()
        .is_some_and(|parent| parent.kind() == "namespace_export")
    {
        return Ok(Some(if family == GrammarFamily::TypeScript {
            "typescript.export_name"
        } else {
            "javascript.export_name"
        }));
    }
    let Some(specifier) = node
        .parent()
        .filter(|parent| parent.kind() == "export_specifier")
    else {
        return Ok(None);
    };
    let Some(statement) = specifier
        .parent()
        .and_then(|clause| clause.parent())
        .filter(|parent| parent.kind() == "export_statement")
    else {
        return Ok(None);
    };
    let external = specifier.child_by_field_name("alias") == Some(node)
        || statement.child_by_field_name("source").is_some();
    let type_only =
        has_type_modifier(specifier, cancellation)? || has_type_modifier(statement, cancellation)?;
    Ok(Some(
        match (family == GrammarFamily::TypeScript, external, type_only) {
            (true, true, _) => "typescript.export_name",
            (false, true, _) => "javascript.export_name",
            (true, false, true) => "typescript.type_export_local",
            (false, false, true) => "javascript.type_export_local",
            (true, false, false) => "typescript.export_local",
            (false, false, false) => "javascript.export_local",
        },
    ))
}

fn typescript_export_assignment_operand(
    node: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let Some(statement) = node
        .parent()
        .filter(|parent| parent.kind() == "export_statement")
    else {
        return Ok(false);
    };
    if node.kind() != "identifier"
        || node.is_missing()
        || node.start_byte() >= node.end_byte()
        || source
            .get(node.byte_range())
            .is_none_or(|name| name.contains(&b'\\'))
        || statement.is_missing()
        || statement.has_error()
        || statement
            .parent()
            .is_none_or(|parent| parent.kind() != "program")
    {
        return Ok(false);
    }

    // The grammar's export assignment operand is a direct, unfielded child.
    let mut expected = ["export", "=", "identifier", ";"].into_iter();
    let mut cursor = statement.walk();
    for child in statement.children(&mut cursor) {
        cancellation.check()?;
        if child.is_extra() {
            continue;
        }
        let Some(kind) = expected.next() else {
            return Ok(false);
        };
        if child.kind() != kind
            || child.is_missing()
            || (if kind == "identifier" {
                child != node
            } else {
                child.is_named() || source.get(child.byte_range()) != Some(kind.as_bytes())
            })
        {
            return Ok(false);
        }
    }
    Ok(expected.len() <= 1)
}

fn has_type_modifier(node: Node<'_>, cancellation: &Cancellation) -> Result<bool, AdapterError> {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        cancellation.check()?;
        // A local/exported identifier spelled type is not a type-only token.
        if !child.is_named() && matches!(child.kind(), "type" | "typeof") {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn typescript_local_type_alias(
    name: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    let Some(alias) = name
        .parent()
        .filter(|owner| owner.kind() == "type_alias_declaration")
    else {
        return Ok(false);
    };
    if name.kind() != "type_identifier"
        || alias.child_by_field_name("name") != Some(name)
        || name.is_missing()
        || name.is_error()
        || name.has_error()
        || name.start_byte() >= name.end_byte()
        || source.get(alias.byte_range()).is_none()
    {
        return Ok(false);
    }
    // Restrict visibility even when the body is recovered. Complete lowering
    // separately controls whether native scope facts can certify inside uses.
    let mut current = alias;
    let mut restricted = false;
    while let Some(parent) = current.parent() {
        cancellation.check()?;
        restricted |= parent.is_error() || parent.is_missing();
        if matches!(parent.kind(), "statement_block" | "switch_body") {
            let ambient = parent.parent().is_some_and(|owner| {
                matches!(
                    owner.kind(),
                    "internal_module" | "module" | "ambient_declaration"
                )
            });
            restricted |= !ambient;
        }
        if parent.kind() == "program" {
            return Ok(restricted);
        }
        current = parent;
    }
    Ok(restricted)
}

pub(super) fn typescript_parameter_property<'tree>(
    name: Node<'tree>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<Node<'tree>>, AdapterError> {
    cancellation.check()?;
    let Some(parameter) = name.parent().filter(|node| {
        matches!(node.kind(), "required_parameter" | "optional_parameter")
            && node.child_by_field_name("pattern") == Some(name)
    }) else {
        return Ok(None);
    };
    if matches!(
        name.utf8_text(source),
        Ok("constructor" | "eval" | "arguments" | "new")
    ) || name.is_missing()
        || parameter.has_error()
    {
        return Ok(None);
    }
    let mut modified = false;
    let mut cursor = parameter.walk();
    for child in parameter
        .children(&mut cursor)
        .take_while(|child| *child != name)
    {
        cancellation.check()?;
        match child.kind() {
            "accessibility_modifier" | "override_modifier" | "readonly" => modified = true,
            "comment" | "decorator" => {}
            _ => return Ok(None),
        }
    }
    if !modified {
        return Ok(None);
    }
    let Some(formals) = parameter
        .parent()
        .filter(|node| node.kind() == "formal_parameters")
    else {
        return Ok(None);
    };
    let Some(method) = formals.parent().filter(|node| {
        node.kind() == "method_definition"
            && node.child_by_field_name("parameters") == Some(formals)
            && node.child_by_field_name("type_parameters").is_none()
            && node.child_by_field_name("return_type").is_none()
    }) else {
        return Ok(None);
    };
    let Some(constructor) = method.child_by_field_name("name").filter(|node| {
        matches!(node.kind(), "property_identifier" | "identifier")
            && source.get(node.byte_range()) == Some(b"constructor")
    }) else {
        return Ok(None);
    };
    let Some(body) = method
        .child_by_field_name("body")
        .filter(|node| node.kind() == "statement_block")
    else {
        return Ok(None);
    };
    let Some(class_body) = method.parent().filter(|node| node.kind() == "class_body") else {
        return Ok(None);
    };
    let Some(class) = class_body.parent().filter(|node| {
        matches!(
            node.kind(),
            "class" | "class_declaration" | "abstract_class_declaration"
        ) && node.child_by_field_name("body") == Some(class_body)
            && node
                .child_by_field_name("name")
                .is_some_and(|name| !name.is_missing())
    }) else {
        return Ok(None);
    };
    if method.has_error()
        || !closed_parameter_property_container(formals, "(", ")")
        || !closed_parameter_property_container(body, "{", "}")
        || !closed_parameter_property_container(class_body, "{", "}")
    {
        return Ok(None);
    }
    let mut cursor = method.walk();
    for child in method
        .children(&mut cursor)
        .take_while(|child| *child != formals)
    {
        cancellation.check()?;
        if child != constructor
            && child.kind() != "comment"
            && !(child.end_byte() <= constructor.start_byte()
                && child.kind() == "accessibility_modifier")
        {
            return Ok(None);
        }
    }
    let mut previous = method.prev_named_sibling();
    while let Some(sibling) = previous {
        cancellation.check()?;
        match sibling.kind() {
            "decorator" => return Ok(None),
            "comment" => previous = sibling.prev_named_sibling(),
            _ => break,
        }
    }
    let mut scope = Some(class);
    while let Some(owner) = scope {
        cancellation.check()?;
        if owner.kind() == "ambient_declaration" || owner.is_error() {
            return Ok(None);
        }
        scope = owner.parent();
    }
    Ok(Some(parameter))
}

fn closed_parameter_property_container(node: Node<'_>, open: &str, close: &str) -> bool {
    node.child(0)
        .is_some_and(|child| child.kind() == open && !child.is_missing())
        && node
            .child_count()
            .checked_sub(1)
            .and_then(|index| u32::try_from(index).ok())
            .and_then(|index| node.child(index))
            .is_some_and(|child| child.kind() == close && !child.is_missing())
}

fn typescript_parameter_method_header(
    method: Node<'_>,
    parameters: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    let Some(name) = method
        .child_by_field_name("name")
        .filter(|name| matches!(name.kind(), "property_identifier" | "identifier"))
    else {
        return Ok(false);
    };
    let Some(body) = method
        .child_by_field_name("body")
        .filter(|body| body.kind() == "statement_block")
    else {
        return Ok(false);
    };
    let Some(spelling) = source.get(name.byte_range()) else {
        return Ok(false);
    };
    let Some(gap) = source
        .get(name.end_byte()..parameters.start_byte())
        .and_then(|text| std::str::from_utf8(text).ok())
    else {
        return Ok(false);
    };
    Ok(method
        .parent()
        .is_some_and(|parent| matches!(parent.kind(), "object" | "class_body"))
        && method.child(0) == Some(name)
        && method.start_byte() == name.start_byte()
        && name.start_byte() < name.end_byte()
        && !spelling.contains(&b'\\')
        && spelling != b"constructor"
        && gap.trim().is_empty()
        && method.child_by_field_name("type_parameters").is_none()
        && method.child_by_field_name("parameters") == Some(parameters)
        && parameters.parent() == Some(method)
        && body.parent() == Some(method)
        && parameters.end_byte() < body.start_byte()
        && body.end_byte() == method.end_byte()
        && ![method, name, parameters, body]
            .iter()
            .any(|node| node.is_missing() || node.is_error() || node.has_error())
        && source.get(method.byte_range()).is_some()
        && source.get(body.end_byte().saturating_sub(1)..body.end_byte()) == Some(b"}"))
}

fn typescript_parameter_annotation_value<'tree>(
    parameter: Node<'tree>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<Node<'tree>>, AdapterError> {
    cancellation.check()?;
    if !matches!(
        parameter.kind(),
        "required_parameter" | "optional_parameter"
    ) {
        return Ok(None);
    }
    let Some(name) = parameter
        .child_by_field_name("pattern")
        .or_else(|| parameter.child_by_field_name("name"))
        .filter(|name| name.kind() == "identifier")
    else {
        return Ok(None);
    };
    let Some(annotation) = parameter
        .child_by_field_name("type")
        .filter(|annotation| annotation.kind() == "type_annotation")
    else {
        return Ok(None);
    };
    let Some(body) = annotation
        .named_child(0)
        .filter(|body| matches!(body.kind(), "object_type" | "intersection_type"))
    else {
        return Ok(None);
    };
    let Some(parameters) = parameter
        .parent()
        .filter(|parent| parent.kind() == "formal_parameters")
    else {
        return Ok(None);
    };
    let Some(callable) = parameters.parent().filter(|parent| {
        let regular = matches!(
            parent.kind(),
            "function_declaration" | "function_signature" | "arrow_function" | "function_type"
        ) && (body.kind() != "intersection_type"
            || matches!(parent.kind(), "function_declaration" | "function_signature"));
        (regular || (body.kind() == "intersection_type" && parent.kind() == "method_definition"))
            && parent.child_by_field_name("parameters") == Some(parameters)
    }) else {
        return Ok(None);
    };
    if callable.kind() == "method_definition"
        && !typescript_parameter_method_header(callable, parameters, source, cancellation)?
    {
        return Ok(None);
    }
    let Some(text) = source.get(name.byte_range()) else {
        return Ok(None);
    };
    if [parameter, name, annotation, body, parameters, callable]
        .iter()
        .any(|node| node.is_missing() || node.is_error() || node.has_error())
        || parameter.start_byte() != name.start_byte()
        || name.start_byte() >= name.end_byte()
        || name.end_byte() > annotation.start_byte()
        || annotation.start_byte() >= body.start_byte()
        || body.end_byte() != annotation.end_byte()
        || annotation.end_byte() != parameter.end_byte()
        || parameter.child_by_field_name("value").is_some()
        || text.contains(&b'\\')
        || source.get(parameter.byte_range()).is_none()
        || (body.kind() == "object_type"
            && (!body
                .child(0)
                .is_some_and(|open| open.kind() == "{" && !open.is_missing())
                || !body
                    .child_count()
                    .checked_sub(1)
                    .and_then(|index| u32::try_from(index).ok())
                    .and_then(|index| body.child(index))
                    .is_some_and(|close| close.kind() == "}" && !close.is_missing())))
    {
        return Ok(None);
    }
    for index in 0..annotation.named_child_count() {
        cancellation.check()?;
        let Some(child) = u32::try_from(index)
            .ok()
            .and_then(|index| annotation.named_child(index))
        else {
            return Ok(None);
        };
        if child.kind() != "comment" && child != body {
            return Ok(None);
        }
    }
    for index in 0..parameter.named_child_count() {
        cancellation.check()?;
        let Some(child) = u32::try_from(index)
            .ok()
            .and_then(|index| parameter.named_child(index))
        else {
            return Ok(None);
        };
        if child.kind() != "comment" && child != name && child != annotation {
            return Ok(None);
        }
    }
    let mut same_name = 0_usize;
    for index in 0..parameters.named_child_count() {
        cancellation.check()?;
        let Some(sibling) = u32::try_from(index)
            .ok()
            .and_then(|index| parameters.named_child(index))
        else {
            return Ok(None);
        };
        if sibling.kind() == "comment" {
            continue;
        }
        let Some(sibling_name) = sibling
            .child_by_field_name("pattern")
            .or_else(|| sibling.child_by_field_name("name"))
            .filter(|name| name.kind() == "identifier")
        else {
            return Ok(None);
        };
        let Some(sibling_text) = source.get(sibling_name.byte_range()) else {
            return Ok(None);
        };
        // Decoded uniqueness is required before either spelling can own members.
        if sibling_text.contains(&b'\\') {
            return Ok(None);
        }
        same_name += usize::from(sibling_text == text);
    }
    if same_name != 1 {
        return Ok(None);
    }
    let mut current = callable;
    while let Some(parent) = current.parent() {
        cancellation.check()?;
        if parent.is_error() || parent.is_missing() {
            return Ok(None);
        }
        current = parent;
    }
    Ok((current.kind() == "program").then_some(body))
}

pub(super) fn typescript_parameter_field_owner(
    parameter: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let Some(value) = typescript_parameter_annotation_value(parameter, source, cancellation)?
    else {
        return Ok(false);
    };
    let mut current = value;
    loop {
        cancellation.check()?;
        if current.kind() == "intersection_type" {
            if let Some(child) = current.named_child(0) {
                current = child;
                continue;
            }
        } else if current.kind() == "object_type" {
            for index in 0..current.named_child_count() {
                cancellation.check()?;
                let Some(property) = u32::try_from(index)
                    .ok()
                    .and_then(|index| current.named_child(index))
                else {
                    return Ok(false);
                };
                if property.kind() == "property_signature"
                    && typescript_parameter_field_property(property, source, cancellation)?
                {
                    return Ok(true);
                }
            }
        }
        loop {
            cancellation.check()?;
            if current == value {
                return Ok(false);
            }
            if let Some(next) = current.next_named_sibling() {
                current = next;
                break;
            }
            let Some(parent) = current.parent() else {
                return Ok(false);
            };
            current = parent;
        }
    }
}

pub(super) fn typescript_parameter_field_property(
    property: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    let Some(body) = property
        .parent()
        .filter(|body| body.kind() == "object_type")
    else {
        return Ok(false);
    };
    let mut value = body;
    while let Some(parent) = value
        .parent()
        .filter(|parent| parent.kind() == "intersection_type")
    {
        cancellation.check()?;
        value = parent;
    }
    let Some(parameter) = value
        .parent()
        .filter(|annotation| annotation.kind() == "type_annotation")
        .and_then(|annotation| annotation.parent())
    else {
        return Ok(false);
    };
    let Some(name) = property
        .child_by_field_name("name")
        .filter(|name| name.kind() == "property_identifier")
    else {
        return Ok(false);
    };
    if typescript_parameter_annotation_value(parameter, source, cancellation)? != Some(value) {
        return Ok(false);
    }
    if value.kind() == "intersection_type" {
        admit_alias_operand_property(value, name, source, cancellation)
    } else {
        unique_ordinary_property(body, name, source, cancellation)
    }
}

pub(super) fn typescript_function_return_field_property(
    property: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    let Some(body) = property
        .parent()
        .filter(|body| body.kind() == "object_type")
    else {
        return Ok(false);
    };
    let mut value = body;
    if let Some(operator) = body
        .parent()
        .map(|parent| parent.kind())
        .filter(|kind| matches!(*kind, "intersection_type" | "union_type"))
    {
        while let Some(parent) = value.parent().filter(|parent| parent.kind() == operator) {
            cancellation.check()?;
            if parent.is_missing() || parent.is_error() || parent.has_error() {
                return Ok(false);
            }
            value = parent;
        }
    }
    let Some(annotation) = value
        .parent()
        .filter(|parent| parent.kind() == "type_annotation")
    else {
        return Ok(false);
    };
    let Some(function) = annotation.parent().filter(|owner| {
        matches!(owner.kind(), "function_declaration" | "function_signature")
            && owner.child_by_field_name("return_type") == Some(annotation)
    }) else {
        return Ok(false);
    };
    let Some(function_name) = function
        .child_by_field_name("name")
        .filter(|name| name.kind() == "identifier")
    else {
        return Ok(false);
    };
    let Some(parameters) = function
        .child_by_field_name("parameters")
        .filter(|node| node.kind() == "formal_parameters")
    else {
        return Ok(false);
    };
    let implementation = function.child_by_field_name("body");
    let valid_owner = match function.kind() {
        "function_declaration" => implementation.is_some_and(|node| {
            node.kind() == "statement_block"
                && !node.is_missing()
                && !node.is_error()
                && !node.has_error()
                && annotation.end_byte() <= node.start_byte()
                && node.end_byte() == function.end_byte()
        }),
        "function_signature" => {
            implementation.is_none() && annotation.end_byte() <= function.end_byte()
        }
        _ => false,
    };
    if !valid_owner {
        return Ok(false);
    }
    let Some(name) = property
        .child_by_field_name("name")
        .filter(|name| name.kind() == "property_identifier")
    else {
        return Ok(false);
    };
    if [
        property,
        name,
        body,
        value,
        annotation,
        function,
        function_name,
        parameters,
    ]
    .iter()
    .any(|node| node.is_missing() || node.is_error() || node.has_error())
        || name.start_byte() >= name.end_byte()
        || property.start_byte() > name.start_byte()
        || name.end_byte() > property.end_byte()
        || body.start_byte() >= property.start_byte()
        || property.end_byte() >= body.end_byte()
        || function_name.start_byte() < function.start_byte()
        || function_name.start_byte() >= function_name.end_byte()
        || function_name.end_byte() > parameters.start_byte()
        || parameters.end_byte() > annotation.start_byte()
        || annotation.start_byte() >= body.start_byte()
        || body.end_byte() > value.end_byte()
        || value.end_byte() > annotation.end_byte()
        || !body
            .child(0)
            .is_some_and(|open| open.kind() == "{" && !open.is_missing())
        || !body
            .child_count()
            .checked_sub(1)
            .and_then(|index| u32::try_from(index).ok())
            .and_then(|index| body.child(index))
            .is_some_and(|close| close.kind() == "}" && !close.is_missing())
        || source.get(function.byte_range()).is_none()
        || source.get(body.byte_range()).is_none()
        || source.get(value.byte_range()).is_none()
    {
        return Ok(false);
    }
    let mut current = function;
    while let Some(parent) = current.parent() {
        cancellation.check()?;
        if parent.is_error() || parent.is_missing() {
            return Ok(false);
        }
        current = parent;
    }
    if current.kind() != "program" {
        return Ok(false);
    }
    let mut found_body = false;
    for index in 0..annotation.named_child_count() {
        cancellation.check()?;
        let Some(child) = u32::try_from(index)
            .ok()
            .and_then(|index| annotation.named_child(index))
        else {
            return Ok(false);
        };
        if child.kind() != "comment" {
            if child != value || found_body {
                return Ok(false);
            }
            found_body = true;
        }
    }
    if !found_body {
        return Ok(false);
    }
    if value == body {
        unique_ordinary_property(body, name, source, cancellation)
    } else {
        admit_operand_property(value, name, false, source, cancellation)
    }
}

pub(super) fn typescript_variable_field_property(
    property: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    let Some(body) = property
        .parent()
        .filter(|body| body.kind() == "object_type")
    else {
        return Ok(false);
    };
    let value = if let Some(array) = body.parent().filter(|parent| parent.kind() == "array_type") {
        cancellation.check()?;
        if array.named_child_count() != 1
            || array.named_child(0) != Some(body)
            || array.child_count() != 3
            || array.child(0) != Some(body)
            || !array.child(1).is_some_and(|open| {
                open.kind() == "["
                    && !open.is_missing()
                    && body.end_byte() <= open.start_byte()
                    && source
                        .get(open.byte_range())
                        .is_some_and(|text| text == b"[")
            })
            || !array.child(2).is_some_and(|close| {
                close.kind() == "]"
                    && !close.is_missing()
                    && close.end_byte() == array.end_byte()
                    && source
                        .get(close.byte_range())
                        .is_some_and(|text| text == b"]")
            })
            || array.start_byte() != body.start_byte()
        {
            return Ok(false);
        }
        array
    } else {
        body
    };
    let Some(annotation) = value
        .parent()
        .filter(|parent| parent.kind() == "type_annotation")
    else {
        return Ok(false);
    };
    let Some(variable) = annotation.parent().filter(|owner| {
        owner.kind() == "variable_declarator"
            && owner.child_by_field_name("type") == Some(annotation)
    }) else {
        return Ok(false);
    };
    let Some(variable_name) = variable
        .child_by_field_name("name")
        .filter(|name| name.kind() == "identifier")
    else {
        return Ok(false);
    };
    let Some(name) = property
        .child_by_field_name("name")
        .filter(|name| name.kind() == "property_identifier")
    else {
        return Ok(false);
    };
    if [
        property,
        name,
        body,
        value,
        annotation,
        variable,
        variable_name,
    ]
    .iter()
    .any(|node| node.is_missing() || node.is_error() || node.has_error())
        || name.start_byte() >= name.end_byte()
        || property.start_byte() > name.start_byte()
        || name.end_byte() > property.end_byte()
        || body.start_byte() >= property.start_byte()
        || property.end_byte() >= body.end_byte()
        || variable_name.start_byte() < variable.start_byte()
        || variable_name.start_byte() >= variable_name.end_byte()
        || variable_name.end_byte() > annotation.start_byte()
        || annotation.start_byte() >= body.start_byte()
        || value.end_byte() > annotation.end_byte()
        || annotation.end_byte() > variable.end_byte()
        || !body
            .child(0)
            .is_some_and(|open| open.kind() == "{" && !open.is_missing())
        || !body
            .child_count()
            .checked_sub(1)
            .and_then(|index| u32::try_from(index).ok())
            .and_then(|index| body.child(index))
            .is_some_and(|close| close.kind() == "}" && !close.is_missing())
        || source.get(variable.byte_range()).is_none()
        || source.get(value.byte_range()).is_none()
    {
        return Ok(false);
    }
    let mut current = variable;
    while let Some(parent) = current.parent() {
        cancellation.check()?;
        if parent.is_error() || parent.is_missing() {
            return Ok(false);
        }
        current = parent;
    }
    if current.kind() != "program" {
        return Ok(false);
    }
    let mut found_body = false;
    for index in 0..annotation.named_child_count() {
        cancellation.check()?;
        let Some(child) = u32::try_from(index)
            .ok()
            .and_then(|index| annotation.named_child(index))
        else {
            return Ok(false);
        };
        if child.kind() != "comment" {
            if child != value || found_body {
                return Ok(false);
            }
            found_body = true;
        }
    }
    Ok(found_body && unique_ordinary_property(body, name, source, cancellation)?)
}

pub(super) fn typescript_interface_field_property(
    property: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    typescript_nested_field_property(property, source, cancellation, NestedFieldOwner::Interface)
}

pub(super) fn typescript_class_field_property(
    property: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    typescript_nested_field_property(property, source, cancellation, NestedFieldOwner::Class)
}

pub(super) fn typescript_alias_field_property(
    property: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    typescript_nested_field_property(property, source, cancellation, NestedFieldOwner::TypeAlias)
}

#[derive(Clone, Copy)]
enum NestedFieldOwner {
    Interface,
    Class,
    TypeAlias,
}

fn typescript_nested_field_property(
    property: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
    owner_kind: NestedFieldOwner,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    let Some(body) = property
        .parent()
        .filter(|body| body.kind() == "object_type")
    else {
        return Ok(false);
    };
    let value = if matches!(owner_kind, NestedFieldOwner::Interface)
        && body
            .parent()
            .is_some_and(|parent| parent.kind() == "union_type")
    {
        let mut value = body;
        while let Some(parent) = value
            .parent()
            .filter(|parent| parent.kind() == "union_type")
        {
            cancellation.check()?;
            if parent.is_missing() || parent.is_error() || parent.has_error() {
                return Ok(false);
            }
            value = parent;
        }
        value
    } else if let Some(array) = body.parent().filter(|parent| {
        parent.kind() == "array_type" && matches!(owner_kind, NestedFieldOwner::Interface)
    }) {
        cancellation.check()?;
        if array.named_child_count() != 1
            || array.named_child(0) != Some(body)
            || array.child_count() != 3
            || array.child(0) != Some(body)
            || !array.child(1).is_some_and(|open| {
                open.kind() == "["
                    && !open.is_missing()
                    && body.end_byte() <= open.start_byte()
                    && source
                        .get(open.byte_range())
                        .is_some_and(|text| text == b"[")
            })
            || !array.child(2).is_some_and(|close| {
                close.kind() == "]"
                    && !close.is_missing()
                    && close.end_byte() == array.end_byte()
                    && source
                        .get(close.byte_range())
                        .is_some_and(|text| text == b"]")
            })
            || array.start_byte() != body.start_byte()
        {
            return Ok(false);
        }
        array
    } else if let Some(function) = body.parent().filter(|parent| {
        parent.kind() == "function_type"
            && matches!(owner_kind, NestedFieldOwner::Interface)
            && parent.child_by_field_name("return_type") == Some(body)
    }) {
        let Some(parameters) = function
            .child_by_field_name("parameters")
            .filter(|node| node.kind() == "formal_parameters")
        else {
            return Ok(false);
        };
        if function.child_by_field_name("type_parameters").is_some()
            || [function, parameters]
                .iter()
                .any(|node| node.is_missing() || node.is_error() || node.has_error())
            || function.start_byte() > parameters.start_byte()
            || parameters.end_byte() >= body.start_byte()
            || body.end_byte() != function.end_byte()
            || source.get(function.byte_range()).is_none()
        {
            return Ok(false);
        }
        function
    } else {
        body
    };
    let Some(annotation) = value
        .parent()
        .filter(|parent| parent.kind() == "type_annotation")
    else {
        return Ok(false);
    };
    let (outer_kind, body_kind, declaration_kind, body_field) = match owner_kind {
        NestedFieldOwner::Interface => (
            "property_signature",
            "interface_body",
            "interface_declaration",
            "body",
        ),
        NestedFieldOwner::Class => (
            "public_field_definition",
            "class_body",
            "class_declaration",
            "body",
        ),
        NestedFieldOwner::TypeAlias => (
            "property_signature",
            "object_type",
            "type_alias_declaration",
            "value",
        ),
    };
    let Some(outer) = annotation.parent().filter(|outer| {
        outer.kind() == outer_kind && outer.child_by_field_name("type") == Some(annotation)
    }) else {
        return Ok(false);
    };
    let Some(owner_body) = outer.parent().filter(|body| body.kind() == body_kind) else {
        return Ok(false);
    };
    let Some(owner) = owner_body.parent().filter(|owner| {
        owner.kind() == declaration_kind
            && owner.child_by_field_name(body_field) == Some(owner_body)
    }) else {
        return Ok(false);
    };
    let Some(owner_name) = owner.child_by_field_name("name") else {
        return Ok(false);
    };
    let Some(outer_name) = outer.child_by_field_name("name") else {
        return Ok(false);
    };
    let Some(name) = property.child_by_field_name("name") else {
        return Ok(false);
    };
    if name.kind() != "property_identifier"
        || outer_name.kind() != "property_identifier"
        || [property, name, body, value, annotation, outer, outer_name]
            .iter()
            .any(|node| node.is_missing() || node.is_error() || node.has_error())
        || name.start_byte() >= name.end_byte()
        || property.start_byte() > name.start_byte()
        || name.end_byte() > property.end_byte()
        || body.start_byte() >= property.start_byte()
        || property.end_byte() >= body.end_byte()
        || outer_name.start_byte() < outer.start_byte()
        || outer_name.start_byte() >= outer_name.end_byte()
        || outer_name.end_byte() > annotation.start_byte()
        || annotation.start_byte() >= body.start_byte()
        || value.end_byte() > annotation.end_byte()
        || annotation.end_byte() > outer.end_byte()
        || !body
            .child(0)
            .is_some_and(|open| open.kind() == "{" && !open.is_missing())
        || !body
            .child_count()
            .checked_sub(1)
            .and_then(|index| u32::try_from(index).ok())
            .and_then(|index| body.child(index))
            .is_some_and(|close| close.kind() == "}" && !close.is_missing())
        || source.get(outer.byte_range()).is_none()
        || source.get(value.byte_range()).is_none()
        || match owner_kind {
            NestedFieldOwner::Interface => {
                typescript_interface_header(owner_name, source, cancellation)?.is_none()
            }
            NestedFieldOwner::Class => {
                typescript_class_or_enum_header(owner_name, source, cancellation)?.is_none()
            }
            NestedFieldOwner::TypeAlias => {
                !typescript_type_alias_property(outer, source, cancellation)?
            }
        }
    {
        return Ok(false);
    }
    let mut found_body = false;
    for index in 0..annotation.named_child_count() {
        cancellation.check()?;
        let Some(child) = u32::try_from(index)
            .ok()
            .and_then(|index| annotation.named_child(index))
        else {
            return Ok(false);
        };
        if child.kind() != "comment" {
            if child != value || found_body {
                return Ok(false);
            }
            found_body = true;
        }
    }
    Ok(found_body
        && unique_ordinary_property(owner_body, outer_name, source, cancellation)?
        && if value.kind() == "union_type" {
            admit_operand_property(value, name, false, source, cancellation)?
        } else {
            unique_ordinary_property(body, name, source, cancellation)?
        })
}

fn unique_ordinary_property(
    body: Node<'_>,
    name: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let Some(expected) = source.get(name.byte_range()) else {
        return Ok(false);
    };
    let mut found = false;
    for index in 0..body.named_child_count() {
        cancellation.check()?;
        let Some(property) = u32::try_from(index)
            .ok()
            .and_then(|index| body.named_child(index))
        else {
            return Ok(false);
        };
        if !matches!(
            property.kind(),
            "property_signature" | "public_field_definition"
        ) {
            continue;
        }
        let Some(name) = property
            .child_by_field_name("name")
            .filter(|name| name.kind() == "property_identifier")
        else {
            continue;
        };
        let Some(spelling) = source.get(name.byte_range()) else {
            return Ok(false);
        };
        // An escaped sibling can share the plain spelling's canonical identity.
        if spelling.contains(&b'\\') {
            return Ok(false);
        }
        if spelling == expected {
            if found {
                return Ok(false);
            }
            found = true;
        }
    }
    Ok(found)
}

pub(super) fn typescript_type_alias_property(
    property: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    let Some(body) = property
        .parent()
        .filter(|body| body.kind() == "object_type")
    else {
        return Ok(false);
    };
    let function = body.parent().filter(|parent| {
        parent.kind() == "function_type" && parent.child_by_field_name("return_type") == Some(body)
    });
    if let Some(function) = function {
        let Some(parameters) = function
            .child_by_field_name("parameters")
            .filter(|node| node.kind() == "formal_parameters")
        else {
            return Ok(false);
        };
        if function.child_by_field_name("type_parameters").is_some()
            || [function, parameters]
                .iter()
                .any(|node| node.is_missing() || node.is_error() || node.has_error())
            || function.start_byte() > parameters.start_byte()
            || parameters.end_byte() >= body.start_byte()
            || body.end_byte() != function.end_byte()
            || source.get(function.byte_range()).is_none()
        {
            return Ok(false);
        }
    }
    let mut value = function.unwrap_or(body);
    let operator = value
        .parent()
        .map(|parent| parent.kind())
        .filter(|kind| function.is_none() && matches!(*kind, "intersection_type" | "union_type"));
    while let Some(parent) = value
        .parent()
        .filter(|parent| Some(parent.kind()) == operator)
    {
        cancellation.check()?;
        if parent.is_missing() || parent.is_error() || parent.has_error() {
            return Ok(false);
        }
        value = parent;
    }
    let Some(owner) = value.parent().filter(|owner| {
        owner.kind() == "type_alias_declaration"
            && owner.child_by_field_name("value") == Some(value)
    }) else {
        return Ok(false);
    };
    let Some(name) = property.child_by_field_name("name") else {
        return Ok(false);
    };
    let Some(owner_name) = owner.child_by_field_name("name") else {
        return Ok(false);
    };
    let Some(last_child) = body
        .child_count()
        .checked_sub(1)
        .and_then(|index| u32::try_from(index).ok())
    else {
        return Ok(false);
    };
    if name.kind() != "property_identifier"
        || owner_name.kind() != "type_identifier"
        || [property, name, body, owner, owner_name]
            .iter()
            .any(|node| node.is_missing() || node.is_error() || node.has_error())
        || name.start_byte() >= name.end_byte()
        || property.start_byte() > name.start_byte()
        || name.end_byte() > property.end_byte()
        || body.start_byte() >= property.start_byte()
        || property.end_byte() >= body.end_byte()
        || owner.start_byte() >= owner_name.start_byte()
        || owner_name.end_byte() > body.start_byte()
        || body.end_byte() > owner.end_byte()
        || source.get(owner.byte_range()).is_none()
        || !owner
            .child(0)
            .is_some_and(|keyword| keyword.kind() == "type" && !keyword.is_missing())
        || !body
            .child(0)
            .is_some_and(|open| open.kind() == "{" && !open.is_missing())
        || !body
            .child(last_child)
            .is_some_and(|close| close.kind() == "}" && !close.is_missing())
    {
        return Ok(false);
    }
    if function.is_some() && !unique_ordinary_property(body, name, source, cancellation)? {
        return Ok(false);
    }
    if operator.is_some() && !admit_alias_operand_property(value, name, source, cancellation)? {
        return Ok(false);
    }
    // Only the crossed path establishes ownership; arbitrary sibling types do not.
    // Anonymous and nested bodies cannot donate members across another wrapper.
    let mut current = owner;
    while let Some(parent) = current.parent() {
        cancellation.check()?;
        if parent.is_error() || parent.is_missing() {
            return Ok(false);
        }
        current = parent;
    }
    Ok(true)
}

fn admit_alias_operand_property(
    root: Node<'_>,
    name: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    admit_operand_property(
        root,
        name,
        root.kind() == "union_type",
        source,
        cancellation,
    )
}

fn admit_operand_property(
    root: Node<'_>,
    name: Node<'_>,
    repeated_operands: bool,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let Some(expected) = source.get(name.byte_range()) else {
        return Ok(false);
    };
    let operator = root.kind();
    let mut found = false;
    let mut current = root;
    loop {
        cancellation.check()?;
        if current.kind() == operator {
            if let Some(child) = current.named_child(0) {
                current = child;
                continue;
            }
        } else if current.kind() == "object_type" {
            let mut found_in_body = false;
            for index in 0..current.named_child_count() {
                cancellation.check()?;
                let Some(property) = u32::try_from(index)
                    .ok()
                    .and_then(|index| current.named_child(index))
                else {
                    return Ok(false);
                };
                if property.kind() != "property_signature" {
                    continue;
                }
                let Some(name) = property
                    .child_by_field_name("name")
                    .filter(|name| name.kind() == "property_identifier")
                else {
                    continue;
                };
                let Some(spelling) = source.get(name.byte_range()) else {
                    return Ok(false);
                };
                // Escaped names can share a canonical Field ID with plain names.
                // Without decoded uniqueness, no ordinary name in these operands is certified.
                if spelling.contains(&b'\\') {
                    return Ok(false);
                }
                if spelling == expected {
                    if found_in_body || (found && !repeated_operands) {
                        return Ok(false);
                    }
                    found_in_body = true;
                    found = true;
                }
            }
        }
        loop {
            cancellation.check()?;
            if current == root {
                return Ok(found);
            }
            if let Some(next) = current.next_named_sibling() {
                current = next;
                break;
            }
            let Some(parent) = current.parent() else {
                return Ok(false);
            };
            current = parent;
        }
    }
}

pub(super) fn index_signature_for_name(node: Node<'_>) -> Option<Node<'_>> {
    node.parent().filter(|signature| {
        node.kind() == "identifier"
            && signature.kind() == "index_signature"
            && signature.child_by_field_name("name") == Some(node)
    })
}

pub(super) fn retain_capture(
    family: GrammarFamily,
    node: Node<'_>,
    role: StructuralRole,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let index_signature = index_signature_for_name(node);
    if role == StructuralRole::Reference && index_signature.is_some() {
        // This name belongs to the signature's parameter declaration.
        return Ok(false);
    }
    if family == GrammarFamily::TypeScript {
        let ordinary_index_signature = match role {
            StructuralRole::Scope if node.kind() == "index_signature" => node
                .child_by_field_name("name")
                .and_then(index_signature_for_name),
            StructuralRole::Declaration
            | StructuralRole::Definition
            | StructuralRole::ScopeType => index_signature,
            _ => None,
        };
        if let Some(signature) = ordinary_index_signature {
            return Ok(!signature.has_error());
        }
        let namespace = match role {
            StructuralRole::Declaration if node.kind() == "internal_module" => Some(node),
            StructuralRole::Definition | StructuralRole::Reference
                if node.kind() == "identifier" =>
            {
                node.parent().filter(|parent| {
                    parent.kind() == "internal_module"
                        && parent.child_by_field_name("name") == Some(node)
                })
            }
            _ => None,
        };
        if let Some(namespace) = namespace {
            let written = !namespace.has_error()
                && namespace
                    .child_by_field_name("name")
                    .is_some_and(|name| name.kind() == "identifier")
                && namespace
                    .child_by_field_name("body")
                    .is_some_and(|body| body.kind() == "statement_block");
            return Ok(if role == StructuralRole::Reference {
                !written
            } else {
                written
            });
        }
    }
    let written_property =
        if role == StructuralRole::Declaration && node.kind() == "property_signature" {
            Some(node)
        } else if role == StructuralRole::Definition && node.kind() == "property_identifier" {
            node.parent().filter(|property| {
                property.kind() == "property_signature"
                    && property.child_by_field_name("name") == Some(node)
            })
        } else {
            None
        };
    if let Some(property) = written_property {
        cancellation.check()?;
        let owner = property
            .parent()
            .filter(|body| body.kind() == "interface_body")
            .and_then(|body| {
                body.parent().filter(|owner| {
                    owner.kind() == "interface_declaration"
                        && owner.child_by_field_name("body") == Some(body)
                })
            });
        if let Some(owner) = owner {
            return Ok(!owner.has_error() && !owner.is_missing());
        }
        if typescript_function_return_field_property(property, source, cancellation)? {
            return Ok(true);
        }
        if typescript_parameter_field_property(property, source, cancellation)? {
            return Ok(true);
        }
        if typescript_variable_field_property(property, source, cancellation)? {
            return Ok(true);
        }
        if typescript_interface_field_property(property, source, cancellation)? {
            return Ok(true);
        }
        if typescript_class_field_property(property, source, cancellation)? {
            return Ok(true);
        }
        if typescript_alias_field_property(property, source, cancellation)? {
            return Ok(true);
        }
        return typescript_type_alias_property(property, source, cancellation);
    }
    if role == StructuralRole::Definition
        && node.kind() == "type_identifier"
        && let Some(parent) = node.parent()
        && parent.kind() == "infer_type"
    {
        // The grammar has no name field here. The first non-comment named child
        // is the binder; a later type identifier may instead be its constraint.
        let mut cursor = parent.walk();
        for child in parent.named_children(&mut cursor) {
            cancellation.check()?;
            if child.kind() != "comment" {
                return Ok(child == node);
            }
        }
        return Ok(false);
    }
    if role == StructuralRole::Declaration && node.kind() == "variable_declarator" {
        // Destructuring has one declaration per binding, not one unnamed
        // declaration for the entire pattern. Simple declarators keep their span.
        return Ok(node
            .child_by_field_name("name")
            .is_some_and(|name| name.kind() == "identifier"));
    }
    if !matches!(
        role,
        StructuralRole::Declaration | StructuralRole::Definition
    ) || !matches!(
        node.kind(),
        "identifier" | "shorthand_property_identifier_pattern"
    ) || !node.parent().is_some_and(|parent| {
        matches!(
            parent.kind(),
            "required_parameter"
                | "optional_parameter"
                | "arrow_function"
                | "array_pattern"
                | "object_pattern"
                | "pair_pattern"
                | "assignment_pattern"
                | "object_assignment_pattern"
                | "rest_pattern"
                | "variable_declarator"
                | "for_in_statement"
                | "catch_clause"
                | "import_clause"
                | "namespace_import"
                | "import_specifier"
                | "import_require_clause"
                | "import_alias"
        )
    }) {
        return Ok(true);
    }
    Ok(binding_kind(node, cancellation)?.is_some())
}

pub(super) fn binding_kind(
    node: Node<'_>,
    cancellation: &Cancellation,
) -> Result<Option<BindingKind>, AdapterError> {
    let mut current = node;
    while let Some(parent) = current.parent() {
        cancellation.check()?;
        match parent.kind() {
            "import_clause" | "namespace_import" | "import_require_clause" => {
                return import_kind(parent, cancellation);
            }
            "import_specifier" => {
                let local = parent
                    .child_by_field_name("alias")
                    .or_else(|| parent.child_by_field_name("name"));
                return if local == Some(current) {
                    import_kind(parent, cancellation)
                } else {
                    Ok(None)
                };
            }
            "import_alias" => {
                return if parent.named_child(0) == Some(current) {
                    import_kind(parent, cancellation)
                } else {
                    Ok(None)
                };
            }
            "required_parameter" | "optional_parameter" => {
                return Ok((parent.child_by_field_name("pattern") == Some(current)
                    || parent.child_by_field_name("name") == Some(current))
                .then_some(BindingKind::Parameter));
            }
            "index_signature" => {
                return Ok(index_signature_for_name(current).map(|_| BindingKind::Parameter));
            }
            "arrow_function" => {
                return Ok((parent.child_by_field_name("parameter") == Some(current))
                    .then_some(BindingKind::Parameter));
            }
            "variable_declarator" => {
                return Ok((parent.child_by_field_name("name") == Some(current))
                    .then_some(BindingKind::Variable));
            }
            "catch_clause" => {
                return Ok((parent.child_by_field_name("parameter") == Some(current))
                    .then_some(BindingKind::Variable));
            }
            "for_in_statement" => {
                return Ok((parent.child_by_field_name("left") == Some(current)
                    && parent.child_by_field_name("kind").is_some())
                .then_some(BindingKind::Variable));
            }
            "pair_pattern" if parent.child_by_field_name("value") == Some(current) => {}
            "assignment_pattern" | "object_assignment_pattern"
                if parent.child_by_field_name("left") == Some(current) => {}
            "array_pattern" | "object_pattern" | "rest_pattern" => {}
            _ => return Ok(None),
        }
        current = parent;
    }
    Ok(None)
}

fn import_kind(
    node: Node<'_>,
    cancellation: &Cancellation,
) -> Result<Option<BindingKind>, AdapterError> {
    let mut current = Some(node);
    let mut type_only = false;
    while let Some(owner) = current {
        cancellation.check()?;
        if matches!(
            owner.kind(),
            "import_statement" | "import_specifier" | "import_alias"
        ) {
            type_only |= has_type_modifier(owner, cancellation)?;
        }
        if matches!(owner.kind(), "import_statement" | "import_alias") {
            return Ok(Some(BindingKind::Import { type_only }));
        }
        current = owner.parent();
    }
    Ok(None)
}

#[cfg(test)]
mod export_tests {
    use super::*;

    #[test]
    fn typescript_script_mode_requires_a_complete_clean_observation() {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let script = "declare module 'fixture' { export function child(): void; }";
        let tree = parser.parse(script, None).unwrap();
        let cancellation = Cancellation::new();
        assert!(matches!(
            typescript_module_syntax(tree.root_node(), 256, &cancellation).unwrap(),
            TypeScriptModuleSyntax::Script
        ));
        assert!(matches!(
            typescript_module_syntax(tree.root_node(), 1, &cancellation).unwrap(),
            TypeScriptModuleSyntax::Unobserved
        ));
        let source = format!("{script}\nconst invalid = ;");
        let tree = parser.parse(source, None).unwrap();
        assert!(tree.root_node().has_error());
        assert!(matches!(
            typescript_module_syntax(tree.root_node(), 256, &cancellation).unwrap(),
            TypeScriptModuleSyntax::Unobserved
        ));
    }

    #[test]
    fn bare_typescript_export_assignment_requires_exact_direct_tokens() {
        for language in [
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
            tree_sitter_typescript::LANGUAGE_TSX,
        ] {
            let mut parser = tree_sitter::Parser::new();
            parser.set_language(&language.into()).unwrap();
            for (source, needle, expected) in [
                ("export /* keyword */ = /* operand */ Kit;", "Kit", true),
                ("export=Kit", "Kit", true),
                ("export default Kit;", "Kit", false),
                ("export { Kit } from './provider';", "Kit", false),
                ("export = (Kit);", "Kit", false),
                ("export = Kit.member;", "Kit", false),
                ("export = Kit();", "Kit", false),
                ("export = Kit + ;", "Kit", false),
                ("namespace Outer { export = Kit; }", "Kit", false),
                (r"export = K\u0069t;", r"K\u0069t", false),
            ] {
                let tree = parser.parse(source, None).unwrap();
                let start = source.find(needle).unwrap();
                let operand = tree
                    .root_node()
                    .descendant_for_byte_range(start, start + needle.len())
                    .unwrap();
                let syntax = export_reference_syntax(
                    GrammarFamily::TypeScript,
                    operand,
                    source.as_bytes(),
                    &Cancellation::new(),
                )
                .unwrap();
                assert_eq!(
                    syntax == Some("typescript.export_assignment_operand"),
                    expected,
                    "{source}: {}",
                    tree.root_node().to_sexp()
                );
            }
        }
    }

    #[test]
    fn type_star_export_keeps_its_type_only_modifier() {
        for language in [
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
            tree_sitter_typescript::LANGUAGE_TSX,
        ] {
            for source in [
                "export type * from './provider';",
                "export /* before */ type /* after */ * from './provider';",
                "export type *\nfrom './provider';",
                "export\ntype\n* from './provider';",
            ] {
                let mut parser = tree_sitter::Parser::new();
                parser.set_language(&language.into()).unwrap();
                let tree = parser.parse(source, None).unwrap();
                assert!(
                    !tree.root_node().has_error(),
                    "{source}: {}",
                    tree.root_node().to_sexp()
                );
                let statement = tree.root_node().named_child(0).unwrap();
                assert_eq!(
                    export_signature_syntax(
                        GrammarFamily::TypeScript,
                        statement,
                        &Cancellation::new()
                    )
                    .unwrap(),
                    Some("typescript.export_type_star_statement"),
                    "{source}: {}",
                    tree.root_node().to_sexp()
                );
            }
        }
    }

    #[test]
    fn star_export_classification_does_not_admit_errors_or_type_spellings() {
        for (source, expected) in [
            (
                "export * from './type';",
                "typescript.export_star_statement",
            ),
            (
                "export /* type */ * from './provider';",
                "typescript.export_star_statement",
            ),
            (
                "export type extra * from './provider';",
                "typescript.export_unsupported_statement",
            ),
            (
                "export extra * from './provider';",
                "typescript.export_unsupported_statement",
            ),
            (
                "export type * from './provider' extra;",
                "typescript.export_unsupported_statement",
            ),
        ] {
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let statement = tree.root_node().named_child(0).unwrap();
            assert_eq!(
                export_signature_syntax(GrammarFamily::TypeScript, statement, &Cancellation::new())
                    .unwrap(),
                Some(expected),
                "{source}: {}",
                tree.root_node().to_sexp()
            );
        }
    }
}
