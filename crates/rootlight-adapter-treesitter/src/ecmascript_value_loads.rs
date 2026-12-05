//! Written ECMAScript values are classified from their consumer, retaining a direct native witness.
use crate::{
    GrammarFamily,
    query_pack::{QueryCandidate, StructuralRole},
};
use rootlight_adapter_sdk::{AdapterError, SinkError, SyntaxFact, SyntaxFactKind};
use rootlight_cancel::Cancellation;
use rootlight_ir::OccurrenceRole;
use tree_sitter::Node;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Target {
    Identifier,
    Member,
    Subscript,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Use {
    Read,
    Call,
    Construct,
    IterationWrite,
}
struct Load<'t> {
    operation: Node<'t>,
    target: Target,
    action: Use,
}

fn transparent(parent: Node<'_>, child: Node<'_>) -> bool {
    match parent.kind() {
        "parenthesized_expression"
        | "non_null_expression"
        | "as_expression"
        | "satisfies_expression" => parent.named_child(0) == Some(child),
        "type_assertion" => child.next_named_sibling().is_none(),
        _ => false,
    }
}
fn erased(kind: &str) -> bool {
    matches!(
        kind,
        "ambient_declaration"
            | "type_annotation"
            | "type_query"
            | "type_alias_declaration"
            | "interface_declaration"
            | "type_arguments"
            | "implements_clause"
            | "type_parameters"
            | "literal_type"
            | "type_predicate"
            | "lookup_type"
            | "constraint"
            | "conditional_type"
    )
}
fn locate<'t>(leaf: Node<'t>, source: &[u8], cancellation: &Cancellation) -> Option<Load<'t>> {
    if leaf.is_missing() || leaf.is_error() {
        return None;
    }
    let (target, node) = match leaf.kind() {
        "identifier" | "undefined" | "shorthand_property_identifier" => (Target::Identifier, leaf),
        "property_identifier" | "private_property_identifier" => {
            let node = leaf.parent()?;
            if node.kind() != "member_expression"
                || node.child_by_field_name("property") != Some(leaf)
            {
                return None;
            }
            (Target::Member, node)
        }
        "subscript_expression" => (Target::Subscript, leaf),
        _ => return None,
    };
    let witness = node.parent()?;
    if witness.has_error() {
        return None;
    }
    let mut current = node;
    let mut parent = witness;
    // Parenthesized names and TS assertions preserve an assignment target or callee.
    while transparent(parent, current) {
        if cancellation.check().is_err() {
            return None;
        }
        current = parent;
        parent = parent.parent()?;
    }
    if parent.is_missing() || parent.is_error() {
        return None;
    }
    let field = |name| parent.child_by_field_name(name) == Some(current);
    let is_last = || current.next_named_sibling().is_none();
    let action = match parent.kind() {
        "call_expression" if field("function") => Use::Call,
        "new_expression" if field("constructor") => Use::Construct,
        "for_in_statement" if field("left") && parent.child_by_field_name("kind").is_none() => {
            Use::IterationWrite
        }
        "arguments"
            if parent.parent().is_some_and(|call| {
                matches!(call.kind(), "call_expression" | "new_expression")
                    && call.child_by_field_name("arguments") == Some(parent)
            }) =>
        {
            Use::Read
        }
        "member_expression" if field("object") => Use::Read,
        "subscript_expression" if field("object") || field("index") => Use::Read,
        "binary_expression" if field("left") || field("right") => Use::Read,
        "assignment_expression"
        | "augmented_assignment_expression"
        | "assignment_pattern"
        | "object_assignment_pattern"
            if field("right") =>
        {
            Use::Read
        }
        "variable_declarator"
        | "public_field_definition"
        | "field_definition"
        | "pair"
        | "required_parameter"
        | "optional_parameter"
            if field("value") =>
        {
            Use::Read
        }
        "if_statement" | "while_statement" | "do_statement" | "for_statement"
            if field("condition") =>
        {
            Use::Read
        }
        "switch_statement" | "switch_case" if field("value") => Use::Read,
        "ternary_expression"
            if field("condition") || field("consequence") || field("alternative") =>
        {
            Use::Read
        }
        "for_in_statement" if field("right") => Use::Read,
        "arrow_function" if field("body") => Use::Read,
        "unary_expression"
            if field("argument")
                && parent
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() != "delete") =>
        {
            Use::Read
        }
        "sequence_expression"
        | "array"
        | "template_substitution"
        | "computed_property_name"
        | "spread_element"
        | "await_expression"
        | "yield_expression"
        | "return_statement"
        | "throw_statement"
        | "expression_statement"
        | "jsx_expression"
        | "decorator" => Use::Read,
        "object" if current.kind() == "shorthand_property_identifier" => Use::Read,
        "extends_clause" if field("value") || parent.named_child(0) == Some(current) => Use::Read,
        "export_statement" if field("value") || (!field("declaration") && is_last()) => Use::Read,
        "jsx_opening_element" | "jsx_self_closing_element" if field("name") => {
            if target == Target::Identifier {
                let spelling = source.get(leaf.byte_range())?;
                if spelling.first().is_some_and(u8::is_ascii_lowercase) || spelling.contains(&b'-')
                {
                    return None;
                }
            }
            Use::Read
        }
        _ => return None,
    };
    Some(Load {
        operation: witness,
        target,
        action,
    })
}

// A multiline guest call may have host-owned bytes between its arguments.
// Its contiguous native callee and opening token still prove value consumption.
fn admitted_witness_end(
    load: &Load<'_>,
    leaf: Node<'_>,
    ranges: &[tree_sitter::Range],
) -> Option<usize> {
    let operation = load.operation;
    let first = ranges.iter().find(|range| {
        range.start_byte <= operation.start_byte() && operation.start_byte() < range.end_byte
    })?;
    if operation.end_byte() <= first.end_byte {
        return Some(operation.end_byte());
    }
    if !matches!(load.action, Use::Call | Use::Construct)
        || !matches!(operation.kind(), "call_expression" | "new_expression")
    {
        return None;
    }
    let opening = operation.child_by_field_name("arguments")?.child(0)?;
    (opening.kind() == "("
        && !opening.is_missing()
        && leaf.end_byte() <= opening.start_byte()
        && opening.end_byte() <= first.end_byte)
        .then_some(opening.end_byte())
}

/// Closed semantics shared by the capture, preflight and structural lowering paths.
pub(crate) struct Effect {
    pub(crate) witness: &'static str,
    pub(crate) distance: usize,
    pub(crate) role: OccurrenceRole,
    pub(crate) lexical: bool,
}

pub(crate) fn labels(label: &str) -> Option<Effect> {
    let (language, bank) = label.split_once('.')?;
    let witness = match language {
        "javascript" => "javascript.value_consumption.signature",
        "typescript" => "typescript.value_consumption.signature",
        _ => return None,
    };
    let (role, target) = match bank {
        "value_load_identifier" => (OccurrenceRole::Read, Target::Identifier),
        "value_load_member" => (OccurrenceRole::Read, Target::Member),
        "value_load_element" => (OccurrenceRole::Read, Target::Subscript),
        "iteration_write_identifier" => (OccurrenceRole::Write, Target::Identifier),
        "iteration_write_member" => (OccurrenceRole::Write, Target::Member),
        "iteration_write_element" => (OccurrenceRole::Write, Target::Subscript),
        _ => return None,
    };
    Some(Effect {
        witness,
        distance: if target == Target::Member { 2 } else { 1 },
        role,
        lexical: target == Target::Identifier,
    })
}

/// Identifies value-load records that can share a span with a lexical certificate.
pub(crate) fn javascript_value_read_metadata(fact: &SyntaxFact) -> bool {
    matches!(
        (fact.kind(), fact.syntax_kind().as_str()),
        (
            SyntaxFactKind::Occurrence,
            "javascript.value_load_identifier.reference"
        ) | (
            SyntaxFactKind::Signature,
            "javascript.value_consumption.signature"
        )
    )
}

pub(crate) fn required_reference(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Occurrence
        && fact
            .syntax_kind()
            .as_str()
            .strip_suffix(".reference")
            .and_then(labels)
            .is_some()
}

pub(crate) fn capture(
    family: GrammarFamily,
    leaf: Node<'_>,
    source: &[u8],
    ranges: &[tree_sitter::Range],
    cancellation: &Cancellation,
) -> Result<Option<(QueryCandidate, QueryCandidate)>, AdapterError> {
    let load = locate(leaf, source, cancellation);
    cancellation.check()?;
    let Some(load) = load else {
        return Ok(None);
    };
    if source.get(load.operation.byte_range()).is_none() {
        return Ok(None);
    }
    let Some(witness_end) = admitted_witness_end(&load, leaf, ranges) else {
        return Ok(None);
    };
    let write = load.action == Use::IterationWrite;
    let (syntax, witness) = match family {
        GrammarFamily::JavaScript => (
            match (write, load.target) {
                (false, Target::Identifier) => "javascript.value_load_identifier",
                (false, Target::Member) => "javascript.value_load_member",
                (false, Target::Subscript) => "javascript.value_load_element",
                (true, Target::Identifier) => "javascript.iteration_write_identifier",
                (true, Target::Member) => "javascript.iteration_write_member",
                (true, Target::Subscript) => "javascript.iteration_write_element",
            },
            "javascript.value_consumption",
        ),
        GrammarFamily::TypeScript => (
            match (write, load.target) {
                (false, Target::Identifier) => "typescript.value_load_identifier",
                (false, Target::Member) => "typescript.value_load_member",
                (false, Target::Subscript) => "typescript.value_load_element",
                (true, Target::Identifier) => "typescript.iteration_write_identifier",
                (true, Target::Member) => "typescript.iteration_write_member",
                (true, Target::Subscript) => "typescript.iteration_write_element",
            },
            "typescript.value_consumption",
        ),
        _ => return Ok(None),
    };
    let mut depth = 0usize;
    let mut node = load.operation;
    while let Some(parent) = node.parent() {
        cancellation.check()?;
        if parent.is_missing()
            || parent.is_error()
            || parent.kind() == "jsx_closing_element"
            || erased(parent.kind())
        {
            return Ok(None);
        }
        depth = depth.checked_add(1).ok_or(SinkError::AccountingOverflow)?;
        node = parent;
    }
    let candidate = |node: Node<'_>, role, syntax, native_depth| QueryCandidate {
        start: node.start_byte(),
        end: node.end_byte(),
        role,
        syntax,
        native_depth,
        required: true,
    };
    let distance = if load.target == Target::Member { 2 } else { 1 };
    let mut consumption = candidate(load.operation, StructuralRole::Signature, witness, depth);
    consumption.end = witness_end;
    Ok(Some((
        candidate(
            leaf,
            StructuralRole::Reference,
            syntax,
            depth
                .checked_add(distance)
                .ok_or(SinkError::AccountingOverflow)?,
        ),
        consumption,
    )))
}
