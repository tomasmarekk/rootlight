//! Recognize a closed local binding initialized by an ordinary anonymous function expression.
//! A later written construction selects its body, while the binding keeps its Variable identity.

use rootlight_adapter_sdk::{AdapterError, canonical_ecmascript_identifier};
use rootlight_cancel::Cancellation;
use std::collections::BTreeMap;
use tree_sitter::Node;

#[derive(Default)]
pub(crate) struct Proof {
    pub(crate) functions: BTreeMap<usize, usize>,
    pub(crate) calls: BTreeMap<usize, usize>,
}

struct Candidate {
    expression: (usize, usize),
    name: usize,
    block: usize,
    top_level: bool,
    statement_end: usize,
    uses: Vec<usize>,
    rejected: bool,
}

fn ordinary_initializer(name: Node<'_>) -> Option<Candidate> {
    let variable = name.parent()?;
    if variable.kind() != "variable_declarator"
        || variable.child_by_field_name("name") != Some(name)
    {
        return None;
    }
    let expression = variable.child_by_field_name("value")?;
    if expression.kind() != "function_expression"
        || expression.child_by_field_name("name").is_some()
        || expression.child(0)?.kind() != "function"
        || expression.child_by_field_name("body")?.kind() != "statement_block"
    {
        return None;
    }
    let statement = variable.parent()?;
    let block = statement.parent()?;
    if !matches!(
        statement.kind(),
        "variable_declaration" | "lexical_declaration"
    ) {
        return None;
    }
    let top_level = block.kind() == "program";
    if !top_level {
        let owner = block.parent()?;
        if block.kind() != "statement_block"
            || !matches!(
                owner.kind(),
                "function_expression"
                    | "function_declaration"
                    | "arrow_function"
                    | "method_definition"
            )
            || owner.child_by_field_name("body") != Some(block)
        {
            return None;
        }
    }
    Some(Candidate {
        expression: (expression.start_byte(), expression.end_byte()),
        name: name.start_byte(),
        block: block.id(),
        top_level,
        statement_end: statement.end_byte(),
        uses: Vec::new(),
        rejected: false,
    })
}

fn visible(
    node: Node<'_>,
    candidate: &Candidate,
    cancel: &Cancellation,
) -> Result<bool, AdapterError> {
    if node.start_byte() < candidate.statement_end {
        return Ok(false);
    }
    let mut ancestor = node;
    while let Some(parent) = ancestor.parent() {
        cancel.check()?;
        if parent.id() == candidate.block {
            return Ok(true);
        }
        if matches!(
            parent.kind(),
            "function_expression"
                | "function_declaration"
                | "arrow_function"
                | "method_definition"
                | "generator_function"
                | "generator_function_declaration"
                | "class"
                | "class_declaration"
                | "class_static_block"
        ) {
            return Ok(false);
        }
        ancestor = parent;
    }
    Ok(false)
}

fn walk<'tree>(
    root: Node<'tree>,
    remaining: &mut usize,
    cancel: &Cancellation,
    mut visit: impl FnMut(Node<'tree>) -> Result<bool, AdapterError>,
) -> Result<bool, AdapterError> {
    let mut cursor = root.walk();
    loop {
        cancel.check()?;
        if *remaining == 0 {
            return Ok(false);
        }
        *remaining -= 1;
        if !visit(cursor.node())? {
            return Ok(false);
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return Ok(true);
            }
        }
    }
}

/// Authorize only complete physical trees. Every competing identifier occurrence closes a binding.
pub(crate) fn prove(
    root: Node<'_>,
    source: &[u8],
    maximum: usize,
    cancel: &Cancellation,
) -> Result<Option<Proof>, AdapterError> {
    if root.kind() != "program"
        || root.has_error()
        || root.is_missing()
        || root.end_byte() != source.len()
        || !(root.start_byte() == 0
            || root.start_byte() == 3 && source.starts_with(b"\xef\xbb\xbf"))
    {
        return Ok(Some(Proof::default()));
    }
    let mut remaining = maximum;
    let mut candidates = BTreeMap::new();
    let name = |n: Node<'_>| {
        std::str::from_utf8(source.get(n.byte_range())?)
            .ok()
            .and_then(|s| canonical_ecmascript_identifier(s, s.len()))
    };
    if !walk(root, &mut remaining, cancel, |n| {
        if n.kind() == "identifier"
            && let Some(candidate) = ordinary_initializer(n)
            && let Some(key) = name(n)
        {
            candidates
                .entry(key)
                .and_modify(|old: &mut Candidate| old.rejected = true)
                .or_insert(candidate);
        }
        Ok(true)
    })? {
        return Ok(None);
    }
    if candidates.is_empty() {
        return Ok(Some(Proof::default()));
    }
    let mut dynamic = false;
    if !walk(root, &mut remaining, cancel, |n| {
        if n.kind() == "with_statement" {
            dynamic = true;
            return Ok(true);
        }
        if !matches!(
            n.kind(),
            "identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) {
            return Ok(true);
        }
        let Some(key) = name(n) else {
            dynamic = true;
            return Ok(true);
        };
        if key == "eval" {
            dynamic = true;
            return Ok(true);
        }
        let Some(entry) = candidates.get_mut(&key) else {
            return Ok(true);
        };
        if n.start_byte() == entry.name || entry.rejected {
            return Ok(true);
        }
        let Some(parent) = n.parent() else {
            entry.rejected = true;
            return Ok(true);
        };
        if parent.kind() == "new_expression"
            && parent.child_by_field_name("constructor") == Some(n)
            && parent.child_by_field_name("arguments").is_some()
            && visible(n, entry, cancel)?
        {
            entry.uses.push(n.start_byte());
        } else if !(matches!(parent.kind(), "member_expression" | "subscript_expression")
            && parent.child_by_field_name("object") == Some(n))
        {
            entry.rejected = true;
        }
        Ok(true)
    })? {
        return Ok(None);
    }
    let mut proof = Proof::default();
    if !dynamic {
        for candidate in candidates
            .into_values()
            .filter(|c| !c.rejected && (c.top_level || !c.uses.is_empty()))
        {
            proof
                .functions
                .insert(candidate.expression.0, candidate.expression.1);
            if !candidate.top_level {
                for call in candidate.uses {
                    proof.calls.insert(call, candidate.expression.0);
                }
            }
        }
    }
    Ok(Some(proof))
}
