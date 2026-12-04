//! Project authored comprehension scopes into the surrounding doctest transcript.

use super::{
    AdapterError, Cancellation, Node, Origin, Projection, QueryCandidate, SinkError,
    StructuralRole, locals::candidate, python_first_comprehension_clause,
};

#[derive(Clone, Copy)]
pub(super) struct Scope {
    extent: Origin,
    keyword: Origin,
    iterable: Origin,
    depth: usize,
    syntax: &'static str,
}

impl Scope {
    pub(super) fn candidates(self) -> [QueryCandidate; 3] {
        [
            candidate(
                self.extent,
                self.depth,
                StructuralRole::Declaration,
                self.syntax,
            ),
            candidate(
                self.keyword,
                self.depth + 2,
                StructuralRole::Definition,
                self.syntax,
            ),
            candidate(
                self.iterable,
                self.depth + 2,
                StructuralRole::ScopeType,
                "python.first_comprehension_iterable",
            ),
        ]
    }
}

fn step(work: &mut usize, cancellation: &Cancellation) -> Result<bool, AdapterError> {
    cancellation.check()?;
    let Some(left) = work.checked_sub(1) else {
        return Ok(false);
    };
    *work = left;
    Ok(true)
}

fn scope_syntax(node: Node<'_>) -> Option<&'static str> {
    match node.kind() {
        "list_comprehension" => Some("python.list_comprehension"),
        "set_comprehension" => Some("python.set_comprehension"),
        "dictionary_comprehension" => Some("python.dictionary_comprehension"),
        "generator_expression" => Some("python.generator_expression"),
        _ => None,
    }
}

fn shadows_name(
    target: Node<'_>,
    name: &[u8],
    code: &[u8],
    work: &mut usize,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let mut cursor = target.walk();
    loop {
        if !step(work, cancellation)? {
            return Ok(true);
        }
        let current = cursor.node();
        if current.kind() == "identifier"
            && code
                .get(current.byte_range())
                .is_none_or(|written| written == name || !written.is_ascii())
        {
            return Ok(true);
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return Ok(false);
            }
        }
    }
}

pub(super) fn comprehensions(
    mut child: Node<'_>,
    source: &Projection,
    mut depth: usize,
    work: &mut usize,
    cancellation: &Cancellation,
) -> Result<Vec<Scope>, AdapterError> {
    let position = child.byte_range();
    let name = &source.code[position.clone()];
    let mut owners = Vec::new();
    while let Some(parent) = child.parent() {
        if !step(work, cancellation)? {
            return Ok(Vec::new());
        }
        depth = depth.saturating_sub(1);
        if matches!(
            parent.kind(),
            "function_definition" | "class_definition" | "lambda"
        ) {
            return Ok(Vec::new());
        }
        if let Some(syntax) = scope_syntax(parent)
            && !(child.kind() == "for_in_clause"
                && child.child_by_field_name("right").is_some_and(|right| {
                    right.start_byte() <= position.start && position.end <= right.end_byte()
                })
                && python_first_comprehension_clause(parent, child, || step(work, cancellation))?)
        {
            let mut cursor = parent.walk();
            let mut first = None;
            for clause in parent.named_children(&mut cursor) {
                if !step(work, cancellation)? {
                    return Ok(Vec::new());
                }
                if clause.kind() == "for_in_clause" {
                    first.get_or_insert(clause);
                    let Some(target) = clause.child_by_field_name("left") else {
                        return Ok(Vec::new());
                    };
                    if shadows_name(target, name, &source.code, work, cancellation)? {
                        return Ok(Vec::new());
                    }
                }
            }
            let Some(first) = first else {
                return Ok(Vec::new());
            };
            let mut cursor = first.walk();
            let mut keyword = None;
            for token in first.children(&mut cursor) {
                if !step(work, cancellation)? {
                    return Ok(Vec::new());
                }
                if token.kind() == "for" && !token.is_named() && !token.is_missing() {
                    keyword = source.origin(token.byte_range());
                    break;
                }
            }
            let (Some(extent), Some(keyword), Some(iterable)) = (
                source.origin(parent.byte_range()),
                keyword,
                first
                    .child_by_field_name("right")
                    .and_then(|node| source.origin(node.byte_range())),
            ) else {
                return Ok(Vec::new());
            };
            owners
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            owners.push(Scope {
                extent,
                keyword,
                iterable,
                depth,
                syntax,
            });
        }
        child = parent;
    }
    Ok(owners)
}
