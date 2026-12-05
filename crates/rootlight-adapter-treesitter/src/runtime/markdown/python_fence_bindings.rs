//! Lexical slot evidence for sequential Python statements in one Markdown fence.

use std::collections::{HashMap, HashSet};

use super::*;

#[derive(Clone, Copy)]
struct Binding {
    declaration: QueryCandidate,
    visible_at: usize,
    writes_value: bool,
}

type WrittenSlots<'source> = HashMap<&'source [u8], Option<Binding>>;

pub(super) fn refine(
    tree: &Tree,
    source: &[u8],
    captures: &mut Vec<QueryCandidate>,
    cancel: &Cancellation,
) -> Result<(), AdapterError> {
    let root = tree.root_node();
    let Some(bindings) = written_slots(root, source, cancel)? else {
        return Ok(());
    };
    let mut additions = Vec::new();
    let mut read_spans = HashSet::new();
    let mut before_binding = HashSet::new();
    for capture in captures.iter_mut() {
        cancel.check()?;
        if capture.syntax != "python.written_name_load" {
            continue;
        }
        let Some(spelling) = source.get(capture.start..capture.end) else {
            return Err(provider_failure("markdown-python-load-span"));
        };
        let Some(Some(binding)) = bindings.get(spelling) else {
            continue;
        };
        if !is_module_load(root, *capture, cancel)? {
            continue;
        }
        let span = (capture.start, capture.end);
        if binding.visible_at > capture.start {
            before_binding
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            before_binding.insert(span);
            continue;
        }
        read_spans
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        if !read_spans.insert(span) {
            continue;
        }
        capture.syntax = "python.module_context_value_read";
        capture.required = true;
        try_reserve_cancellable(&mut additions, 2, cancel, "markdown-python-fence-loads")?;
        additions.push(QueryCandidate {
            syntax: "python.module_context_read",
            ..*capture
        });
        additions.push(QueryCandidate {
            start: binding.declaration.start,
            role: StructuralRole::Signature,
            syntax: "python.scope_target_before",
            ..*capture
        });
    }
    let mut write_spans = HashSet::new();
    for binding in bindings.values().flatten() {
        cancel.check()?;
        let declaration = binding.declaration;
        try_reserve_cancellable(&mut additions, 3, cancel, "markdown-python-fence-bindings")?;
        additions.extend([
            declaration,
            QueryCandidate {
                role: StructuralRole::Definition,
                syntax: "python.module_context_variable_name",
                native_depth: declaration.native_depth + 1,
                ..declaration
            },
        ]);
        if binding.writes_value {
            write_spans
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            write_spans.insert((declaration.start, declaration.end));
            additions.push(QueryCandidate {
                role: StructuralRole::Reference,
                syntax: "python.module_context_write",
                native_depth: declaration.native_depth + 1,
                ..declaration
            });
        }
    }
    if additions.is_empty() {
        return Ok(());
    }
    for capture in captures.iter_mut() {
        cancel.check()?;
        if before_binding.contains(&(capture.start, capture.end)) {
            let syntax = match (capture.role, capture.syntax) {
                (StructuralRole::Reference, "python.identifier") => {
                    "python.module_binding_unavailable"
                }
                (StructuralRole::Call, "python.call") => "python.module_call_unavailable",
                _ => continue,
            };
            capture.syntax = syntax;
            capture.required = true;
        }
    }
    captures.retain(|capture| {
        let span = (capture.start, capture.end);
        !(capture.role == StructuralRole::Reference
            && (matches!(
                capture.syntax,
                "python.identifier" | "python.written_name_load"
            ) && read_spans.contains(&span)
                || capture.syntax == "python.written_store" && write_spans.contains(&span)))
    });
    try_reserve_cancellable(
        captures,
        additions.len(),
        cancel,
        "markdown-python-fence-bindings",
    )?;
    captures.extend(additions);
    Ok(())
}

fn written_slots<'source>(
    root: Node<'_>,
    source: &'source [u8],
    cancel: &Cancellation,
) -> Result<Option<WrittenSlots<'source>>, AdapterError> {
    let mut bindings = HashMap::new();
    let mut cursor = root.walk();
    for statement in root.named_children(&mut cursor) {
        cancel.check()?;
        match statement.kind() {
            "import_statement" | "import_from_statement" => {
                let mut names = statement.walk();
                for name in statement.children_by_field_name("name", &mut names) {
                    let written = match name.kind() {
                        "identifier" => Some(name),
                        "dotted_name" => name.named_child(0),
                        "aliased_import" => name.child_by_field_name("alias"),
                        _ => None,
                    };
                    let Some(written) = written else {
                        return Ok(None);
                    };
                    bind(
                        written,
                        statement.end_byte(),
                        false,
                        source,
                        &mut bindings,
                        cancel,
                    )?;
                }
                if statement.named_child_count() == 0
                    || statement
                        .named_children(&mut statement.walk())
                        .any(|child| child.kind() == "wildcard_import")
                {
                    return Ok(None);
                }
            }
            "expression_statement" => {
                let mut expression = statement.named_child(0);
                while let Some(assignment) = expression.filter(|node| node.kind() == "assignment") {
                    let Some(left) = assignment.child_by_field_name("left") else {
                        return Ok(None);
                    };
                    expression = assignment.child_by_field_name("right");
                    if expression.is_none() {
                        return Ok(None);
                    }
                    let mut targets = left.walk();
                    'pattern: loop {
                        cancel.check()?;
                        let node = targets.node();
                        if node.kind() == "identifier" {
                            bind(
                                node,
                                statement.end_byte(),
                                true,
                                source,
                                &mut bindings,
                                cancel,
                            )?;
                        } else if node.is_named()
                            && !matches!(
                                node.kind(),
                                "list_pattern"
                                    | "tuple_pattern"
                                    | "pattern_list"
                                    | "list_splat_pattern"
                            )
                        {
                            return Ok(None);
                        } else if targets.goto_first_child() {
                            continue;
                        }
                        loop {
                            if targets.goto_next_sibling() {
                                break;
                            }
                            if !targets.goto_parent() {
                                break 'pattern;
                            }
                        }
                    }
                }
                if expression.is_some_and(|node| node.kind() == "augmented_assignment") {
                    return Ok(None);
                }
            }
            "comment" => {}
            _ => return Ok(None),
        }
    }
    Ok(Some(bindings))
}

fn bind<'source>(
    node: Node<'_>,
    visible_at: usize,
    writes_value: bool,
    source: &'source [u8],
    bindings: &mut HashMap<&'source [u8], Option<Binding>>,
    cancel: &Cancellation,
) -> Result<(), AdapterError> {
    cancel.check()?;
    let Some(spelling) = source.get(node.byte_range()) else {
        return Err(provider_failure("markdown-python-definition-span"));
    };
    if node.kind() != "identifier" || !spelling.is_ascii() {
        return Ok(());
    }
    let mut parent = node.parent();
    let mut depth = 1;
    while let Some(ancestor) = parent {
        cancel.check()?;
        depth += 1;
        parent = ancestor.parent();
    }
    bindings
        .try_reserve(1)
        .map_err(|_| SinkError::AllocationFailed)?;
    bindings
        .entry(spelling)
        .and_modify(|previous| *previous = None)
        .or_insert(Some(Binding {
            declaration: QueryCandidate {
                start: node.start_byte(),
                end: node.end_byte(),
                role: StructuralRole::Declaration,
                syntax: "python.module_context_variable",
                required: true,
                native_depth: depth,
            },
            visible_at,
            writes_value,
        }));
    Ok(())
}

fn is_module_load(
    root: Node<'_>,
    site: QueryCandidate,
    cancel: &Cancellation,
) -> Result<bool, AdapterError> {
    let mut node = root.named_descendant_for_byte_range(site.start, site.end);
    while let Some(parent) = node {
        cancel.check()?;
        if parent == root {
            return Ok(true);
        }
        if matches!(
            parent.kind(),
            "lambda"
                | "list_comprehension"
                | "set_comprehension"
                | "dictionary_comprehension"
                | "generator_expression"
        ) {
            return Ok(false);
        }
        node = parent.parent();
    }
    Ok(false)
}
