//! Native Jsonnet written binders require a complete source and bounded census.
//! Lazy/object environments stay separate from the ordered lexical reference
//! subset; the inherited Jrsonnet grammar never supplies dialect authority alone.

use std::collections::{HashMap, HashSet};

use rootlight_adapter_sdk::{AdapterError, SinkError};
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::{HARD_MAX_QUERY_CAPTURES, QueryCandidate, StructuralRole};

struct Budget {
    left: usize,
    exhausted: bool,
}

impl Budget {
    fn step(&mut self, cancellation: &Cancellation) -> Result<bool, AdapterError> {
        cancellation.check()?;
        let Some(left) = self.left.checked_sub(1) else {
            self.exhausted = true;
            return Ok(false);
        };
        self.left = left;
        Ok(true)
    }
}

#[derive(Clone, Copy)]
struct Function<'tree> {
    declaration: Node<'tree>,
    name: Node<'tree>,
    params: Node<'tree>,
    body_start: usize,
    field: bool,
}

struct Binding<'tree, 'source> {
    owner: usize,
    field: bool,
    name: &'source str,
    declaration: Node<'tree>,
    written: Node<'tree>,
    syntax: &'static str,
    ready: usize,
}

struct Written {
    syntax: &'static str,
    header_end: usize,
}

/// Certificates belong to one complete current native tree and source view.
pub(super) struct Context<'source> {
    source: &'source [u8],
    root: usize,
    admitted: bool,
    depth: HashMap<usize, usize>,
    declarations: HashMap<usize, Written>,
    definitions: HashSet<usize>,
    references: HashMap<usize, &'static str>,
    contexts: HashSet<usize>,
}

fn comment(node: Node<'_>) -> bool {
    matches!(node.kind(), "line_comment" | "block_comment")
}

fn reserved_name(raw: &[u8]) -> bool {
    matches!(
        raw,
        b"assert"
            | b"else"
            | b"error"
            | b"false"
            | b"for"
            | b"function"
            | b"if"
            | b"import"
            | b"importstr"
            | b"importbin"
            | b"in"
            | b"local"
            | b"null"
            | b"tailstrict"
            | b"then"
            | b"self"
            | b"super"
            | b"true"
    )
}

fn simple_name(raw: &[u8]) -> Option<&str> {
    let (first, rest) = raw.split_first()?;
    if raw.len() > 256
        || !(first.is_ascii_alphabetic() || *first == b'_')
        || !rest
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    {
        return None;
    }
    (!reserved_name(raw))
        .then(|| std::str::from_utf8(raw).ok())
        .flatten()
}

fn name<'source>(node: Node<'_>, source: &'source [u8]) -> Option<&'source str> {
    (node.kind() == "ident")
        .then(|| simple_name(source.get(node.byte_range())?))
        .flatten()
}

fn string_literal(
    raw: &[u8],
    budget: &mut Budget,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let Some(quote) = raw
        .first()
        .copied()
        .filter(|quote| matches!(*quote, b'\'' | b'"'))
    else {
        return Ok(false);
    };
    if raw.len() < 2 || raw.last() != Some(&quote) {
        return Ok(false);
    }
    let Some(body) = raw.get(1..raw.len() - 1) else {
        return Ok(false);
    };
    let mut offset = 0;
    let mut checkpoint = 0;
    while let Some(byte) = body.get(offset) {
        if offset == 0 || offset - checkpoint >= 256 {
            if !budget.step(cancellation)? {
                return Ok(false);
            }
            checkpoint = offset;
        }
        offset += 1;
        if *byte != b'\\' {
            continue;
        }
        let Some(escape) = body.get(offset).copied() else {
            return Ok(false);
        };
        offset += 1;
        if escape == b'u' {
            let Some(end) = offset.checked_add(4) else {
                return Ok(false);
            };
            let Some(digits) = body.get(offset..end) else {
                return Ok(false);
            };
            if !digits.iter().all(u8::is_ascii_hexdigit) {
                return Ok(false);
            }
            offset = end;
        } else if !matches!(
            escape,
            b'"' | b'\'' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't'
        ) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn sentinel(kind: &str) -> bool {
    matches!(
        kind,
        "_sb_err_unexpected_end"
            | "_sb_err_missing_newline"
            | "_sb_err_missing_termination"
            | "_sb_err_missing_indent"
    )
}

fn first_noncomment_child<'tree>(node: Node<'tree>) -> Option<Node<'tree>> {
    let mut cursor = node.walk();
    node.children(&mut cursor).find(|child| !comment(*child))
}

fn first_named_child<'tree>(node: Node<'tree>) -> Option<Node<'tree>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|child| !comment(*child))
}

fn plain_binder(node: Node<'_>) -> bool {
    match node.kind() {
        "bind" | "param" => {
            first_noncomment_child(node).is_some_and(|child| child.kind() == "ident")
        }
        "for_spec" => {
            let mut cursor = node.walk();
            node.children(&mut cursor)
                .filter(|child| !comment(*child))
                .nth(1)
                .is_some_and(|child| child.kind() == "ident")
        }
        _ => true,
    }
}

fn unsupported(
    node: Node<'_>,
    source: &[u8],
    budget: &mut Budget,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    if node.is_error()
        || node.is_missing()
        || sentinel(node.kind())
        || matches!(
            node.kind(),
            "??" | "?" | "destruct_rest" | "destruct_field" | "for_obj_spec"
        )
        || !plain_binder(node)
    {
        return Ok(true);
    }
    if node.kind() == "ident" && source.get(node.byte_range()).is_none_or(reserved_name) {
        return Ok(true);
    }
    if node.kind() == "string" {
        let Some(raw) = source.get(node.byte_range()) else {
            return Ok(true);
        };
        if !string_literal(raw, budget, cancellation)? {
            return Ok(true);
        }
    }
    Ok(node.kind() == "string_block"
        && node
            .parent()
            .is_some_and(|parent| parent.kind() == "import_expr"))
}

fn field_name(node: Node<'_>) -> Option<Node<'_>> {
    let first = first_named_child(node)?;
    if first.kind() != "field_name" || first.named_child_count() != 1 {
        return None;
    }
    first_named_child(first).filter(|child| child.kind() == "ident")
}

fn function<'tree>(
    node: Node<'tree>,
    budget: &mut Budget,
    cancellation: &Cancellation,
) -> Result<Option<Function<'tree>>, AdapterError> {
    if !matches!(node.kind(), "bind" | "field") {
        return Ok(None);
    }
    let field = node.kind() == "field";
    let written = if field {
        field_name(node)
    } else {
        first_named_child(node).filter(|child| child.kind() == "ident")
    };
    let Some(written) = written else {
        return Ok(None);
    };
    let mut params = None;
    let mut body_start = None;
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if !budget.step(cancellation)? {
            return Ok(None);
        }
        if comment(child) {
            continue;
        }
        if child.kind() == "params" {
            if params.replace(child).is_some() {
                return Ok(None);
            }
        } else if params.is_some() && !matches!(child.kind(), "=" | "visibility") {
            body_start.get_or_insert(child.start_byte());
        }
    }
    Ok(match (params, body_start) {
        (Some(params), Some(body_start)) => Some(Function {
            declaration: node,
            name: written,
            params,
            body_start,
            field,
        }),
        _ => None,
    })
}

fn sequential_local(
    node: Node<'_>,
    root: Node<'_>,
    functions: &HashMap<usize, Function<'_>>,
) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    if parent == root {
        return true;
    }
    if let Some(function) = functions.get(&parent.id()) {
        return node.start_byte() == function.body_start;
    }
    // A clean local_expr is `local bind,... ; _expr`. Initializers are
    // children of bind, so a direct local_expr child is the continuation.
    // Native parent identity proves this without rescanning all sibling binds.
    parent.kind() == "local_expr"
}

fn owner(
    mut node: Node<'_>,
    root: Node<'_>,
    functions: &HashMap<usize, Function<'_>>,
    budget: &mut Budget,
    cancellation: &Cancellation,
) -> Result<Option<usize>, AdapterError> {
    while let Some(parent) = node.parent() {
        if !budget.step(cancellation)? {
            return Ok(None);
        }
        if let Some(function) = functions.get(&parent.id())
            && function.body_start <= node.start_byte()
            && node.end_byte() <= parent.end_byte()
        {
            return Ok(Some(parent.id()));
        }
        if matches!(
            parent.kind(),
            "object" | "array" | "function_expr" | "for_spec" | "if_spec" | "params"
        ) || (parent.kind() == "local_expr" && !sequential_local(parent, root, functions))
        {
            return Ok(Some(parent.id()));
        }
        node = parent;
    }
    Ok(Some(root.id()))
}

impl<'source> Context<'source> {
    /// Returns no certificate when any bounded proof work is exhausted.
    pub(super) fn new(
        root: Node<'_>,
        source: &'source [u8],
        complete: bool,
        maximum: usize,
        cancellation: &Cancellation,
    ) -> Result<Option<Self>, AdapterError> {
        let mut budget = Budget {
            left: maximum
                .min(HARD_MAX_QUERY_CAPTURES)
                .saturating_mul(16)
                .min(HARD_MAX_QUERY_CAPTURES),
            exhausted: false,
        };
        let mut result = Self {
            source,
            root: root.id(),
            admitted: complete
                && root.kind() == "source_file"
                && !root.has_error()
                && (root.start_byte() == 0
                    || root.start_byte() == 3 && source.starts_with(b"\xef\xbb\xbf"))
                && root.end_byte() == source.len(),
            depth: HashMap::new(),
            declarations: HashMap::new(),
            definitions: HashSet::new(),
            references: HashMap::new(),
            contexts: HashSet::new(),
        };
        let mut nodes = Vec::new();
        let mut cursor = root.walk();
        let mut depth = 0usize;
        loop {
            if !budget.step(cancellation)? {
                return Ok(None);
            }
            let node = cursor.node();
            result.admitted &= !unsupported(node, source, &mut budget, cancellation)?;
            if budget.exhausted {
                return Ok(None);
            }
            result
                .depth
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            result.depth.insert(node.id(), depth);
            nodes
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            nodes.push(node);
            if cursor.goto_first_child() {
                depth = depth.checked_add(1).ok_or(SinkError::AccountingOverflow)?;
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    break;
                }
                depth = depth.saturating_sub(1);
            }
            if cursor.node() == root {
                break;
            }
        }
        // SB_ERR external symbols are hidden in the generated grammar. A
        // native error flag or visible node alone cannot account for a consumed
        // block delimiter: every physical triple bar must belong to a visible
        // string/comment token before declarations receive authority.
        let mut opaque = Vec::new();
        opaque
            .try_reserve(nodes.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        opaque.extend(
            nodes
                .iter()
                .filter(|node| {
                    comment(**node)
                        || matches!(node.kind(), "string" | "verbatim_string" | "string_block")
                })
                .map(|node| node.byte_range()),
        );
        opaque.sort_unstable_by_key(|range| (range.start, range.end));
        let mut interval = 0;
        for (offset, bytes) in source.windows(3).enumerate() {
            if offset % 256 == 0 && !budget.step(cancellation)? {
                return Ok(None);
            }
            if bytes != b"|||" {
                continue;
            }
            while opaque
                .get(interval)
                .is_some_and(|range| range.end <= offset)
            {
                interval += 1;
            }
            if !opaque
                .get(interval)
                .is_some_and(|range| range.start <= offset && offset + 3 <= range.end)
            {
                result.admitted = false;
            }
        }
        if !result.admitted {
            return Ok(Some(result));
        }
        let mut functions = HashMap::new();
        functions
            .try_reserve(nodes.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        for node in &nodes {
            if !budget.step(cancellation)? {
                return Ok(None);
            }
            if let Some(function) = function(*node, &mut budget, cancellation)? {
                functions.insert(node.id(), function);
            }
            if budget.exhausted {
                return Ok(None);
            }
        }
        let mut closed = HashMap::new();
        closed
            .try_reserve(nodes.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        closed.insert(root.id(), true);
        let mut bindings = Vec::new();
        bindings
            .try_reserve(nodes.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        for node in &nodes {
            let Some(function) = functions.get(&node.id()) else {
                continue;
            };
            if !budget.step(cancellation)? {
                return Ok(None);
            }
            let Some(text) = name(function.name, source) else {
                continue;
            };
            let Some(scope) = owner(
                function.declaration,
                root,
                &functions,
                &mut budget,
                cancellation,
            )?
            else {
                return Ok(None);
            };
            // Nested closures can capture intervening locals. The initial
            // reference subset proves only direct file-owned named functions.
            closed.insert(
                function.declaration.id(),
                !function.field && scope == root.id(),
            );
            bindings.push(Binding {
                owner: scope,
                field: function.field,
                name: text,
                declaration: function.declaration,
                written: function.name,
                syntax: "jsonnet.function",
                ready: function.declaration.end_byte(),
            });
            let mut cursor = function.params.walk();
            for parameter in function
                .params
                .named_children(&mut cursor)
                .filter(|node| !comment(*node))
            {
                if !budget.step(cancellation)? {
                    return Ok(None);
                }
                if parameter.kind() != "param" {
                    closed.insert(function.declaration.id(), false);
                    continue;
                }
                let Some(written) =
                    first_named_child(parameter).filter(|node| node.kind() == "ident")
                else {
                    closed.insert(function.declaration.id(), false);
                    continue;
                };
                let Some(text) = name(written, source) else {
                    closed.insert(function.declaration.id(), false);
                    continue;
                };
                bindings.push(Binding {
                    owner: function.declaration.id(),
                    field: false,
                    name: text,
                    declaration: parameter,
                    written,
                    syntax: "jsonnet.parameter",
                    ready: function.body_start,
                });
            }
        }
        for node in &nodes {
            if !budget.step(cancellation)? {
                return Ok(None);
            }
            if !matches!(node.kind(), "bind" | "field") || functions.contains_key(&node.id()) {
                continue;
            }
            let field = node.kind() == "field";
            let written = if field {
                field_name(*node)
            } else {
                first_named_child(*node).filter(|child| child.kind() == "ident")
            };
            let Some(written) = written else {
                continue;
            };
            let Some(text) = name(written, source) else {
                continue;
            };
            let Some(scope) = owner(*node, root, &functions, &mut budget, cancellation)? else {
                return Ok(None);
            };
            bindings.push(Binding {
                owner: scope,
                field,
                name: text,
                declaration: *node,
                written,
                syntax: if field {
                    "jsonnet.field"
                } else {
                    "jsonnet.variable"
                },
                ready: node.end_byte(),
            });
        }
        let mut by_name: HashMap<(usize, bool, &str), Vec<usize>> = HashMap::new();
        by_name
            .try_reserve(bindings.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        for (index, binding) in bindings.iter().enumerate() {
            if !budget.step(cancellation)? {
                return Ok(None);
            }
            let group = by_name
                .entry((binding.owner, binding.field, binding.name))
                .or_default();
            group
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            group.push(index);
            if group.len() > 1 && !binding.field {
                closed.insert(binding.owner, false);
            }
        }
        result
            .declarations
            .try_reserve(bindings.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        result
            .definitions
            .try_reserve(bindings.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        for only_functions in [true, false] {
            for binding in &bindings {
                if !budget.step(cancellation)? {
                    return Ok(None);
                }
                if (binding.syntax == "jsonnet.function") != only_functions
                    || !by_name
                        .get(&(binding.owner, binding.field, binding.name))
                        .is_some_and(|group| group.len() == 1)
                    || (binding.syntax == "jsonnet.parameter"
                        && !result.declarations.contains_key(&binding.owner))
                {
                    continue;
                }
                result.declarations.insert(
                    binding.declaration.id(),
                    Written {
                        syntax: binding.syntax,
                        header_end: functions
                            .get(&binding.declaration.id())
                            .map_or(binding.declaration.end_byte(), |function| {
                                function.body_start
                            }),
                    },
                );
                result.definitions.insert(binding.written.id());
            }
        }
        result
            .references
            .try_reserve(nodes.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        for node in nodes.iter().filter(|node| {
            node.kind() == "ident"
                && node
                    .parent()
                    .is_some_and(|parent| parent.kind() == "ident_ref")
        }) {
            if !budget.step(cancellation)? {
                return Ok(None);
            }
            let Some(text) = name(*node, source) else {
                continue;
            };
            let Some(scope) = owner(*node, root, &functions, &mut budget, cancellation)? else {
                return Ok(None);
            };
            if !closed.get(&scope).copied().unwrap_or(false) {
                continue;
            }
            let selected = by_name
                .get(&(scope, false, text))
                .or_else(|| by_name.get(&(root.id(), false, text)));
            let Some(group) = selected.filter(|group| group.len() == 1) else {
                continue;
            };
            let Some(binding) = group.first().and_then(|index| bindings.get(*index)) else {
                continue;
            };
            if binding.ready <= node.start_byte()
                && result.declarations.contains_key(&binding.declaration.id())
            {
                result.references.insert(
                    node.id(),
                    if binding.owner == root.id() {
                        "jsonnet.module"
                    } else {
                        "jsonnet.local"
                    },
                );
            }
        }
        result
            .contexts
            .try_reserve(closed.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        result.contexts.extend(
            closed
                .into_iter()
                .filter_map(|(id, proved)| proved.then_some(id)),
        );
        Ok(Some(result))
    }

    /// Emits only candidates belonging to the source-bound completed census.
    pub(super) fn candidate(
        &self,
        node: Node<'_>,
        mut role: StructuralRole,
        source: &[u8],
        cancellation: &Cancellation,
    ) -> Result<Option<QueryCandidate>, AdapterError> {
        cancellation.check()?;
        if source.as_ptr() != self.source.as_ptr() || source.len() != self.source.len() {
            return Ok(None);
        }
        let Some(depth) = self.depth.get(&node.id()).copied() else {
            return Ok(None);
        };
        let mut start = node.start_byte();
        let mut end = node.end_byte();
        let mut required = true;
        let syntax = if node.id() == self.root {
            start = 0;
            end = source.len();
            match role {
                StructuralRole::Root => "jsonnet.file",
                StructuralRole::Module if self.admitted => "jsonnet.file",
                StructuralRole::Signature
                    if self.admitted && self.contexts.contains(&self.root) =>
                {
                    "jsonnet.binding_context"
                }
                StructuralRole::Signature => "jsonnet.context_unavailable",
                StructuralRole::Expression if self.admitted => "jsonnet.file_contract",
                StructuralRole::Expression => "jsonnet.native_context_unavailable",
                _ => return Ok(None),
            }
        } else if !self.admitted {
            return Ok(None);
        } else if role == StructuralRole::Expression
            && self
                .declarations
                .get(&node.id())
                .is_some_and(|written| written.syntax == "jsonnet.function")
        {
            role = StructuralRole::Signature;
            if self.contexts.contains(&node.id()) {
                "jsonnet.lexical_context"
            } else {
                "jsonnet.context_unavailable"
            }
        } else if role == StructuralRole::Definition && self.definitions.contains(&node.id()) {
            "jsonnet.name"
        } else if let Some(written) = self.declarations.get(&node.id()) {
            match role {
                StructuralRole::Declaration => written.syntax,
                StructuralRole::Scope if written.syntax == "jsonnet.function" => written.syntax,
                StructuralRole::Signature if written.syntax == "jsonnet.function" => {
                    end = written.header_end;
                    "jsonnet.header"
                }
                _ => return Ok(None),
            }
        } else if node.kind() == "ident"
            && node
                .parent()
                .is_some_and(|parent| parent.kind() == "ident_ref")
            && matches!(role, StructuralRole::Scope | StructuralRole::Reference)
        {
            if let Some(syntax) = self.references.get(&node.id()) {
                role = StructuralRole::Reference;
                *syntax
            } else {
                // This native pattern belongs to the identity query through its
                // Scope capture, so its unresolved-use gap must survive there.
                role = StructuralRole::Signature;
                required = true;
                "jsonnet.unresolved_name"
            }
        } else if role == StructuralRole::Expression {
            required = false;
            match node.kind() {
                "suffix_apply" => "jsonnet.call_unresolved",
                "import_expr" => "jsonnet.import_unresolved",
                "object" | "array" | "for_spec" | "if_spec" | "function_expr" | "field" => {
                    "jsonnet.lazy_scope_unavailable"
                }
                _ => return Ok(None),
            }
        } else if role == StructuralRole::Comment {
            required = false;
            "jsonnet.comment"
        } else if role == StructuralRole::StringLiteral {
            required = false;
            "jsonnet.string"
        } else {
            return Ok(None);
        };
        Ok(Some(QueryCandidate {
            start,
            end,
            role,
            syntax,
            required,
            native_depth: depth,
        }))
    }
}

#[cfg(test)]
#[path = "jsonnet_tests.rs"]
mod tests;
