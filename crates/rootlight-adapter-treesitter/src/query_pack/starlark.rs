//! Written Starlark binders require a complete native file and lexical census.
//! Load bindings contribute collision evidence only. Bazel host-file acceptance,
//! imported targets and callee execution remain outside this generic profile.

use std::collections::{HashMap, HashSet};

use rootlight_adapter_sdk::{AdapterError, SinkError};
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::{HARD_MAX_QUERY_CAPTURES, QueryCandidate, StructuralRole};

struct Budget(usize);

impl Budget {
    fn step(&mut self, cancel: &Cancellation) -> Result<bool, AdapterError> {
        cancel.check()?;
        let Some(left) = self.0.checked_sub(1) else {
            return Ok(false);
        };
        self.0 = left;
        Ok(true)
    }
}

struct Binding<'tree, 'source> {
    owner: usize,
    name: &'source str,
    declaration: Option<Node<'tree>>,
    written: Option<Node<'tree>>,
    syntax: &'static str,
    ready: usize,
}

struct Written {
    start: usize,
    syntax: &'static str,
    header_end: usize,
}

/// Certificates belong to exactly one full native tree and source view.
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

fn simple_name(raw: &[u8]) -> Option<&str> {
    let (first, rest) = raw.split_first()?;
    (raw.len() <= 256
        && (first.is_ascii_alphabetic() || *first == b'_')
        && rest.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_'))
    .then(|| std::str::from_utf8(raw).ok())
    .flatten()
}

fn name<'source>(node: Node<'_>, source: &'source [u8]) -> Option<&'source str> {
    (node.kind() == "identifier")
        .then(|| simple_name(source.get(node.byte_range())?))
        .flatten()
}

fn literal_name<'source>(node: Node<'_>, source: &'source [u8]) -> Option<&'source str> {
    if node.kind() != "string" {
        return None;
    }
    let raw = source.get(node.byte_range())?;
    let quote = *raw.first()?;
    if !matches!(quote, b'\'' | b'"') || raw.len() < 3 || raw.last() != Some(&quote) {
        return None;
    }
    simple_name(raw.get(1..raw.len() - 1)?)
}

fn is_load(node: Node<'_>, source: &[u8]) -> bool {
    node.kind() == "call"
        && node
            .child_by_field_name("function")
            .and_then(|n| name(n, source))
            == Some("load")
}

fn owner(
    mut node: Node<'_>,
    root: Node<'_>,
    budget: &mut Budget,
    cancel: &Cancellation,
) -> Result<Option<usize>, AdapterError> {
    while let Some(parent) = node.parent() {
        if !budget.step(cancel)? {
            return Ok(None);
        }
        // Lambda parameters/body are an unproved lexical boundary, never the
        // surrounding function's or module's certified reads.
        if parent.kind() == "lambda" {
            return Ok(Some(parent.id()));
        }
        if parent.kind() == "function_definition" {
            return Ok(Some(
                if parent.child_by_field_name("body").is_some_and(|body| {
                    body.start_byte() <= node.start_byte() && node.end_byte() <= body.end_byte()
                }) {
                    parent.id()
                } else {
                    root.id()
                },
            ));
        }
        node = parent;
    }
    Ok(Some(root.id()))
}

fn valid_numeric_literal(kind: &str, raw: &[u8]) -> bool {
    if kind == "integer" {
        return match raw {
            [b'0'] => true,
            [b'0', b'x' | b'X', digits @ ..] => {
                !digits.is_empty() && digits.iter().all(u8::is_ascii_hexdigit)
            }
            [b'0', b'o' | b'O', digits @ ..] => {
                !digits.is_empty() && digits.iter().all(|byte| matches!(*byte, b'0'..=b'7'))
            }
            [b'1'..=b'9', digits @ ..] => digits.iter().all(u8::is_ascii_digit),
            _ => false,
        };
    }
    if kind != "float" {
        return false;
    }
    let mut offset = 0;
    while raw.get(offset).is_some_and(u8::is_ascii_digit) {
        offset += 1;
    }
    let whole = offset;
    let fraction = raw.get(offset) == Some(&b'.');
    if fraction {
        offset += 1;
        let fraction_start = offset;
        while raw.get(offset).is_some_and(u8::is_ascii_digit) {
            offset += 1;
        }
        if whole == 0 && offset == fraction_start {
            return false;
        }
    }
    let exponent = raw
        .get(offset)
        .is_some_and(|byte| matches!(*byte, b'e' | b'E'));
    if exponent {
        offset += 1;
        if raw
            .get(offset)
            .is_some_and(|byte| matches!(*byte, b'+' | b'-'))
        {
            offset += 1;
        }
        let exponent_start = offset;
        while raw.get(offset).is_some_and(u8::is_ascii_digit) {
            offset += 1;
        }
        if offset == exponent_start {
            return false;
        }
    }
    (whole > 0 || fraction) && (fraction || exponent) && offset == raw.len()
}

fn unsupported(node: Node<'_>, source: &[u8]) -> bool {
    // The pinned grammar inherits Python syntax beyond the selected Bazel subset.
    // A native clean tree therefore cannot serve as a Starlark dialect certificate.
    // https://github.com/tree-sitter-grammars/tree-sitter-starlark/blob/a453dbf3ba433db0e5ec621a38a7e59d72e4dc69/grammar.js
    if node.is_error()
        || node.is_missing()
        || matches!(
            node.kind(),
            "class_definition"
                | "decorated_definition"
                | "decorator"
                | "while_statement"
                | "with_statement"
                | "match_statement"
                | "case_clause"
                | "try_statement"
                | "except_clause"
                | "finally_clause"
                | "raise_statement"
                | "import_statement"
                | "import_from_statement"
                | "global_statement"
                | "nonlocal_statement"
                | "delete_statement"
                | "exec_statement"
                | "print_statement"
                | "assert_statement"
                | "await"
                | "yield"
                | "set"
                | "set_comprehension"
                | "ellipsis"
                | "named_expression"
                | "typed_parameter"
                | "typed_default_parameter"
                | "type_alias_statement"
                | "interpolation"
                | "async"
                | "@"
                | "<>"
        )
    {
        return true;
    }
    // The inherited lexer accepts Python numeric forms beyond Starlark.
    // Only complete integer/float spellings from the selected grammar may bind.
    if matches!(node.kind(), "integer" | "float")
        && !source
            .get(node.byte_range())
            .is_some_and(|raw| valid_numeric_literal(node.kind(), raw))
    {
        return true;
    }
    // Collection displays cannot borrow the valid star-argument call syntax.
    if node.kind() == "parenthesized_list_splat"
        || (matches!(node.kind(), "list_splat" | "dictionary_splat")
            && !node
                .parent()
                .is_some_and(|parent| parent.kind() == "argument_list"))
    {
        return true;
    }
    if node.kind() == "**" && node.parent().is_some_and(|p| p.kind() == "binary_operator") {
        return true;
    }
    if node.kind() == "positional_separator"
        || (node.kind() == "else_clause"
            && node
                .parent()
                .is_some_and(|parent| parent.kind() == "for_statement"))
    {
        return true;
    }
    if matches!(
        node.kind(),
        "list_splat_pattern" | "dictionary_splat_pattern"
    ) && !(node
        .parent()
        .is_some_and(|parent| matches!(parent.kind(), "parameters" | "lambda_parameters"))
        && node.named_child_count() == 1
        && node
            .named_child(0)
            .is_some_and(|name| name.kind() == "identifier"))
    {
        return true;
    }
    if node.kind() == "assignment"
        && node
            .child_by_field_name("right")
            .is_some_and(|right| matches!(right.kind(), "assignment" | "augmented_assignment"))
    {
        return true;
    }
    if node.kind() == "assignment" && node.child_by_field_name("type").is_some() {
        return true;
    }
    if node.kind() == "function_definition"
        && (node.child_by_field_name("return_type").is_some()
            || node.child_by_field_name("type_parameters").is_some())
    {
        return true;
    }
    if node.kind() == "string_start" {
        let Some(raw) = source.get(node.byte_range()) else {
            return true;
        };
        let prefix = raw.iter().take_while(|c| !matches!(**c, b'\'' | b'"'));
        return !prefix.copied().all(|c| matches!(c, b'r' | b'R'));
    }
    false
}

fn direct_statement(node: Node<'_>, container: usize) -> bool {
    node.parent().is_some_and(|expression| {
        expression.kind() == "expression_statement"
            && expression
                .parent()
                .is_some_and(|parent| parent.id() == container)
    })
}

fn read_site(
    mut node: Node<'_>,
    root: Node<'_>,
    source: &[u8],
    budget: &mut Budget,
    cancel: &Cancellation,
) -> Result<Option<bool>, AdapterError> {
    let written = node;
    while let Some(parent) = node.parent() {
        if !budget.step(cancel)? {
            return Ok(None);
        }
        if parent == root {
            return Ok(Some(true));
        }
        if matches!(parent.kind(), "attribute" | "parameters") || is_load(parent, source) {
            return Ok(Some(false));
        }
        for field in match parent.kind() {
            "assignment" | "augmented_assignment" => &["left"][..],
            "keyword_argument" => &["name"][..],
            "call" => &["function"][..],
            "function_definition" => &["name", "parameters", "return_type"][..],
            _ => &[][..],
        } {
            if parent.child_by_field_name(field).is_some_and(|part| {
                part.start_byte() <= written.start_byte() && written.end_byte() <= part.end_byte()
            }) {
                return Ok(Some(false));
            }
        }
        node = parent;
    }
    Ok(Some(false))
}

impl<'source> Context<'source> {
    /// Returns `None` only when bounded proof work is exhausted; discard all authority.
    pub(super) fn new(
        root: Node<'_>,
        source: &'source [u8],
        complete: bool,
        maximum: usize,
        cancel: &Cancellation,
    ) -> Result<Option<Self>, AdapterError> {
        let mut budget = Budget(
            maximum
                .min(HARD_MAX_QUERY_CAPTURES)
                .saturating_mul(16)
                .min(HARD_MAX_QUERY_CAPTURES),
        );
        let mut result = Self {
            source,
            root: root.id(),
            admitted: complete
                && root.kind() == "module"
                && !root.has_error()
                && (root.start_byte() == 0
                    || (root.start_byte() == 3 && source.starts_with(b"\xef\xbb\xbf")))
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
            if !budget.step(cancel)? {
                return Ok(None);
            }
            let node = cursor.node();
            result.admitted &= !unsupported(node, source);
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
                depth += 1;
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
        if !result.admitted {
            return Ok(Some(result));
        }
        let mut closed = HashMap::from([(root.id(), true)]);
        let mut bodies = HashMap::new();
        let mut bindings = Vec::new();
        for node in &nodes {
            if !budget.step(cancel)? {
                return Ok(None);
            }
            if node.kind() != "function_definition" {
                continue;
            }
            let Some(written) = node.child_by_field_name("name") else {
                continue;
            };
            let Some(text) = name(written, source) else {
                continue;
            };
            let allowed = node.parent() == Some(root);
            closed.insert(node.id(), allowed);
            let Some(parent_scope) = owner(*node, root, &mut budget, cancel)? else {
                return Ok(None);
            };
            bindings.push(Binding {
                owner: parent_scope,
                name: text,
                declaration: allowed.then_some(*node),
                written: allowed.then_some(written),
                syntax: "starlark.function",
                ready: node.end_byte(),
            });
            let Some(parameters) = node.child_by_field_name("parameters") else {
                closed.insert(node.id(), false);
                continue;
            };
            let Some(body) = node.child_by_field_name("body") else {
                closed.insert(node.id(), false);
                continue;
            };
            bodies.insert(node.id(), body.id());
            let mut walk = parameters.walk();
            for parameter in parameters
                .named_children(&mut walk)
                .filter(|p| p.kind() != "comment")
            {
                if !budget.step(cancel)? {
                    return Ok(None);
                }
                let written = match parameter.kind() {
                    "identifier" => Some(parameter),
                    "default_parameter" => parameter.child_by_field_name("name"),
                    _ => None,
                };
                let Some((written, text)) = written.and_then(|p| name(p, source).map(|n| (p, n)))
                else {
                    closed.insert(node.id(), false);
                    continue;
                };
                bindings.push(Binding {
                    owner: node.id(),
                    name: text,
                    declaration: Some(parameter),
                    written: Some(written),
                    syntax: "starlark.parameter",
                    ready: body.start_byte(),
                });
            }
        }
        for node in &nodes {
            if !budget.step(cancel)? {
                return Ok(None);
            }
            let Some(scope) = owner(*node, root, &mut budget, cancel)? else {
                return Ok(None);
            };
            if matches!(
                node.kind(),
                "for_statement"
                    | "if_statement"
                    | "list_comprehension"
                    | "dictionary_comprehension"
                    | "augmented_assignment"
                    | "for_in_clause"
            ) {
                closed.insert(scope, false);
            }
            if node.kind() == "function_definition" && node.parent() != Some(root) {
                closed.insert(scope, false);
            }
            if node.kind() == "lambda" {
                closed.insert(scope, false);
                closed.insert(node.id(), false);
            }
            if node.kind() == "assignment" {
                let container = if scope == root.id() {
                    Some(root.id())
                } else {
                    bodies.get(&scope).copied()
                };
                let written = node.child_by_field_name("left");
                let simple = container.is_some_and(|container| direct_statement(*node, container))
                    && node.child_by_field_name("right").is_some_and(|r| {
                        !matches!(
                            r.kind(),
                            "assignment" | "augmented_assignment" | "pattern_list"
                        )
                    });
                let Some((written, text)) = written
                    .and_then(|p| name(p, source).map(|n| (p, n)))
                    .filter(|_| simple)
                else {
                    closed.insert(scope, false);
                    // Written tuple/pattern binders contribute collision evidence
                    // without fabricating declarations or lexical references.
                    if let Some(left) = written {
                        let mut cursor = left.walk();
                        'pattern: loop {
                            if !budget.step(cancel)? {
                                return Ok(None);
                            }
                            let part = cursor.node();
                            if let Some(text) = name(part, source) {
                                bindings.push(Binding {
                                    owner: scope,
                                    name: text,
                                    declaration: None,
                                    written: None,
                                    syntax: "starlark.pattern",
                                    ready: node.end_byte(),
                                });
                            }
                            // Member/index writes do not introduce every name in
                            // their receiver as a new local binding.
                            let pattern = matches!(
                                part.kind(),
                                "pattern_list"
                                    | "tuple_pattern"
                                    | "list_pattern"
                                    | "tuple"
                                    | "list"
                            );
                            if pattern && cursor.goto_first_child() {
                                continue;
                            }
                            loop {
                                if cursor.node() == left {
                                    break 'pattern;
                                }
                                if cursor.goto_next_sibling() {
                                    break;
                                }
                                if !cursor.goto_parent() {
                                    break 'pattern;
                                }
                            }
                        }
                    }
                    continue;
                };
                bindings.push(Binding {
                    owner: scope,
                    name: text,
                    declaration: Some(*node),
                    written: Some(written),
                    syntax: "starlark.variable",
                    ready: node.end_byte(),
                });
            }
            if is_load(*node, source) {
                if !direct_statement(*node, root.id()) {
                    closed.insert(scope, false);
                    continue;
                }
                let Some(arguments) = node.child_by_field_name("arguments") else {
                    closed.insert(root.id(), false);
                    continue;
                };
                let mut walk = arguments.walk();
                let mut arguments = arguments
                    .named_children(&mut walk)
                    .filter(|n| n.kind() != "comment");
                if !arguments.next().is_some_and(|n| n.kind() == "string") {
                    closed.insert(root.id(), false);
                    continue;
                }
                for argument in arguments {
                    if !budget.step(cancel)? {
                        return Ok(None);
                    }
                    let local = if argument.kind() == "keyword_argument" {
                        let value = argument.child_by_field_name("value");
                        value
                            .and_then(|v| literal_name(v, source))
                            .and_then(|_| argument.child_by_field_name("name"))
                            .and_then(|n| name(n, source))
                    } else {
                        literal_name(argument, source)
                    };
                    let Some(local) = local else {
                        closed.insert(root.id(), false);
                        continue;
                    };
                    bindings.push(Binding {
                        owner: root.id(),
                        name: local,
                        declaration: None,
                        written: None,
                        syntax: "starlark.load",
                        ready: node.end_byte(),
                    });
                }
            }
        }
        let mut by_name: HashMap<(usize, &str), Vec<usize>> = HashMap::new();
        for (index, binding) in bindings.iter().enumerate() {
            if !budget.step(cancel)? {
                return Ok(None);
            }
            by_name
                .entry((binding.owner, binding.name))
                .or_default()
                .push(index);
            if binding.name == "load" {
                closed.insert(root.id(), false);
            }
        }
        for binding in &bindings {
            if !budget.step(cancel)? {
                return Ok(None);
            }
            // A unique directly written function header remains source evidence
            // when unrelated valid constructs prevent a complete binding census.
            if (binding.syntax != "starlark.function"
                && !closed.get(&binding.owner).copied().unwrap_or(false))
                || by_name[&(binding.owner, binding.name)].len() != 1
            {
                continue;
            }
            let (Some(declaration), Some(written)) = (binding.declaration, binding.written) else {
                continue;
            };
            let header_end = declaration
                .child_by_field_name("body")
                .map_or(declaration.end_byte(), |body| body.start_byte());
            result.declarations.insert(
                declaration.id(),
                Written {
                    start: declaration.start_byte(),
                    syntax: binding.syntax,
                    header_end,
                },
            );
            result.definitions.insert(written.id());
        }
        for node in nodes.iter().filter(|n| n.kind() == "identifier") {
            if !budget.step(cancel)? {
                return Ok(None);
            }
            let Some(text) = name(*node, source) else {
                continue;
            };
            let Some(scope) = owner(*node, root, &mut budget, cancel)? else {
                return Ok(None);
            };
            let Some(read) = read_site(*node, root, source, &mut budget, cancel)? else {
                return Ok(None);
            };
            if !read
                || !closed.get(&scope).copied().unwrap_or(false)
                || result.definitions.contains(&node.id())
            {
                continue;
            }
            let selected = by_name
                .get(&(scope, text))
                .or_else(|| by_name.get(&(root.id(), text)));
            let Some(selected) = selected.filter(|items| items.len() == 1) else {
                continue;
            };
            let binding = &bindings[selected[0]];
            if binding.ready <= node.start_byte()
                && binding
                    .declaration
                    .is_some_and(|decl| result.declarations.contains_key(&decl.id()))
            {
                result.references.insert(
                    node.id(),
                    if binding.owner == root.id() {
                        "starlark.module"
                    } else {
                        "starlark.local"
                    },
                );
            }
        }
        result.contexts.extend(
            closed
                .into_iter()
                .filter_map(|(id, proved)| proved.then_some(id)),
        );
        Ok(Some(result))
    }

    pub(super) fn candidate(
        &self,
        node: Node<'_>,
        mut role: StructuralRole,
        source: &[u8],
        cancel: &Cancellation,
    ) -> Result<Option<QueryCandidate>, AdapterError> {
        cancel.check()?;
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
                StructuralRole::Root => "starlark.file",
                StructuralRole::Module if self.admitted => "starlark.file",
                StructuralRole::Signature if self.contexts.contains(&self.root) => {
                    "starlark.binding_context"
                }
                StructuralRole::Signature => "starlark.context_unavailable",
                StructuralRole::Expression if self.admitted => "starlark.file_contract",
                StructuralRole::Expression => "starlark.native_context_unavailable",
                _ => return Ok(None),
            }
        } else if !self.admitted {
            return Ok(None);
        } else if role == StructuralRole::Expression && node.kind() == "function_definition" {
            role = StructuralRole::Signature;
            if self.contexts.contains(&node.id()) {
                "starlark.lexical_context"
            } else {
                "starlark.context_unavailable"
            }
        } else if role == StructuralRole::Definition && self.definitions.contains(&node.id()) {
            "starlark.name"
        } else if let Some(written) = self.declarations.get(&node.id()) {
            match role {
                StructuralRole::Declaration => written.syntax,
                StructuralRole::Scope if written.syntax == "starlark.function" => written.syntax,
                StructuralRole::Signature if written.syntax == "starlark.function" => {
                    start = written.start;
                    end = written.header_end;
                    "starlark.header"
                }
                _ => return Ok(None),
            }
        } else if node.kind() == "identifier"
            && matches!(role, StructuralRole::Scope | StructuralRole::Reference)
        {
            if self.definitions.contains(&node.id()) {
                return Ok(None);
            }
            if let Some(syntax) = self.references.get(&node.id()) {
                role = StructuralRole::Reference;
                *syntax
            } else {
                role = StructuralRole::Expression;
                required = false;
                "starlark.unresolved_name"
            }
        } else if role == StructuralRole::Expression && node.kind() == "call" {
            required = false;
            if is_load(node, source) {
                "starlark.load_unresolved"
            } else {
                "starlark.call_unresolved"
            }
        } else if role == StructuralRole::Comment {
            required = false;
            "starlark.comment"
        } else if role == StructuralRole::StringLiteral {
            required = false;
            "starlark.string"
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
mod tests {
    use super::*;
    use crate::{GrammarFamily, registry::language_for};

    fn tree(source: &[u8]) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::Starlark))
            .unwrap();
        parser.parse(source, None).unwrap()
    }

    #[test]
    fn complete_native_census_certifies_module_and_local_targets_separately() {
        let source = b"VALUE = 1\ndef choose(arg):\n    local = arg\n    return local + VALUE\n";
        let tree = tree(source);
        let context = Context::new(tree.root_node(), source, true, 16_384, &Cancellation::new())
            .unwrap()
            .unwrap();
        assert!(context.admitted);
        assert_eq!(context.definitions.len(), 4);
        assert_eq!(
            context
                .references
                .values()
                .filter(|s| **s == "starlark.local")
                .count(),
            2
        );
        assert_eq!(
            context
                .references
                .values()
                .filter(|s| **s == "starlark.module")
                .count(),
            1
        );
    }

    #[test]
    fn clean_python_derived_while_tree_cannot_donate_starlark_definitions() {
        let source = b"VALUE = 1\nwhile True:\n    pass\n";
        let tree = tree(source);
        assert!(
            !tree.root_node().has_error(),
            "the overacceptance fixture must be native-clean"
        );
        let context = Context::new(tree.root_node(), source, true, 16_384, &Cancellation::new())
            .unwrap()
            .unwrap();
        assert!(!context.admitted);
        assert!(context.definitions.is_empty());
        assert!(context.references.is_empty());
    }

    #[test]
    fn work_exhaustion_never_returns_a_partial_binding_certificate() {
        let source = b"VALUE = 1\nresult = VALUE\n";
        let tree = tree(source);
        assert!(
            Context::new(tree.root_node(), source, true, 0, &Cancellation::new())
                .unwrap()
                .is_none()
        );
    }

    fn point(source: &[u8], at: usize) -> tree_sitter::Point {
        let prefix = &source[..at];
        tree_sitter::Point {
            row: prefix.iter().filter(|c| **c == b'\n').count(),
            column: prefix
                .iter()
                .rposition(|c| *c == b'\n')
                .map_or(at, |p| at - p - 1),
        }
    }

    fn included_tree(source: &[u8], parts: &[(usize, usize)]) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::Starlark))
            .unwrap();
        let ranges: Vec<_> = parts
            .iter()
            .map(|(start, end)| tree_sitter::Range {
                start_byte: *start,
                end_byte: *end,
                start_point: point(source, *start),
                end_point: point(source, *end),
            })
            .collect();
        parser.set_included_ranges(&ranges).unwrap();
        parser.parse(source, None).unwrap()
    }

    #[test]
    fn disjoint_native_ranges_cannot_hide_a_competing_module_assignment() {
        let source = b"VALUE = 1\nVALUE = 2\nuse(value = VALUE)\n";
        let final_line = source.windows(4).position(|p| p == b"use(").unwrap();
        let tree = included_tree(source, &[(0, 10), (final_line, source.len())]);
        assert!(!tree.root_node().has_error());
        assert_eq!(tree.root_node().start_byte(), 0);
        assert_eq!(tree.root_node().end_byte(), source.len());
        let complete = matches!(tree.included_ranges().as_slice(), [range]
            if range.start_byte == 0 && range.end_byte >= source.len());
        assert!(!complete);
        let context = Context::new(
            tree.root_node(),
            source,
            complete,
            16_384,
            &Cancellation::new(),
        )
        .unwrap()
        .unwrap();
        assert!(!context.admitted);
        assert!(context.definitions.is_empty());
        assert!(context.references.is_empty());
    }

    #[test]
    fn an_initial_bom_does_not_authenticate_an_explicitly_cropped_native_range() {
        let source = b"\xef\xbb\xbfVALUE = 1\nuse(value = VALUE)\n";
        let tree = included_tree(source, &[(3, source.len())]);
        assert_eq!(tree.root_node().start_byte(), 3);
        let context = Context::new(
            tree.root_node(),
            source,
            false,
            16_384,
            &Cancellation::new(),
        )
        .unwrap()
        .unwrap();
        assert!(!context.admitted);
        assert!(context.definitions.is_empty());
    }

    #[test]
    fn an_arbitrary_three_byte_prefix_never_uses_the_bom_exception() {
        let source = b"xx\nVALUE = 1\n";
        let tree = included_tree(source, &[(3, source.len())]);
        assert!(!tree.root_node().has_error());
        assert_eq!(tree.root_node().start_byte(), 3);
        let context = Context::new(tree.root_node(), source, true, 16_384, &Cancellation::new())
            .unwrap()
            .unwrap();
        assert!(!context.admitted);
        assert!(context.definitions.is_empty());
    }

    #[test]
    fn full_bom_source_keeps_the_complete_physical_module_interval() {
        let source = b"\xef\xbb\xbfVALUE = 1\nuse(value = VALUE)\n";
        let tree = tree(source);
        let context = Context::new(tree.root_node(), source, true, 16_384, &Cancellation::new())
            .unwrap()
            .unwrap();
        assert!(context.admitted);
        let module = context
            .candidate(
                tree.root_node(),
                StructuralRole::Module,
                source,
                &Cancellation::new(),
            )
            .unwrap()
            .unwrap();
        assert_eq!((module.start, module.end), (0, source.len()));
        assert_eq!(context.definitions.len(), 1);
        assert_eq!(context.references.len(), 1);
    }

    #[test]
    fn native_clean_display_splats_never_donate_starlark_binding_authority() {
        for (kind, source) in [
            ("list_splat", &b"VALUES = [1]\nCOPY = [*VALUES]\n"[..]),
            (
                "dictionary_splat",
                &b"VALUES = {\"item\": 1}\nCOPY = {**VALUES}\n"[..],
            ),
        ] {
            let native = tree(source);
            assert!(
                !native.root_node().has_error(),
                "{kind} must be native-clean"
            );
            let native_shape = format!("({kind} ");
            assert_eq!(
                native
                    .root_node()
                    .to_sexp()
                    .matches(native_shape.as_str())
                    .count(),
                1,
                "the vendor must actually parse the display unpacking as {kind}"
            );
            let context = Context::new(
                native.root_node(),
                source,
                true,
                16_384,
                &Cancellation::new(),
            )
            .unwrap()
            .unwrap();
            assert!(
                !context.admitted,
                "Python display unpacking is not Starlark: {kind}"
            );
            assert!(context.declarations.is_empty());
            assert!(context.definitions.is_empty());
            assert!(context.references.is_empty());
            assert!(context.contexts.is_empty());
        }
    }

    #[test]
    fn native_clean_call_splats_keep_their_argument_value_reference_certificates() {
        let source = b"ARGS = [1]\nKWARGS = {\"flag\": True}\ninvoke(*ARGS, **KWARGS)\n";
        let native = tree(source);
        assert!(!native.root_node().has_error());
        let sexp = native.root_node().to_sexp();
        assert_eq!(sexp.matches("(list_splat ").count(), 1);
        assert_eq!(sexp.matches("(dictionary_splat ").count(), 1);
        let context = Context::new(
            native.root_node(),
            source,
            true,
            16_384,
            &Cancellation::new(),
        )
        .unwrap()
        .unwrap();
        assert!(context.admitted);
        assert_eq!(context.declarations.len(), 2);
        assert_eq!(context.definitions.len(), 2);
        assert_eq!(context.references.len(), 2);
        assert!(
            context
                .references
                .values()
                .all(|scope| *scope == "starlark.module")
        );
    }

    #[test]
    fn native_clean_lambda_and_tuple_patterns_keep_only_independent_function_headers() {
        for (source, expected) in [
            (b"def written():\n    pass\nfirst, second = provider()\ncallback = lambda value: value\n".as_slice(), true),
            (b"def written():\n    pass\n(first, (written, last)) = provider()\n".as_slice(), false),
        ] {
            let tree = tree(source);
            assert!(!tree.root_node().has_error(), "the collision control must be native-clean");
            let context = Context::new(tree.root_node(), source, true, 16_384, &Cancellation::new()).unwrap().unwrap();
            assert!(context.admitted);
            assert!(!context.contexts.contains(&tree.root_node().id()));
            let function = tree.root_node().named_child(0).unwrap();
            assert_eq!(function.kind(), "function_definition");
            assert_eq!(context.candidate(function, StructuralRole::Declaration, source, &Cancellation::new()).unwrap().is_some(), expected);
            assert!(context.references.is_empty());
        }
    }

    #[test]
    fn python_only_patterns_cannot_donate_an_independent_starlark_header() {
        for suffix in [
            "first, *rest = values\n",
            "first = second = 1\n",
            "def other(value, /):\n    pass\n",
            "for item in values:\n    pass\nelse:\n    pass\n",
        ] {
            let source = format!("def written():\n    pass\n{suffix}");
            let tree = tree(source.as_bytes());
            assert!(
                !tree.root_node().has_error(),
                "negative must prove inherited Python overacceptance: {suffix}"
            );
            let context = Context::new(
                tree.root_node(),
                source.as_bytes(),
                true,
                16_384,
                &Cancellation::new(),
            )
            .unwrap()
            .unwrap();
            assert!(!context.admitted, "{suffix}");
            assert!(
                context.declarations.is_empty()
                    && context.definitions.is_empty()
                    && context.references.is_empty()
            );
        }
        let source =
            b"def written(*args, **kwargs):\n    pass\ncallback = lambda *args, **kwargs: args\n";
        let tree = tree(source);
        assert!(!tree.root_node().has_error());
        let context = Context::new(tree.root_node(), source, true, 16_384, &Cancellation::new())
            .unwrap()
            .unwrap();
        assert!(
            context.admitted,
            "ordinary variadic formals remain valid Starlark syntax"
        );
        assert!(
            context
                .candidate(
                    tree.root_node().named_child(0).unwrap(),
                    StructuralRole::Declaration,
                    source,
                    &Cancellation::new()
                )
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn native_clean_python_numeric_forms_withhold_all_starlark_authority() {
        for literal in [
            "1j", "1J", "0L", "0l", "0x1L", "0o7l", "0b1L", "1_1", "1_", "0xDE_AD", "0O1_1",
            "0b101", "0B001", "00", "0755", "1.5j", "1e2J", "1_1.3_1", "1e+3_4",
        ] {
            let source = format!(
                "CONST = {literal}\ndef choose(value):\n    local = value\n    return local\nUSE = CONST\n"
            );
            let native = tree(source.as_bytes());
            assert!(
                !native.root_node().has_error(),
                "negative must prove native overacceptance: {literal}"
            );
            let context = Context::new(
                native.root_node(),
                source.as_bytes(),
                true,
                16_384,
                &Cancellation::new(),
            )
            .unwrap()
            .unwrap();
            assert!(
                !context.admitted,
                "Inherited numeric form must withhold Starlark authority: {literal}"
            );
            assert!(
                context.declarations.is_empty()
                    && context.definitions.is_empty()
                    && context.references.is_empty()
                    && context.contexts.is_empty()
            );
            assert!(
                context
                    .candidate(
                        native.root_node(),
                        StructuralRole::Module,
                        source.as_bytes(),
                        &Cancellation::new()
                    )
                    .unwrap()
                    .is_none()
            );
            let gap = context
                .candidate(
                    native.root_node(),
                    StructuralRole::Expression,
                    source.as_bytes(),
                    &Cancellation::new(),
                )
                .unwrap()
                .unwrap();
            assert_eq!(gap.syntax, "starlark.native_context_unavailable");
        }
    }

    #[test]
    fn valid_numeric_tokens_keep_written_bindings_and_exact_reference_certificates() {
        for literal in [
            "0", "123", "0xBEEF", "0XAF", "0x1e", "0o755", "0O700", "0.0", ".5", "1.", "1e3",
            "1.25E-2", "1.e-3", ".5e+2", "00.5", "01e2", "-42", "+2.5",
        ] {
            let source = format!(
                "CONST = {literal}\ndef choose(value):\n    local = value\n    return local\nUSE = CONST\n"
            );
            let native = tree(source.as_bytes());
            assert!(
                !native.root_node().has_error(),
                "valid numeric witness: {literal}"
            );
            let context = Context::new(
                native.root_node(),
                source.as_bytes(),
                true,
                16_384,
                &Cancellation::new(),
            )
            .unwrap()
            .unwrap();
            assert!(
                context.admitted,
                "valid numeric syntax stays admitted: {literal}"
            );
            assert_eq!(context.declarations.len(), 5, "{literal}");
            assert_eq!(context.definitions.len(), 5, "{literal}");
            assert_eq!(context.references.len(), 3, "{literal}");
            assert_eq!(
                context
                    .references
                    .values()
                    .filter(|scope| **scope == "starlark.module")
                    .count(),
                1
            );
            assert_eq!(
                context
                    .references
                    .values()
                    .filter(|scope| **scope == "starlark.local")
                    .count(),
                2
            );
            assert!(context.contexts.contains(&native.root_node().id()));
        }
    }

    #[test]
    fn numeric_lexical_boundaries_require_complete_spec_tokens() {
        for (kind, text) in [
            ("integer", ""),
            ("integer", "0x"),
            ("integer", "0o8"),
            ("integer", "+1"),
            ("integer", "1 "),
            ("integer", "00"),
            ("integer", "0b1"),
            ("float", "1"),
            ("float", "."),
            ("float", ".e1"),
            ("float", "1e"),
            ("float", "1e+"),
            ("float", "1.2.3"),
            ("float", "1e2x"),
            ("identifier", "1"),
        ] {
            assert!(
                !valid_numeric_literal(kind, text.as_bytes()),
                "{kind} {text}"
            );
        }
        for text in ["0.0", "00.5", "01e2", "1.e-3", ".5e+2"] {
            assert!(valid_numeric_literal("float", text.as_bytes()), "{text}");
        }
        assert!(valid_numeric_literal("integer", b"0xBEEF"));
        assert!(valid_numeric_literal("integer", b"0O700"));
    }
}
