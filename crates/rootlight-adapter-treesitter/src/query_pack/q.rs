//! Q captures distinguish named lambdas, explicit formals and source-owned reads.
//! One bounded file census keeps later writes authoritative without rescanning a
//! callable for each use; nested lambdas have their own non-lexical name scope.

use std::{collections::HashMap, ops::Range};

use rootlight_adapter_sdk::{AdapterError, SinkError};
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::{HARD_MAX_QUERY_CAPTURES, QueryCandidate, StructuralRole, query_failure};

struct Declaration {
    range: Range<usize>,
    name: Range<usize>,
    header: Range<usize>,
    syntax: &'static str,
}

struct BindingContext {
    range: Range<usize>,
    formals: bool,
    proved: bool,
}

struct Callable<'tree> {
    assignment: Node<'tree>,
    name: Node<'tree>,
    lambda: Node<'tree>,
    parameters: Option<Node<'tree>>,
    body: Option<Node<'tree>>,
    header_end: usize,
}

struct FormalSet<'tree, 'source> {
    ordered: Vec<Node<'tree>>,
    names: HashMap<&'source str, ()>,
}

type FormalReadSites = Vec<(usize, Range<usize>)>;

pub(super) struct CaptureCache<'source> {
    source: &'source [u8],
    complete: bool,
    initialized: bool,
    root: Option<usize>,
    valid: bool,
    remaining: usize,
    exhausted: bool,
    declarations: HashMap<usize, Declaration>,
    definition_names: HashMap<usize, Range<usize>>,
    contexts: HashMap<usize, BindingContext>,
    reads: HashMap<usize, Range<usize>>,
}

impl<'source> CaptureCache<'source> {
    /// Creates one source cache with a total hard-capped native-work budget.
    pub(super) fn new(source: &'source [u8], maximum: usize, complete: bool) -> Self {
        Self {
            source,
            complete,
            initialized: false,
            root: None,
            valid: false,
            remaining: maximum
                .min(HARD_MAX_QUERY_CAPTURES)
                .saturating_mul(32)
                .min(HARD_MAX_QUERY_CAPTURES),
            exhausted: false,
            declarations: HashMap::new(),
            definition_names: HashMap::new(),
            contexts: HashMap::new(),
            reads: HashMap::new(),
        }
    }

    /// Reports native work exhaustion, which invalidates all cached authority.
    pub(super) const fn exhausted(&self) -> bool {
        self.exhausted
    }

    fn step(&mut self, cancel: &Cancellation) -> Result<bool, AdapterError> {
        cancel.check()?;
        let Some(remaining) = self.remaining.checked_sub(1) else {
            self.exhausted = true;
            self.clear_authority();
            return Ok(false);
        };
        self.remaining = remaining;
        Ok(true)
    }

    fn clear_authority(&mut self) {
        self.valid = false;
        self.declarations.clear();
        self.definition_names.clear();
        self.contexts.clear();
        self.reads.clear();
    }

    fn clean(&self, node: Node<'_>) -> bool {
        !node.has_error()
            && !node.is_error()
            && !node.is_missing()
            && self.source.get(node.byte_range()).is_some()
    }

    fn frame<'tree>(
        &mut self,
        mut node: Node<'tree>,
        cancel: &Cancellation,
    ) -> Result<Option<(Node<'tree>, usize)>, AdapterError> {
        let mut depth = 0usize;
        loop {
            if !self.step(cancel)? || self.source.get(node.byte_range()).is_none() {
                return Ok(None);
            }
            let Some(parent) = node.parent() else {
                return Ok(Some((node, depth)));
            };
            depth = depth
                .checked_add(1)
                .ok_or_else(|| query_failure("q-native-depth"))?;
            node = parent;
        }
    }

    fn field<'tree>(
        &mut self,
        node: Node<'tree>,
        field: &str,
        cancel: &Cancellation,
    ) -> Result<Option<Node<'tree>>, AdapterError> {
        let mut selected = None;
        let mut cursor = node.walk();
        for (index, child) in node.children(&mut cursor).enumerate() {
            if !self.step(cancel)? {
                return Ok(None);
            }
            let index = u32::try_from(index).map_err(|_| query_failure("q-native-child-index"))?;
            if node.field_name_for_child(index) == Some(field) {
                if selected.is_some() {
                    return Ok(None);
                }
                selected = Some(child);
            }
        }
        Ok(selected)
    }

    fn name(
        &mut self,
        node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<&'source str>, AdapterError> {
        if node.kind() != "variable" || !self.clean(node) {
            return Ok(None);
        }
        let Some(element) = self.field(node, "element", cancel)? else {
            return Ok(None);
        };
        if element.kind() != "identifier" || element.byte_range() != node.byte_range() {
            return Ok(None);
        }
        let mut cursor = node.walk();
        let mut count = 0usize;
        for child in node.named_children(&mut cursor) {
            if !self.step(cancel)? {
                return Ok(None);
            }
            if !child.is_extra() {
                if child != element || count != 0 {
                    return Ok(None);
                }
                count = 1;
            }
        }
        if count != 1 {
            return Ok(None);
        }
        let Some(raw) = self.source.get(node.byte_range()) else {
            return Ok(None);
        };
        for _ in raw.chunks(64) {
            if !self.step(cancel)? {
                return Ok(None);
            }
        }
        let Ok(text) = std::str::from_utf8(raw) else {
            return Ok(None);
        };
        Ok(
            rootlight_adapter_sdk::structural_captured_name_for_language("q", text, text.len())
                .filter(|name| name.as_ref() == text)
                .map(|_| text),
        )
    }

    fn callable<'tree>(
        &mut self,
        assignment: Node<'tree>,
        cancel: &Cancellation,
    ) -> Result<Option<Callable<'tree>>, AdapterError> {
        if assignment.kind() != "func_app" || !self.clean(assignment) {
            return Ok(None);
        }
        let Some(line) = assignment
            .parent()
            .filter(|parent| parent.kind() == "progn")
        else {
            return Ok(None);
        };
        if !line.parent().is_some_and(|parent| {
            parent.kind() == "program"
                && parent.parent().is_none()
                && Some(parent.id()) == self.root
        }) {
            return Ok(None);
        }
        let Some(operator) = self.field(assignment, "function", cancel)? else {
            return Ok(None);
        };
        let Some(name) = self.field(assignment, "parameter1", cancel)? else {
            return Ok(None);
        };
        let Some(lambda) = self.field(assignment, "parameter2", cancel)? else {
            return Ok(None);
        };
        if operator.kind() != "assignment_func"
            || self.source.get(operator.byte_range()) != Some(b":".as_slice())
            || self.name(name, cancel)?.is_none()
            || lambda.kind() != "func_definition"
            || !self.clean(lambda)
            || self.field(assignment, "parameters", cancel)?.is_some()
        {
            return Ok(None);
        }
        let mut cursor = assignment.walk();
        let mut count = 0usize;
        for child in assignment.named_children(&mut cursor) {
            if !self.step(cancel)? {
                return Ok(None);
            }
            if !child.is_extra() {
                if child != operator && child != name && child != lambda {
                    return Ok(None);
                }
                count = count
                    .checked_add(1)
                    .ok_or_else(|| query_failure("q-assignment-child-count"))?;
            }
        }
        if count != 3 {
            return Ok(None);
        }
        let parameters = self.field(lambda, "parameters", cancel)?;
        let body = self.field(lambda, "body", cancel)?;
        let mut cursor = lambda.walk();
        let mut state = 0u8;
        let mut opening_end = None;
        for child in lambda.children(&mut cursor) {
            if !self.step(cancel)? {
                return Ok(None);
            }
            if child.is_extra() {
                continue;
            }
            match state {
                0 if self.source.get(child.byte_range()) == Some(b"{".as_slice()) => {
                    opening_end = Some(child.end_byte());
                    state = 1;
                }
                1 if Some(child) == parameters && child.kind() == "parameter_pass" => state = 2,
                1 | 2 if Some(child) == body && child.kind() == "func_body" => state = 3,
                1..=3 if self.source.get(child.byte_range()) == Some(b"}".as_slice()) => {
                    state = 4;
                }
                _ => return Ok(None),
            }
        }
        if state != 4 {
            return Ok(None);
        }
        let Some(opening_end) = opening_end else {
            return Ok(None);
        };
        Ok(Some(Callable {
            assignment,
            name,
            lambda,
            parameters,
            body,
            // Trivia before the first body expression must not enter identity.
            header_end: parameters.map_or(opening_end, |header| header.end_byte()),
        }))
    }

    fn formals<'tree>(
        &mut self,
        callable: &Callable<'tree>,
        cancel: &Cancellation,
    ) -> Result<Option<FormalSet<'tree, 'source>>, AdapterError> {
        let Some(header) = callable.parameters else {
            return Ok(None);
        };
        if header.kind() != "parameter_pass"
            || header.parent() != Some(callable.lambda)
            || !self.clean(header)
        {
            return Ok(None);
        }
        let mut formals = Vec::new();
        let mut seen = HashMap::new();
        let mut cursor = header.walk();
        let mut state = 0u8;
        for child in header.children(&mut cursor) {
            if !self.step(cancel)? {
                return Ok(None);
            }
            if child.is_extra() {
                continue;
            }
            match state {
                0 if self.source.get(child.byte_range()) == Some(b"[".as_slice()) => state = 1,
                1 | 2 if self.source.get(child.byte_range()) == Some(b"]".as_slice()) => {
                    state = 4;
                }
                1 | 3 => {
                    let Some(name) = self.name(child, cancel)? else {
                        return Ok(None);
                    };
                    if seen.contains_key(name) {
                        return Ok(None);
                    }
                    seen.try_reserve(1)
                        .map_err(|_| SinkError::AllocationFailed)?;
                    seen.insert(name, ());
                    formals
                        .try_reserve(1)
                        .map_err(|_| SinkError::AllocationFailed)?;
                    formals.push(child);
                    state = 2;
                }
                2 if child.kind() == "semicolon"
                    && self.source.get(child.byte_range()) == Some(b";".as_slice()) =>
                {
                    state = 3;
                }
                _ => return Ok(None),
            }
        }
        Ok((state == 4).then_some(FormalSet {
            ordered: formals,
            names: seen,
        }))
    }

    fn disjoint_write(
        &mut self,
        target: Node<'_>,
        formals: &FormalSet<'_, '_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        if let Some(name) = self.name(target, cancel)? {
            return Ok(!formals.names.contains_key(name));
        }
        if target.kind() != "func_app" || self.field(target, "parameters", cancel)?.is_none() {
            return Ok(false);
        }
        let Some(base) = self.field(target, "function", cancel)? else {
            return Ok(false);
        };
        let Some(name) = self.name(base, cancel)? else {
            return Ok(false);
        };
        Ok(!formals.names.contains_key(name))
    }

    fn binding_barrier(
        &mut self,
        node: Node<'_>,
        formals: &FormalSet<'_, '_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        if matches!(node.kind(), "dsl" | "system_command" | "invalid_atom") {
            return Ok(true);
        }
        if node.kind() != "func_app" {
            return Ok(false);
        }
        let Some(function) = self.field(node, "function", cancel)? else {
            return Ok(true);
        };
        if self
            .name(function, cancel)?
            .is_some_and(|name| matches!(name, "value" | "eval" | "set"))
        {
            return Ok(true);
        }
        if function.kind() != "assignment_func" {
            return Ok(false);
        }
        let Some(target) = self.field(node, "parameter1", cancel)? else {
            return Ok(true);
        };
        if self.field(node, "parameter2", cancel)?.is_none()
            || self.field(node, "parameters", cancel)?.is_some()
        {
            return Ok(true);
        }
        Ok(!self.disjoint_write(target, formals, cancel)?)
    }

    fn read_position(
        &mut self,
        mut node: Node<'_>,
        callable: &Callable<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        while let Some(parent) = node.parent() {
            if !self.step(cancel)? {
                return Ok(false);
            }
            if parent == callable.lambda {
                return Ok(Some(node) == callable.body);
            }
            match parent.kind() {
                "func_body" | "progn" | "parenthesis_exp" | "list_definition" => {}
                "parameter_pass" => {
                    let Some(owner) = parent.parent().filter(|owner| owner.kind() == "func_app")
                    else {
                        return Ok(false);
                    };
                    if self.field(owner, "parameters", cancel)? != Some(parent) {
                        return Ok(false);
                    }
                }
                "func_app" => {
                    let function = self.field(parent, "function", cancel)?;
                    let first = self.field(parent, "parameter1", cancel)?;
                    let second = self.field(parent, "parameter2", cancel)?;
                    let parameters = self.field(parent, "parameters", cancel)?;
                    if function == Some(node)
                        || (first != Some(node) && second != Some(node) && parameters != Some(node))
                        || (first == Some(node)
                            && function
                                .is_some_and(|operator| operator.kind() == "assignment_func"))
                    {
                        return Ok(false);
                    }
                }
                // SQL column syntax, projections and nested lambdas need
                // different binding rules; a matching spelling is insufficient.
                _ => return Ok(false),
            }
            node = parent;
        }
        Ok(false)
    }

    fn prove_reads(
        &mut self,
        callable: &Callable<'_>,
        formals: &FormalSet<'_, '_>,
        cancel: &Cancellation,
    ) -> Result<Option<FormalReadSites>, AdapterError> {
        let Some(body) = callable.body else {
            return Ok(Some(Vec::new()));
        };
        if body.kind() != "func_body" || !self.clean(body) {
            return Ok(None);
        }
        let mut reads = Vec::new();
        let mut cursor = body.walk();
        loop {
            if !self.step(cancel)? {
                return Ok(None);
            }
            let node = cursor.node();
            let nested = matches!(
                node.kind(),
                "func_definition" | "comment" | "comment_block" | "string" | "char" | "symbol"
            );
            if !nested {
                if self.binding_barrier(node, formals, cancel)? {
                    return Ok(None);
                }
                if node.kind() == "variable"
                    && let Some(name) = self.name(node, cancel)?
                    && formals.names.contains_key(name)
                    && self.read_position(node, callable, cancel)?
                {
                    reads
                        .try_reserve(1)
                        .map_err(|_| SinkError::AllocationFailed)?;
                    reads.push((node.id(), node.byte_range()));
                }
            }
            if !nested && cursor.goto_first_child() {
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    return Ok(Some(reads));
                }
            }
        }
    }

    fn remember(
        &mut self,
        callable: Callable<'_>,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        let formals = self.formals(&callable, cancel)?;
        let reads = if let Some(formals) = &formals {
            self.prove_reads(&callable, formals, cancel)?
        } else {
            None
        };
        if self.exhausted {
            return Ok(());
        }
        self.declarations
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        self.declarations.insert(
            callable.assignment.id(),
            Declaration {
                range: callable.assignment.byte_range(),
                name: callable.name.byte_range(),
                header: callable.assignment.start_byte()..callable.header_end,
                syntax: "q.function",
            },
        );
        self.definition_names
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        self.definition_names
            .insert(callable.name.id(), callable.name.byte_range());
        if let Some(formals) = &formals {
            for formal in &formals.ordered {
                if !self.step(cancel)? {
                    return Ok(());
                }
                self.declarations
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                self.declarations.insert(
                    formal.id(),
                    Declaration {
                        range: formal.byte_range(),
                        name: formal.byte_range(),
                        header: formal.byte_range(),
                        syntax: "q.parameter",
                    },
                );
                self.definition_names
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                self.definition_names
                    .insert(formal.id(), formal.byte_range());
            }
        }
        self.contexts
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        self.contexts.insert(
            callable.lambda.id(),
            BindingContext {
                range: callable.assignment.byte_range(),
                formals: formals.is_some(),
                proved: reads.is_some(),
            },
        );
        if let Some(reads) = reads {
            for (id, range) in reads {
                if !self.step(cancel)? {
                    return Ok(());
                }
                self.reads
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                self.reads.insert(id, range);
            }
        }
        Ok(())
    }

    fn initialize(&mut self, root: Node<'_>, cancel: &Cancellation) -> Result<(), AdapterError> {
        if self.initialized {
            return Ok(());
        }
        self.initialized = true;
        self.root = Some(root.id());
        // The lexer skips an initial BOM while the physical source retains it.
        if !self.complete
            || root.kind() != "program"
            || root.parent().is_some()
            || !(root.start_byte() == 0
                || (root.start_byte() == 3 && self.source.starts_with(b"\xef\xbb\xbf")))
            || root.end_byte() != self.source.len()
            || !self.clean(root)
        {
            return Ok(());
        }
        let mut cursor = root.walk();
        loop {
            if !self.step(cancel)? {
                break;
            }
            let node = cursor.node();
            let callable = self.callable(node, cancel)?;
            let skip = callable.is_some();
            if let Some(callable) = callable {
                self.remember(callable, cancel)?;
            }
            if !skip && cursor.goto_first_child() {
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    self.valid = !self.exhausted;
                    break;
                }
            }
            if self.valid || self.exhausted {
                break;
            }
        }
        if self.exhausted {
            self.clear_authority();
        }
        Ok(())
    }
}

/// Maps one capture from the cache's immutable source slice and native tree.
///
/// Foreign slices/trees and unproved contexts return `None`. Cancellation and
/// allocation failures propagate; exhausting work clears every cached proof.
pub(super) fn candidate(
    node: Node<'_>,
    mut role: StructuralRole,
    source: &[u8],
    cancel: &Cancellation,
    cache: &mut CaptureCache<'_>,
) -> Result<Option<QueryCandidate>, AdapterError> {
    cancel.check()?;
    if source.len() != cache.source.len() || source.as_ptr() != cache.source.as_ptr() {
        return Ok(None);
    }
    let Some((root, native_depth)) = cache.frame(node, cancel)? else {
        return Ok(None);
    };
    if cache.root.is_some_and(|id| id != root.id()) {
        return Ok(None);
    }
    cache.initialize(root, cancel)?;
    if !cache.step(cancel)? || cache.exhausted {
        return Ok(None);
    }
    let mut range = node.byte_range();
    let mut required = true;
    let syntax = if node == root && matches!(root.kind(), "program" | "ERROR") {
        range = 0..source.len();
        match role {
            StructuralRole::Root => "q.file",
            StructuralRole::Module if cache.valid => "q.file",
            StructuralRole::Signature if cache.valid => "q.file_contract",
            StructuralRole::Signature => "q.invalid_file",
            _ => return Ok(None),
        }
    } else if !cache.valid || !cache.clean(node) {
        return Ok(None);
    } else if let Some(declaration) = cache.declarations.get(&node.id())
        && matches!(
            role,
            StructuralRole::Declaration
                | StructuralRole::Definition
                | StructuralRole::Signature
                | StructuralRole::Scope
        )
    {
        match role {
            StructuralRole::Definition => {
                range = declaration.name.clone();
                "q.name"
            }
            StructuralRole::Signature => {
                range = declaration.header.clone();
                "q.header"
            }
            StructuralRole::Scope if declaration.syntax != "q.function" => return Ok(None),
            _ => {
                range = declaration.range.clone();
                declaration.syntax
            }
        }
    } else if node.kind() == "func_definition" && role == StructuralRole::Signature {
        if let Some(context) = cache.contexts.get(&node.id()) {
            range = context.range.clone();
            if context.proved {
                "q.formal_binding_context"
            } else {
                "q.formal_binding_unavailable"
            }
        } else {
            "q.anonymous_callable"
        }
    } else if node.kind() == "parameter_pass" && role == StructuralRole::Signature {
        if let Some(owner) = node
            .parent()
            .filter(|owner| owner.kind() == "func_definition")
        {
            if cache
                .contexts
                .get(&owner.id())
                .is_some_and(|context| context.formals)
            {
                return Ok(None);
            }
            "q.unmodeled_formals"
        } else {
            "q.application_arguments"
        }
    } else if node.kind() == "variable"
        && matches!(role, StructuralRole::Reference | StructuralRole::Signature)
    {
        if cache.reads.get(&node.id()) == Some(&node.byte_range()) {
            role = StructuralRole::Reference;
            "q.formal"
        } else if cache.definition_names.get(&node.id()) == Some(&node.byte_range())
            || role == StructuralRole::Signature
        {
            return Ok(None);
        } else {
            role = StructuralRole::Expression;
            required = false;
            "q.unmodeled_name"
        }
    } else if role == StructuralRole::Expression {
        required = false;
        match node.kind() {
            "sql_expression" => "q.sql_semantics",
            "system_command" | "dsl" => "q.system_command",
            "invalid_atom" => "q.invalid_atom",
            _ => "q.body_semantics",
        }
    } else if role == StructuralRole::Comment && matches!(node.kind(), "comment" | "comment_block")
    {
        required = false;
        "q.comment"
    } else if role == StructuralRole::StringLiteral && matches!(node.kind(), "string" | "char") {
        required = false;
        "q.string"
    } else {
        return Ok(None);
    };
    Ok(Some(QueryCandidate {
        start: range.start,
        end: range.end,
        role,
        syntax,
        required,
        native_depth,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_cancel::CancellationReason;
    use tree_sitter::StreamingIterator;

    const ORIGINAL: &[u8] = include_bytes!(
        "../../../../third_party/tree-sitter-q-0.2.12/tests/fixtures/torq/symcount.q"
    );

    fn parsed(source: &[u8]) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_q::LANGUAGE.into())
            .unwrap();
        parser.parse(source, None).unwrap()
    }

    fn clean_tree(source: &[u8]) -> tree_sitter::Tree {
        let tree = parsed(source);
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        tree
    }

    fn nodes<'tree>(root: Node<'tree>, kind: &str) -> Vec<Node<'tree>> {
        let mut pending = vec![root];
        let mut result = Vec::new();
        while let Some(node) = pending.pop() {
            if node.kind() == kind {
                result.push(node);
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        result.sort_by_key(Node::start_byte);
        result
    }

    fn at<'tree>(root: Node<'tree>, kind: &str, start: usize) -> Node<'tree> {
        nodes(root, kind)
            .into_iter()
            .find(|node| node.start_byte() == start)
            .unwrap_or_else(|| panic!("missing {kind}@{start}: {}", root.to_sexp()))
    }

    fn capture(
        source: &[u8],
        node: Node<'_>,
        role: StructuralRole,
        cache: &mut CaptureCache<'_>,
    ) -> Option<QueryCandidate> {
        candidate(node, role, source, &Cancellation::new(), cache).unwrap()
    }

    #[test]
    fn q_query_uses_native_fields_and_pairs_reference_identity_captures() {
        let language = tree_sitter_q::LANGUAGE.into();
        let query =
            tree_sitter::Query::new(&language, include_str!("../../queries/q.scm")).unwrap();
        for capture in [
            "root",
            "module",
            "declaration",
            "definition",
            "signature",
            "reference",
        ] {
            assert!(query.capture_names().contains(&capture));
        }
        let tree = clean_tree(ORIGINAL);
        let mut cursor = tree_sitter::QueryCursor::new();
        let mut captures = cursor.captures(&query, tree.root_node(), ORIGINAL);
        let mut cache = CaptureCache::new(ORIGINAL, 16_384, true);
        let mut definitions = Vec::new();
        let mut reads = Vec::new();
        let mut headers = Vec::new();
        while let Some((matched, index)) = captures.next() {
            let captured = matched.captures[*index];
            let name = query.capture_names()[usize::try_from(captured.index).unwrap()];
            let role = StructuralRole::from_capture_name(name).unwrap();
            if let Some(result) = capture(ORIGINAL, captured.node, role, &mut cache) {
                if result.role == StructuralRole::Definition {
                    definitions.push((result.start, result.end));
                }
                if result.role == StructuralRole::Reference {
                    assert_eq!(result.syntax, "q.formal");
                    assert!(result.required);
                    reads.push((result.start, result.end));
                }
                if result.role == StructuralRole::Signature && result.syntax == "q.header" {
                    headers.push((result.start, result.end));
                }
                assert_ne!(result.role, StructuralRole::Call);
                assert_ne!(result.role, StructuralRole::CallName);
            }
        }
        definitions.sort_unstable();
        definitions.dedup();
        assert_eq!(definitions, [(112, 120), (123, 126), (127, 130)]);
        headers.sort_unstable();
        headers.dedup();
        assert_eq!(headers, [(112, 131), (123, 126), (127, 130)]);
        assert!(reads.contains(&(207, 210)));
        assert!(!reads.contains(&(142, 150)));
        assert!(!cache.exhausted());
    }

    #[test]
    fn q_original_crlf_function_formals_and_read_keep_exact_native_spans() {
        assert_eq!(ORIGINAL.len(), 329);
        assert_eq!(
            ORIGINAL.windows(2).filter(|pair| *pair == b"\r\n").count(),
            7
        );
        let tree = clean_tree(ORIGINAL);
        let root = tree.root_node();
        let function = at(root, "func_app", 112);
        let lambda = nodes(root, "func_definition").into_iter().next().unwrap();
        let mut cache = CaptureCache::new(ORIGINAL, 16_384, true);
        for (node, start, end, syntax) in [
            (function, 112, 120, "q.name"),
            (at(root, "variable", 123), 123, 126, "q.name"),
            (at(root, "variable", 127), 127, 130, "q.name"),
        ] {
            let result = capture(ORIGINAL, node, StructuralRole::Definition, &mut cache).unwrap();
            assert_eq!(
                (result.start, result.end, result.syntax),
                (start, end, syntax)
            );
            assert!(result.required);
        }
        let header = capture(ORIGINAL, function, StructuralRole::Signature, &mut cache).unwrap();
        assert_eq!(
            ORIGINAL.get(header.start..header.end),
            Some(b"symcount:{[tab;col]".as_slice())
        );
        let context = capture(ORIGINAL, lambda, StructuralRole::Signature, &mut cache).unwrap();
        assert_eq!(context.syntax, "q.formal_binding_context");
        assert_eq!(
            (context.start, context.end),
            (function.start_byte(), function.end_byte())
        );
        let value = at(root, "variable", 207);
        for role in [StructuralRole::Reference, StructuralRole::Signature] {
            let result = capture(ORIGINAL, value, role, &mut cache).unwrap();
            assert_eq!(
                (result.start, result.end, result.syntax),
                (207, 210, "q.formal")
            );
            assert_eq!(result.role, StructuralRole::Reference);
            assert!(result.required);
        }
        let module = capture(ORIGINAL, root, StructuralRole::Module, &mut cache).unwrap();
        assert_eq!(
            (module.start, module.end, module.syntax),
            (0, 329, "q.file")
        );
        assert!(!cache.exhausted());
    }

    #[test]
    fn q_initial_bom_keeps_physical_module_and_written_definition_spans() {
        for (source, start) in [
            (b"owned:{[value](string value)}\n".as_slice(), 0),
            (b"\xef\xbb\xbfowned:{[value](string value)}\n".as_slice(), 3),
        ] {
            let tree = clean_tree(source);
            let root = tree.root_node();
            assert_eq!(root.kind(), "program");
            assert_eq!(root.byte_range(), start..source.len());
            let mut cache = CaptureCache::new(source, 16_384, true);
            for role in [StructuralRole::Root, StructuralRole::Module] {
                let module = capture(source, root, role, &mut cache).unwrap();
                assert_eq!(
                    (module.start, module.end, module.syntax),
                    (0, source.len(), "q.file")
                );
                assert_eq!(module.role, role);
                let physical = &source[module.start..module.end];
                assert_eq!(physical, source);
                assert_eq!(
                    rootlight_ids::content_hash(physical),
                    rootlight_ids::content_hash(source)
                );
            }
            for (node, range, written) in [
                (at(root, "func_app", start), start..start + 5, b"owned"),
                (
                    at(root, "variable", start + 8),
                    start + 8..start + 13,
                    b"value",
                ),
            ] {
                let definition =
                    capture(source, node, StructuralRole::Definition, &mut cache).unwrap();
                assert_eq!(definition.start..definition.end, range);
                assert_eq!(definition.role, StructuralRole::Definition);
                assert_eq!(definition.syntax, "q.name");
                assert!(definition.required);
                assert_eq!(&source[definition.start..definition.end], written);
            }
            assert!(cache.valid);
            assert_eq!(cache.source.as_ptr(), source.as_ptr());
            assert_eq!(cache.source.len(), source.len());
            assert!(!cache.exhausted());
        }
    }

    #[test]
    fn q_bom_admission_refuses_cropped_sources_and_arbitrary_native_prefixes() {
        let source = b"\xef\xbb\xbfowned:{[value](string value)}\n";
        let tree = clean_tree(source);
        let root = tree.root_node();
        assert_eq!(root.start_byte(), 3);
        let cropped = &source[3..];
        let mut cache = CaptureCache::new(cropped, 16_384, true);
        assert!(capture(cropped, root, StructuralRole::Module, &mut cache).is_none());
        assert!(
            capture(
                cropped,
                at(root, "func_app", 3),
                StructuralRole::Definition,
                &mut cache
            )
            .is_none()
        );
        assert!(cache.declarations.is_empty());
        for (source, start) in [
            (b"xxxowned:{[value](string value)}\n".as_slice(), 3),
            (
                b"\xef\xbb\xbfxxxowned:{[value](string value)}\n".as_slice(),
                6,
            ),
        ] {
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_q::LANGUAGE.into())
                .unwrap();
            parser
                .set_included_ranges(&[tree_sitter::Range {
                    start_byte: start,
                    end_byte: source.len(),
                    start_point: tree_sitter::Point::new(0, start),
                    end_point: tree_sitter::Point::new(1, 0),
                }])
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let root = tree.root_node();
            assert!(!root.has_error(), "{}", root.to_sexp());
            assert_eq!(root.kind(), "program");
            assert_eq!(root.byte_range(), start..source.len());
            let mut cache = CaptureCache::new(source, 16_384, true);
            assert!(capture(source, root, StructuralRole::Module, &mut cache).is_none());
            assert!(
                capture(
                    source,
                    at(root, "func_app", start),
                    StructuralRole::Definition,
                    &mut cache
                )
                .is_none()
            );
            assert!(!cache.valid);
            assert!(cache.declarations.is_empty());
            assert!(cache.contexts.is_empty());
            assert!(cache.reads.is_empty());
        }
    }

    #[test]
    fn q_function_header_is_independent_of_body_length_and_leading_body_trivia() {
        let sources = [
            b"pick:{[rows;field] string field}\n".as_slice(),
            b"pick:{[rows;field]\n / changed body\n string field; enlist rows}\n".as_slice(),
        ];
        let mut headers = Vec::new();
        let mut ends = Vec::new();
        for source in sources {
            let tree = clean_tree(source);
            let function = at(tree.root_node(), "func_app", 0);
            let mut cache = CaptureCache::new(source, 16_384, true);
            let header = capture(source, function, StructuralRole::Signature, &mut cache).unwrap();
            headers.push(source[header.start..header.end].to_vec());
            let declaration =
                capture(source, function, StructuralRole::Declaration, &mut cache).unwrap();
            ends.push(declaration.end);
        }
        assert_eq!(
            headers,
            [
                b"pick:{[rows;field]".to_vec(),
                b"pick:{[rows;field]".to_vec()
            ]
        );
        assert_ne!(ends[0], ends[1]);
    }

    #[test]
    fn q_capture_order_keeps_the_same_required_read_and_owner_context() {
        let tree = clean_tree(ORIGINAL);
        let root = tree.root_node();
        let function = at(root, "func_app", 112);
        let value = at(root, "variable", 207);
        let mut first = CaptureCache::new(ORIGINAL, 16_384, true);
        let mut reversed = CaptureCache::new(ORIGINAL, 16_384, true);
        let early_read = capture(ORIGINAL, value, StructuralRole::Reference, &mut first);
        let late_function = capture(ORIGINAL, function, StructuralRole::Declaration, &mut first);
        let early_function = capture(
            ORIGINAL,
            function,
            StructuralRole::Declaration,
            &mut reversed,
        );
        let late_read = capture(ORIGINAL, value, StructuralRole::Reference, &mut reversed);
        assert_eq!(early_read, late_read);
        assert_eq!(late_function, early_function);
        assert!(early_read.is_some());
    }

    #[test]
    fn q_renamed_and_whitespace_holdouts_keep_unique_explicit_formals() {
        for source in [
            b"choose:{[records;field] (string field); {x!x}enlist records}\n".as_slice(),
            b"\\d .other\r\n/ pick a column\r\nfetch : { [ rows ; key ] (string key); {x!x}enlist rows }\r\n".as_slice(),
            b"pick:{[field;rows] (string field); enlist rows}\n".as_slice(),
        ] {
            let tree = clean_tree(source);
            let root = tree.root_node();
            let mut cache = CaptureCache::new(source, 16_384, true);
            capture(source, root, StructuralRole::Module, &mut cache).unwrap();
            assert_eq!(cache.declarations.values().filter(|item| item.syntax == "q.function").count(), 1);
            assert_eq!(cache.declarations.values().filter(|item| item.syntax == "q.parameter").count(), 2);
            assert!(cache.contexts.values().all(|context| context.proved));
            assert_eq!(cache.reads.len(), 2);
        }
    }

    #[test]
    fn q_application_brackets_and_non_simple_assignment_owners_never_define_formals() {
        let source = b"pick:{[rows;field] rows[field]}; pick[table;column]\n";
        let tree = clean_tree(source);
        let root = tree.root_node();
        let mut cache = CaptureCache::new(source, 16_384, true);
        capture(source, root, StructuralRole::Module, &mut cache).unwrap();
        assert_eq!(
            cache
                .declarations
                .values()
                .filter(|item| item.syntax == "q.parameter")
                .count(),
            2
        );
        for header in nodes(root, "parameter_pass") {
            if header
                .parent()
                .is_some_and(|owner| owner.kind() == "func_app")
            {
                for variable in nodes(header, "variable") {
                    assert!(
                        capture(source, variable, StructuralRole::Declaration, &mut cache)
                            .is_none()
                    );
                    assert!(
                        capture(source, variable, StructuralRole::Definition, &mut cache).is_none()
                    );
                }
                let gap = capture(source, header, StructuralRole::Signature, &mut cache).unwrap();
                assert_eq!(gap.syntax, "q.application_arguments");
            }
        }
        for source in [
            b"scope.pick:{[value]value}\n".as_slice(),
            b"pick[0]:{[value]value}\n".as_slice(),
            b"pick::{[value]value}\n".as_slice(),
        ] {
            let tree = parsed(source);
            let mut cache = CaptureCache::new(source, 16_384, true);
            capture(source, tree.root_node(), StructuralRole::Root, &mut cache);
            assert!(cache.declarations.is_empty());
            assert!(cache.reads.is_empty());
        }
    }

    #[test]
    fn q_duplicate_projected_and_non_simple_headers_keep_binding_unavailable() {
        for source in [
            b"pick:{[arg;arg] arg}\n".as_slice(),
            b"pick:{[;arg] arg}\n".as_slice(),
            b"pick:{[arg;] arg}\n".as_slice(),
            b"pick:{[1;arg] arg}\n".as_slice(),
            b"pick:{[arg:int] arg}\n".as_slice(),
            b"pick:{[scope.arg] arg}\n".as_slice(),
            b"pick:{x}\n".as_slice(),
        ] {
            let tree = parsed(source);
            let mut cache = CaptureCache::new(source, 16_384, true);
            capture(source, tree.root_node(), StructuralRole::Root, &mut cache);
            assert!(
                cache
                    .declarations
                    .values()
                    .all(|item| item.syntax != "q.parameter")
            );
            assert!(cache.contexts.values().all(|context| !context.proved));
            assert!(cache.reads.is_empty());
        }
    }

    #[test]
    fn q_nested_lambda_and_disjoint_external_calls_do_not_poison_outer_formals() {
        let source = b"pick:{[arg] other:1; .lg.o[`name; string arg]; {arg}; {x!x}enlist arg}\n";
        let tree = clean_tree(source);
        let root = tree.root_node();
        let mut cache = CaptureCache::new(source, 16_384, true);
        capture(source, root, StructuralRole::Module, &mut cache).unwrap();
        assert_eq!(cache.reads.len(), 2);
        assert!(cache.contexts.values().all(|context| context.proved));
        let nested_start = source.windows(5).position(|part| part == b"{arg}").unwrap() + 1;
        let nested = at(root, "variable", nested_start);
        let result = capture(source, nested, StructuralRole::Reference, &mut cache).unwrap();
        assert_eq!(result.syntax, "q.unmodeled_name");
        assert_ne!(result.role, StructuralRole::Reference);
    }

    #[test]
    fn q_global_homonyms_do_not_replace_explicit_formals_in_value_lists() {
        let source = b"d:0; pick:{[d;s] x:(d;s); d}; d:1\n";
        let tree = clean_tree(source);
        let root = tree.root_node();
        let mut cache = CaptureCache::new(source, 16_384, true);
        capture(source, root, StructuralRole::Module, &mut cache).unwrap();
        let read = source
            .windows(7)
            .position(|part| part == b"x:(d;s)")
            .unwrap()
            + 3;
        let result = capture(
            source,
            at(root, "variable", read),
            StructuralRole::Reference,
            &mut cache,
        )
        .unwrap();
        assert_eq!(
            (result.start, result.end, result.syntax),
            (read, read + 1, "q.formal")
        );
        assert_eq!(cache.reads.len(), 3);
    }

    #[test]
    fn q_formal_writes_and_dynamic_evaluation_withhold_all_read_certificates() {
        for source in [
            b"pick:{[arg] (string arg); arg:1}\n".as_slice(),
            b"pick:{[arg] arg+:1; string arg}\n".as_slice(),
            b"pick:{[arg] arg[0]:1; string arg}\n".as_slice(),
            b"pick:{[arg] value \"arg:1\"; string arg}\n".as_slice(),
        ] {
            let tree = clean_tree(source);
            let mut cache = CaptureCache::new(source, 16_384, true);
            capture(source, tree.root_node(), StructuralRole::Module, &mut cache).unwrap();
            assert!(cache.reads.is_empty(), "{source:?}");
            assert!(cache.contexts.values().all(|context| !context.proved));
            assert_eq!(
                cache
                    .declarations
                    .values()
                    .filter(|item| item.syntax == "q.parameter")
                    .count(),
                1
            );
        }
    }

    #[test]
    fn q_symbols_strings_system_commands_and_sql_columns_supply_no_formal_read() {
        let source =
            b"\\d .scope\n/ hidden:{[ghost]ghost}\nactual:{[value] (`ghost;\"value\";value)}\n";
        let tree = clean_tree(source);
        let root = tree.root_node();
        let mut cache = CaptureCache::new(source, 16_384, true);
        capture(source, root, StructuralRole::Module, &mut cache).unwrap();
        assert_eq!(
            cache
                .declarations
                .values()
                .filter(|item| item.syntax == "q.function")
                .count(),
            1
        );
        assert_eq!(cache.reads.len(), 1);
        for node in nodes(root, "symbol")
            .into_iter()
            .chain(nodes(root, "system_command"))
        {
            assert!(capture(source, node, StructuralRole::Definition, &mut cache).is_none());
            assert!(capture(source, node, StructuralRole::Reference, &mut cache).is_none());
        }
        let source = b"pick:{[arg]select arg from t}\n";
        let tree = clean_tree(source);
        let mut cache = CaptureCache::new(source, 16_384, true);
        capture(source, tree.root_node(), StructuralRole::Module, &mut cache).unwrap();
        assert!(cache.reads.is_empty());
        let sql = nodes(tree.root_node(), "sql_expression")
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(
            capture(source, sql, StructuralRole::Expression, &mut cache)
                .unwrap()
                .syntax,
            "q.sql_semantics"
        );
    }

    #[test]
    fn q_partial_recovered_foreign_tree_and_foreign_source_frames_cannot_supply_authority() {
        let tree = clean_tree(ORIGINAL);
        let root = tree.root_node();
        let read = at(root, "variable", 207);
        let mut partial = CaptureCache::new(ORIGINAL, 16_384, false);
        assert!(capture(ORIGINAL, read, StructuralRole::Reference, &mut partial).is_none());
        assert!(capture(ORIGINAL, root, StructuralRole::Module, &mut partial).is_none());
        assert_eq!(
            capture(ORIGINAL, root, StructuralRole::Signature, &mut partial)
                .unwrap()
                .syntax,
            "q.invalid_file"
        );
        let mut cache = CaptureCache::new(ORIGINAL, 16_384, true);
        capture(ORIGINAL, read, StructuralRole::Reference, &mut cache).unwrap();
        let foreign = clean_tree(ORIGINAL);
        assert!(
            capture(
                ORIGINAL,
                at(foreign.root_node(), "variable", 207),
                StructuralRole::Reference,
                &mut cache
            )
            .is_none()
        );
        let foreign_source = ORIGINAL.to_vec();
        assert!(capture(&foreign_source, read, StructuralRole::Reference, &mut cache).is_none());
        assert!(capture(ORIGINAL, read, StructuralRole::Reference, &mut cache).is_some());
        let source = b"pick:{[arg] (string arg)\n";
        let recovered = parsed(source);
        assert!(recovered.root_node().has_error());
        let mut cache = CaptureCache::new(source, 16_384, true);
        assert!(
            capture(
                source,
                recovered.root_node(),
                StructuralRole::Module,
                &mut cache
            )
            .is_none()
        );
        assert!(cache.declarations.is_empty());
        assert!(cache.reads.is_empty());
    }

    #[test]
    fn q_global_budget_and_typed_cancellation_do_not_leave_partial_read_authority() {
        let tree = clean_tree(ORIGINAL);
        let root = tree.root_node();
        let mut bounded = CaptureCache::new(ORIGINAL, usize::MAX, true);
        assert_eq!(bounded.remaining, HARD_MAX_QUERY_CAPTURES);
        bounded.remaining = 5;
        assert!(capture(ORIGINAL, root, StructuralRole::Module, &mut bounded).is_none());
        assert!(bounded.exhausted());
        assert!(!bounded.valid);
        assert!(bounded.declarations.is_empty());
        assert!(bounded.contexts.is_empty());
        assert!(bounded.reads.is_empty());
        let mut finished = CaptureCache::new(ORIGINAL, 16_384, true);
        capture(ORIGINAL, root, StructuralRole::Module, &mut finished).unwrap();
        assert!(!finished.reads.is_empty());
        finished.remaining = 0;
        assert!(capture(ORIGINAL, root, StructuralRole::Module, &mut finished).is_none());
        assert!(finished.exhausted());
        assert!(!finished.valid);
        assert!(finished.declarations.is_empty());
        assert!(finished.contexts.is_empty());
        assert!(finished.reads.is_empty());
        let mut empty = CaptureCache::new(ORIGINAL, 0, true);
        assert!(capture(ORIGINAL, root, StructuralRole::Root, &mut empty).is_none());
        assert!(empty.exhausted());
        let cancel = Cancellation::new();
        assert!(cancel.cancel(CancellationReason::ClientRequest));
        let mut cache = CaptureCache::new(ORIGINAL, 16_384, true);
        assert!(matches!(
            candidate(root, StructuralRole::Module, ORIGINAL, &cancel, &mut cache),
            Err(AdapterError::Cancelled {
                reason: CancellationReason::ClientRequest
            })
        ));
    }
}
