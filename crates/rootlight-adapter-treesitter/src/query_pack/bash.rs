//! Certify written Bash module reads and pipeline assignment effects.
//! Function dynamic scope, namerefs and executable shell mutations limit the binding proof.

use std::collections::{HashMap, HashSet};

use rootlight_adapter_sdk::{AdapterError, SinkError};
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use crate::bash_module_references::{Work, readonly_printf};

#[derive(Default)]
struct Binding {
    end: Option<usize>,
    duplicate: bool,
    barrier: Option<usize>,
}

#[derive(Default)]
struct PipelineAssignment {
    end: Option<usize>,
    ambiguous: bool,
}

pub(super) enum PipelineLoad {
    Input,
    Assignment,
}

impl PipelineLoad {
    pub(super) const fn read(self) -> &'static str {
        match self {
            Self::Input => "bash.pipeline_input_read",
            Self::Assignment => "bash.pipeline_assignment_read",
        }
    }

    pub(super) const fn reference(self) -> &'static str {
        match self {
            Self::Input => "bash.pipeline_input_reference",
            Self::Assignment => "bash.pipeline_assignment_reference",
        }
    }
}

pub(super) struct CaptureCache<'source> {
    source: &'source [u8],
    bindings: HashMap<&'source str, Binding>,
    pipeline_assignments: HashMap<(usize, &'source str), PipelineAssignment>,
    functions: HashSet<&'source str>,
    pipeline_binding_barriers: Vec<usize>,
    barrier: Option<usize>,
    namespace_barrier: Option<usize>,
    maximum: usize,
    initialized: bool,
    complete: bool,
    exhausted: bool,
}

impl<'source> CaptureCache<'source> {
    pub(super) fn new(source: &'source [u8], maximum: usize) -> Self {
        Self {
            source,
            bindings: HashMap::new(),
            pipeline_assignments: HashMap::new(),
            functions: HashSet::new(),
            pipeline_binding_barriers: Vec::new(),
            barrier: None,
            namespace_barrier: None,
            maximum,
            initialized: false,
            complete: false,
            exhausted: false,
        }
    }

    pub(super) const fn exhausted(&self) -> bool {
        self.exhausted
    }

    pub(super) fn standalone_assignment_name(&self, name: Node<'_>) -> bool {
        self.plain_assignment(name)
            .and_then(|assignment| assignment.parent())
            .is_some_and(|owner| owner.kind() == "program")
    }

    fn plain_assignment<'tree>(&self, name: Node<'tree>) -> Option<Node<'tree>> {
        name.parent().filter(|assignment| {
            name.kind() == "variable_name"
                && self.name(name).is_some()
                && assignment.kind() == "variable_assignment"
                && assignment.child_by_field_name("name") == Some(name)
                && assignment
                    .next_sibling()
                    .is_none_or(|next| next.kind() != "&")
                && self.source.get(name.end_byte()) == Some(&b'=')
                && assignment
                    .child_by_field_name("value")
                    .is_none_or(|value| value.kind() != "array")
        })
    }

    pub(super) fn pipeline_assignment_name(
        &mut self,
        name: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        let Some(body) = self
            .plain_assignment(name)
            .and_then(|assignment| assignment.parent())
            .filter(|owner| owner.kind() == "do_group")
        else {
            return Ok(false);
        };
        let Some(owner) = body
            .parent()
            .filter(|node| node.child_by_field_name("body") == Some(body))
        else {
            return Ok(false);
        };
        self.pipeline_read_loop(owner, cancel)
    }

    pub(super) fn pipeline_read_loop(
        &mut self,
        node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        Ok(self.pipeline_input(node, cancel)?.is_some())
    }

    /// Return the written identifier argument of a certified pipeline read condition.
    pub(super) fn pipeline_input<'tree>(
        &mut self,
        node: Node<'tree>,
        cancel: &Cancellation,
    ) -> Result<Option<Node<'tree>>, AdapterError> {
        cancel.check()?;
        if node.kind() != "while_statement"
            || !node.child(0).is_some_and(|token| token.kind() == "while")
        {
            return Ok(None);
        }
        if !node.parent().is_some_and(|parent| {
            parent.kind() == "pipeline"
                && parent
                    .parent()
                    .is_some_and(|program| program.kind() == "program")
                && parent.next_sibling().is_none_or(|next| next.kind() != "&")
        }) {
            return Ok(None);
        }
        let mut sibling = node.next_named_sibling();
        while let Some(next) = sibling {
            cancel.check()?;
            if next.kind() != "comment" {
                return Ok(None);
            }
            sibling = next.next_named_sibling();
        }
        let Some(condition) = node
            .child_by_field_name("condition")
            .filter(|condition| condition.kind() == "command")
        else {
            return Ok(None);
        };
        let (Some(head), Some(option), Some(variable)) = (
            condition.child_by_field_name("name"),
            condition.named_child(1),
            condition.named_child(2),
        ) else {
            return Ok(None);
        };
        if condition.named_child_count() != 3
            || condition.named_child(0) != Some(head)
            || self.text(head) != Some("read")
            || self.text(option) != Some("-r")
            || variable.kind() != "word"
            || self.name(variable).is_none()
        {
            return Ok(None);
        }
        if !self.initialized {
            self.initialize(node, cancel)?;
        }
        // A namespace mutation before or within the loop can change its assignment targets.
        // The written scope is independent of the runtime lastpipe option.
        let proven = self.complete
            && !self.functions.contains("read")
            && self
                .namespace_barrier
                .is_none_or(|start| start >= node.end_byte());
        Ok(proven.then_some(variable))
    }

    pub(super) fn pipeline_load(
        &mut self,
        node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<PipelineLoad>, AdapterError> {
        if !crate::bash_module_references::simple(node, self.source) {
            return Ok(None);
        }
        let mut ancestor = node;
        while let Some(parent) = ancestor.parent() {
            cancel.check()?;
            if matches!(
                parent.kind(),
                "function_definition" | "heredoc_body" | "process_substitution"
            ) {
                return Ok(None);
            }
            if parent.kind() == "while_statement" {
                if parent.child_by_field_name("body") != Some(ancestor) {
                    return Ok(None);
                }
                let Some(binder) = self.pipeline_input(parent, cancel)? else {
                    return Ok(None);
                };
                let Some(name) = self.name(node) else {
                    return Ok(None);
                };
                let first = self
                    .pipeline_binding_barriers
                    .partition_point(|start| *start < ancestor.start_byte());
                if self
                    .pipeline_binding_barriers
                    .get(first)
                    .is_some_and(|position| *position < parent.end_byte())
                {
                    return Ok(None);
                }
                if self.name(binder) == Some(name) {
                    return Ok(self
                        .bindings
                        .get(name)
                        .and_then(|binding| binding.barrier)
                        .is_none_or(|position| position >= parent.end_byte())
                        .then_some(PipelineLoad::Input));
                }
                return Ok(self
                    .pipeline_assignments
                    .get(&(parent.start_byte(), name))
                    .filter(|binding| {
                        !binding.ambiguous
                            && binding.end.is_some_and(|end| end <= node.start_byte())
                    })
                    .map(|_| PipelineLoad::Assignment));
            }
            ancestor = parent;
        }
        Ok(None)
    }

    pub(super) fn default_parameter(&self, name: Node<'_>) -> bool {
        name.kind() == "variable_name"
            && self.name(name).is_some()
            && name.parent().is_some_and(|expansion| {
                self.default_expansion(expansion) && expansion.named_child(0) == Some(name)
            })
    }

    pub(super) fn default_parameter_fallback(
        &self,
        name: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        if !crate::bash_module_references::simple(name, self.source) {
            return Ok(false);
        }
        let mut ancestor = name.parent().and_then(|expansion| expansion.parent());
        while let Some(node) = ancestor {
            cancel.check()?;
            if self.default_expansion(node) {
                // A fallback word can concatenate a parameter with literal text.
                // Its written variable still has an independent reference site.
                let mut enclosing = node.parent();
                while let Some(parent) = enclosing {
                    cancel.check()?;
                    if parent.kind() == "heredoc_body" {
                        return Ok(false);
                    }
                    enclosing = parent.parent();
                }
                return Ok(true);
            }
            if !matches!(node.kind(), "concatenation" | "string") {
                return Ok(false);
            }
            ancestor = node.parent();
        }
        Ok(false)
    }

    fn default_expansion(&self, node: Node<'_>) -> bool {
        node.kind() == "expansion"
            && node
                .child_by_field_name("operator")
                .and_then(|operator| self.text(operator))
                .is_some_and(|operator| matches!(operator, "-" | ":-"))
    }

    fn text(&self, node: Node<'_>) -> Option<&'source str> {
        std::str::from_utf8(self.source.get(node.byte_range())?).ok()
    }

    fn name(&self, node: Node<'_>) -> Option<&'source str> {
        let text = self.text(node)?;
        let mut bytes = text.bytes();
        let first = bytes.next()?;
        ((first.is_ascii_alphabetic() || first == b'_')
            && bytes.all(|value| value.is_ascii_alphanumeric() || value == b'_'))
        .then_some(text)
    }

    fn block(&mut self, position: usize) {
        self.namespace_barrier = Some(
            self.namespace_barrier
                .map_or(position, |old| old.min(position)),
        );
        self.block_value(position);
    }

    fn block_value(&mut self, position: usize) {
        self.barrier = Some(self.barrier.map_or(position, |old| old.min(position)));
    }

    fn record_pipeline_assignment(
        &mut self,
        assignment: Node<'_>,
        name_node: Node<'_>,
        name: &'source str,
        work: &mut Work,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        let direct = self.plain_assignment(name_node) == Some(assignment);
        let mut ancestor = assignment;
        while let Some(parent) = ancestor.parent() {
            if !work.step(cancel)? {
                return Ok(());
            }
            if parent.kind() == "while_statement"
                && parent.child_by_field_name("body") == Some(ancestor)
            {
                self.pipeline_assignments
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                let binding = self
                    .pipeline_assignments
                    .entry((parent.start_byte(), name))
                    .or_default();
                if !direct
                    || assignment.parent() != Some(ancestor)
                    || binding.end.replace(assignment.end_byte()).is_some()
                {
                    binding.ambiguous = true;
                }
            }
            ancestor = parent;
        }
        Ok(())
    }

    fn initialize(&mut self, node: Node<'_>, cancel: &Cancellation) -> Result<(), AdapterError> {
        self.initialized = true;
        let mut root = node;
        while let Some(parent) = root.parent() {
            cancel.check()?;
            root = parent;
        }
        if root.kind() != "program" || root.has_error() {
            return Ok(());
        }
        let mut cursor = root.walk();
        let mut work = Work::new(self.maximum);
        let mut commands = Vec::new();
        loop {
            if !work.step(cancel)? {
                self.exhausted = true;
                return Ok(());
            }
            let current = cursor.node();
            if current.kind() == "&" {
                // The sibling terminator makes even a program-owned assignment
                // asynchronous. This census does not model that environment.
                self.block(0);
            }
            let function = current.kind() == "function_definition";
            if function {
                if let Some(name) = current
                    .child_by_field_name("name")
                    .and_then(|name| self.name(name))
                {
                    self.functions
                        .try_reserve(1)
                        .map_err(|_| SinkError::AllocationFailed)?;
                    self.functions.insert(name);
                } else {
                    self.block(current.start_byte());
                }
            } else if current.kind() == "variable_assignment" {
                if let Some(name_node) = current.child_by_field_name("name")
                    && let Some(name) = self.name(name_node)
                {
                    self.record_pipeline_assignment(current, name_node, name, &mut work, cancel)?;
                    if work.exhausted() {
                        self.exhausted = true;
                        return Ok(());
                    }
                    let ordinary = current.parent() == Some(root)
                        && current.child_by_field_name("value").is_some_and(|value| {
                            value.kind() != "array"
                                && self.source.get(name_node.end_byte()..value.start_byte())
                                    == Some(b"=")
                        });
                    self.bindings
                        .try_reserve(1)
                        .map_err(|_| SinkError::AllocationFailed)?;
                    let binding = self.bindings.entry(name).or_default();
                    if ordinary {
                        if binding.end.replace(current.end_byte()).is_some() {
                            binding.duplicate = true;
                        }
                    } else {
                        let start = current.start_byte();
                        binding.barrier = Some(binding.barrier.map_or(start, |old| old.min(start)));
                    }
                } else {
                    self.block(current.start_byte());
                }
            } else if matches!(
                current.kind(),
                "declaration_command"
                    | "unset_command"
                    | "arithmetic_expansion"
                    | "postfix_expression"
            ) || (current.kind() == "expansion"
                && current
                    .child_by_field_name("operator")
                    .and_then(|operator| self.text(operator))
                    .is_some_and(|operator| matches!(operator, "=" | ":=")))
            {
                self.block(current.start_byte());
            } else if current.kind() == "unary_expression" {
                let operator = current
                    .child_by_field_name("operator")
                    .and_then(|node| self.text(node));
                if matches!(operator, Some("-n" | "-z")) {
                    // String emptiness tests read their value. Child expansions
                    // can carry additional effects.
                    self.block_value(current.start_byte());
                } else {
                    self.block(current.start_byte());
                }
            } else if current.kind() == "command" {
                let name = current
                    .child_by_field_name("name")
                    .filter(|name| name.named_child_count() == 1)
                    .and_then(|name| name.named_child(0))
                    .filter(|name| name.kind() == "word")
                    .and_then(|name| self.text(name));
                if let Some(name) = name.filter(|name| {
                    !name.is_empty()
                        && !name
                            .bytes()
                            .any(|c| c.is_ascii_whitespace() || b"$`\\'\"".contains(&c))
                }) {
                    if matches!(
                        name,
                        "eval"
                            | "."
                            | "source"
                            | "read"
                            | "mapfile"
                            | "readarray"
                            | "let"
                            | "alias"
                            | "unalias"
                            | "trap"
                            | "enable"
                            | "builtin"
                            | "command"
                            | "exec"
                    ) {
                        if name == "read" {
                            self.block_value(current.start_byte());
                        } else {
                            self.block(current.start_byte());
                        }
                    }
                    if matches!(name, "read" | "getopts")
                        || name == "printf"
                            && !readonly_printf(current, self.source, &mut work, cancel)?
                    {
                        self.pipeline_binding_barriers
                            .try_reserve(1)
                            .map_err(|_| SinkError::AllocationFailed)?;
                        self.pipeline_binding_barriers.push(current.start_byte());
                    }
                    if work.exhausted() {
                        self.exhausted = true;
                        return Ok(());
                    }
                    commands
                        .try_reserve(1)
                        .map_err(|_| SinkError::AllocationFailed)?;
                    commands.push((current.start_byte(), name));
                } else {
                    self.block(current.start_byte());
                }
            }
            // Uncalled function bodies cannot change module bindings. Any written
            // invocation is fenced after the complete function-name census.
            if !function && cursor.goto_first_child() {
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    for (position, name) in commands {
                        cancel.check()?;
                        if self.functions.contains(name) {
                            self.block(position);
                        }
                    }
                    self.complete = true;
                    return Ok(());
                }
            }
        }
    }

    /// Return an exact read classification; unavailable binding remains explicit.
    /// Cancellation and failed fallible census allocations propagate to the caller.
    pub(super) fn syntax(
        &mut self,
        node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<&'static str>, AdapterError> {
        cancel.check()?;
        if node.kind() != "variable_name" {
            return Ok(None);
        }
        let Some(parent) = node.parent() else {
            return Ok(None);
        };
        if self.default_parameter(node) {
            return Ok(Some("bash.default_parameter_read"));
        }
        let simple = parent.kind() == "simple_expansion"
            || (parent.kind() == "expansion"
                && parent.named_child_count() == 1
                && self.source.get(parent.byte_range()).is_some_and(|raw| {
                    raw.starts_with(b"${")
                        && raw.ends_with(b"}")
                        && raw.len() == node.byte_range().len() + 3
                }));
        if !simple {
            return Ok((parent.kind() == "expansion").then_some("bash.complex_parameter"));
        }
        if self.name(node).is_none() {
            return Ok(Some("bash.complex_parameter"));
        }
        let mut ancestor = parent.parent();
        while let Some(owner) = ancestor {
            cancel.check()?;
            if owner.kind() == "heredoc_body" {
                // Delimiter quoting controls heredoc expansion. Its text alone
                // does not certify an ordinary parameter read in this slice.
                return Ok(Some("bash.complex_parameter"));
            }
            ancestor = owner.parent();
        }
        if !self.initialized {
            self.initialize(node, cancel)?;
        }
        let proven = self.complete
            && module_context(node, cancel)?
            && self
                .barrier
                .is_none_or(|position| position > node.start_byte())
            && self
                .name(node)
                .and_then(|name| self.bindings.get(name))
                .is_some_and(|binding| {
                    !binding.duplicate
                        && binding.end.is_some_and(|end| end <= node.start_byte())
                        && binding
                            .barrier
                            .is_none_or(|position| position > node.start_byte())
                });
        Ok(Some(if proven {
            "bash.module_read"
        } else {
            "bash.unproven_read"
        }))
    }
}

fn module_context(mut node: Node<'_>, cancel: &Cancellation) -> Result<bool, AdapterError> {
    while let Some(parent) = node.parent() {
        cancel.check()?;
        match parent.kind() {
            "program" => return Ok(true),
            "simple_expansion"
            | "expansion"
            | "string"
            | "concatenation"
            | "command"
            | "command_name"
            | "command_substitution" => {}
            "variable_assignment"
                if parent
                    .parent()
                    .is_some_and(|owner| owner.kind() == "program")
                    && parent.child_by_field_name("value").is_some_and(|value| {
                        value.start_byte() <= node.start_byte()
                            && node.end_byte() <= value.end_byte()
                    }) => {}
            _ => return Ok(false),
        }
        node = parent;
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_cancel::CancellationReason;

    #[test]
    fn native_binding_census_obeys_cancellation_and_work_admission() {
        let source = b"REPO=outer\nprs=$REPO\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_bash::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let read = tree
            .root_node()
            .named_child(1)
            .unwrap()
            .child_by_field_name("value")
            .unwrap()
            .named_child(0)
            .unwrap();
        assert_eq!(read.kind(), "variable_name");
        let mut cache = CaptureCache::new(source, 1);
        assert_eq!(
            cache.syntax(read, &Cancellation::new()).unwrap(),
            Some("bash.unproven_read")
        );
        assert!(cache.exhausted());
        let cancelled = Cancellation::new();
        cancelled.cancel(CancellationReason::ClientRequest);
        assert!(matches!(
            cache.syntax(read, &cancelled),
            Err(AdapterError::Cancelled {
                reason: CancellationReason::ClientRequest
            })
        ));
    }
}

#[cfg(test)]
mod original_observation {
    use super::*;

    #[test]
    fn observe_complete_module_reference_originals_and_ancestor_geometry() {
        for (label, source, spans) in [
            (
                "version",
                include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/fixtures/bash_module_references/tag_version.sh"
                ))
                .as_slice(),
                &[(147, 150), (168, 171), (273, 276), (330, 333), (337, 340)][..],
            ),
            (
                "build",
                include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/fixtures/bash_module_references/build.sh"
                ))
                .as_slice(),
                &[(14, 29), (73, 80), (101, 108), (193, 208)][..],
            ),
        ] {
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_bash::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let root = tree.root_node();
            assert_eq!(root.kind(), "program");
            assert_eq!(root.byte_range(), 0..source.len());
            assert!(!root.has_error());
            eprintln!(
                "ORIGINAL {label} bytes={} CST={}",
                source.len(),
                root.to_sexp()
            );
            let mut cache = CaptureCache::new(source, 16_384);
            for &(start, end) in spans {
                let mut matches = Vec::new();
                let mut cursor = root.walk();
                loop {
                    let node = cursor.node();
                    if node.kind() == "variable_name" && node.byte_range() == (start..end) {
                        matches.push(node);
                    }
                    if cursor.goto_first_child() {
                        continue;
                    }
                    loop {
                        if cursor.goto_next_sibling() {
                            break;
                        }
                        if !cursor.goto_parent() {
                            break;
                        }
                    }
                    if cursor.node() == root {
                        break;
                    }
                }
                assert_eq!(
                    matches.len(),
                    1,
                    "{label} exact native variable_name {start}..{end}"
                );
                let node = matches[0];
                eprintln!(
                    "ANCHOR {label} {start}..{end} text={:?} classification={:?}",
                    std::str::from_utf8(&source[start..end]).unwrap(),
                    cache.syntax(node, &Cancellation::new()).unwrap()
                );
                let mut next = Some(node);
                while let Some(owner) = next {
                    let field = owner.parent().and_then(|parent| {
                        (0..parent.child_count()).find_map(|index| {
                            let index = u32::try_from(index).ok()?;
                            (parent.child(index) == Some(owner))
                                .then(|| parent.field_name_for_child(index))
                                .flatten()
                        })
                    });
                    eprintln!(
                        "ANCESTOR kind={} range={}..{} field={field:?} error={} missing={}",
                        owner.kind(),
                        owner.start_byte(),
                        owner.end_byte(),
                        owner.is_error(),
                        owner.is_missing()
                    );
                    next = owner.parent();
                }
            }
        }
    }
}
