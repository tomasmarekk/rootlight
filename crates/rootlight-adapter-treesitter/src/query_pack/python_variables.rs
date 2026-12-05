//! Prove unique module and function-owned written assignment definitions.
//! Separate bounded censuses preserve scope and refuse competing binders.
//! Function-local identity and lexical reads do not certify values or execution.
//! Conditional module identities have no definite-assignment or read authority.

use std::{
    collections::{HashMap, HashSet},
    ops::Range,
};

use rootlight_adapter_sdk::{AdapterError, SinkError};
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::{HARD_MAX_QUERY_CAPTURES, QueryCandidate, StructuralRole};

mod class_calls;
mod module_calls;
mod module_scope;
mod receiver_fields;
mod returned_functions;

pub(crate) use class_calls::generic_receiver;
pub(crate) use returned_functions::factory_receiver;

type NameKey = [u8; 32];
type ComprehensionBindings = HashMap<NameKey, Option<usize>>;

pub(super) fn local_value_read_syntax(syntax: &str) -> Option<&'static str> {
    match syntax {
        "python.local_read" => Some("python.local_value_read"),
        "python.captured_local_read" => Some("python.captured_local_value_read"),
        "python.import_annotation_read" => Some("python.import_annotation_value_read"),
        _ => None,
    }
}

enum EvaluationScope<'tree> {
    Module,
    Function(Node<'tree>),
    Comprehension(Node<'tree>),
}

#[derive(Clone, Copy)]
enum CapturedBinding {
    Formal(usize),
    Variable(usize),
    Callable {
        start: usize,
        static_dispatch: bool,
        direct: bool,
    },
}

fn spelling_key(
    raw: &[u8],
    mut step: impl FnMut() -> Result<bool, AdapterError>,
) -> Result<Option<NameKey>, AdapterError> {
    let Some(first) = raw.first() else {
        return Ok(None);
    };
    if !(first.is_ascii_alphabetic() || *first == b'_') {
        return Ok(None);
    }
    let mut hash = blake3::Hasher::new_derive_key("rootlight.python-module-binder-spelling/1");
    for chunk in raw.chunks(64) {
        if !step()?
            || !chunk
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            return Ok(None);
        }
        hash.update(chunk);
    }
    Ok(Some(*hash.finalize().as_bytes()))
}

pub(crate) struct PythonDoctestNamespace(module_scope::ModuleBindings);

impl PythonDoctestNamespace {
    pub(crate) fn unchanged() -> Self {
        Self(module_scope::ModuleBindings::empty_copied_namespace())
    }

    pub(crate) fn scan(
        root: Node<'_>,
        source: &[u8],
        maximum: usize,
        complete: bool,
        cancel: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let mut cache = CaptureCache::new(source, maximum, complete);
        Ok(Self(module_scope::ModuleBindings::copied_namespace(
            &mut cache, root, cancel,
        )?))
    }

    pub(crate) fn scan_in_markdown_fence(
        root: Node<'_>,
        source: &[u8],
        fence: Range<usize>,
        maximum: usize,
        cancel: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let mut cache = CaptureCache::new(source, maximum, true);
        Ok(Self(module_scope::ModuleBindings::copied_fence_namespace(
            &mut cache, root, fence, cancel,
        )?))
    }

    pub(crate) fn record_changes(
        &mut self,
        example: Self,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        self.0.merge_written_names(example.0, cancel)
    }

    pub(crate) fn invalidate(&mut self) {
        self.0.invalidate();
    }

    pub(crate) fn binding_key(
        spelling: &[u8],
        cancel: &Cancellation,
    ) -> Result<Option<NameKey>, AdapterError> {
        spelling_key(spelling, || {
            cancel.check()?;
            Ok(true)
        })
    }

    pub(crate) fn has_written_count(&self, key: NameKey, writes: usize) -> bool {
        self.0.has_written_count(key, writes)
    }

    pub(crate) fn knows_callable(
        &self,
        changed: &Self,
        spelling: &[u8],
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        let key = Self::binding_key(spelling, cancel)?;
        Ok(key.is_some_and(|key| {
            self.0.knows_callable(key) && changed.0.can_read_original_binding(key)
        }))
    }

    pub(crate) fn generic_origin(
        &self,
        changed: &Self,
        spelling: &[u8],
        site: QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<Option<QueryCandidate>, AdapterError> {
        let Some(key) = Self::binding_key(spelling, cancel)? else {
            return Ok(None);
        };
        if !changed.0.keeps_generic_origin(key) {
            return Ok(None);
        }
        Ok(self
            .0
            .generic_origin(key)
            .and_then(|start| class_calls::generic_origin_marker(site, start, spelling.len())))
    }

    pub(crate) fn returned_function(
        &self,
        changed: &Self,
        spelling: &[u8],
        site: QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<Option<QueryCandidate>, AdapterError> {
        let Some(key) = Self::binding_key(spelling, cancel)? else {
            return Ok(None);
        };
        Ok(changed
            .0
            .keeps_factory_origin(key)
            .then(|| self.0.returned_function(key))
            .flatten()
            .and_then(|binding| returned_functions::returned_function_marker(site, binding)))
    }
}

struct FunctionLocals {
    proof: module_scope::ModuleBindings,
    assignments: HashMap<NameKey, (usize, usize)>,
}

pub(super) struct CaptureCache<'source> {
    source: &'source [u8],
    complete: bool,
    initialized: bool,
    available: bool,
    ambiguous: bool,
    remaining: usize,
    exhausted: bool,
    bindings: HashMap<NameKey, u8>,
    ordinary_bindings: HashMap<NameKey, u8>,
    first_module_update: HashMap<NameKey, usize>,
    module_names: HashSet<NameKey>,
    conditional_names: HashSet<NameKey>,
    conditional_scope: Option<module_scope::ModuleBindings>,
    possible_directives: Option<bool>,
    possible_module_contexts: Option<bool>,
    stringified_annotations: Option<bool>,
    initial_assignments: HashMap<NameKey, Option<(usize, usize)>>,
    flat_rhs: HashMap<usize, bool>,
    iterable_headers: HashMap<usize, Option<usize>>,
    iterable_prefix_limit: Option<usize>,
    reads: HashMap<usize, Option<(usize, usize)>>,
    local_functions: HashMap<usize, Option<FunctionLocals>>,
    receiver_classes: HashMap<usize, Option<receiver_fields::ClassFields>>,
    plain_class_call_stability: HashMap<usize, bool>,
    module_import_stability: HashMap<usize, bool>,
    comprehensions: HashMap<usize, Option<ComprehensionBindings>>,
    copied_scopes: HashMap<usize, module_scope::ModuleBindings>,
    has_type_parameters: Option<bool>,
}

impl<'source> CaptureCache<'source> {
    pub(super) fn new(source: &'source [u8], maximum: usize, complete: bool) -> Self {
        Self {
            source,
            complete,
            initialized: false,
            available: false,
            ambiguous: false,
            remaining: maximum.min(HARD_MAX_QUERY_CAPTURES).saturating_mul(64),
            exhausted: false,
            bindings: HashMap::new(),
            ordinary_bindings: HashMap::new(),
            first_module_update: HashMap::new(),
            module_names: HashSet::new(),
            conditional_names: HashSet::new(),
            conditional_scope: None,
            possible_directives: None,
            possible_module_contexts: None,
            stringified_annotations: None,
            initial_assignments: HashMap::new(),
            flat_rhs: HashMap::new(),
            iterable_headers: HashMap::new(),
            iterable_prefix_limit: None,
            reads: HashMap::new(),
            local_functions: HashMap::new(),
            receiver_classes: HashMap::new(),
            plain_class_call_stability: HashMap::new(),
            module_import_stability: HashMap::new(),
            comprehensions: HashMap::new(),
            copied_scopes: HashMap::new(),
            has_type_parameters: None,
        }
    }

    pub(super) const fn exhausted(&self) -> bool {
        self.exhausted
    }

    fn possible_directives(&mut self, cancel: &Cancellation) -> Result<bool, AdapterError> {
        if let Some(possible) = self.possible_directives {
            return Ok(possible);
        }
        for start in (0..self.source.len()).step_by(4096) {
            cancel.check()?;
            let end = start.saturating_add(4096 + 7).min(self.source.len());
            let part = &self.source[start..end];
            if part.windows(6).any(|word| word == b"global")
                || part.windows(8).any(|word| word == b"nonlocal")
            {
                self.possible_directives = Some(true);
                return Ok(true);
            }
        }
        self.possible_directives = Some(false);
        Ok(false)
    }

    pub(super) fn refine_directive_effect(
        &mut self,
        root: Node<'_>,
        capture: Node<'_>,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<Option<QueryCandidate>, AdapterError> {
        let write = candidate.syntax == "python.written_store";
        if !self.complete
            || (!write
                && !matches!(
                    candidate.syntax,
                    "python.written_name_load" | "python.augmented_target_load"
                ))
            || !self.possible_directives(cancel)?
        {
            return Ok(None);
        }
        let Some(name) = capture
            .descendant_for_byte_range(candidate.start, candidate.end)
            .filter(|node| {
                node.kind() == "identifier"
                    && node.start_byte() == candidate.start
                    && node.end_byte() == candidate.end
            })
        else {
            return Ok(None);
        };
        if self.conditional_scope.is_none() {
            self.conditional_scope = Some(module_scope::ModuleBindings::build(self, root, cancel)?);
        }
        let Some(scope) = self.conditional_scope.take() else {
            return Ok(None);
        };
        let binding = scope.written_effect_target(self, name, cancel);
        self.conditional_scope = Some(scope);
        let Some((kind, target)) = binding? else {
            return Ok(None);
        };
        candidate.required = true;
        candidate.syntax = match (kind, write) {
            ("global_statement", true) => "python.global_name_write",
            ("global_statement", false) => "python.global_name_read",
            (_, true) => "python.nonlocal_name_write",
            (_, false) => "python.nonlocal_name_read",
        };
        let mut marker = *candidate;
        Self::mark_scope_target(&mut marker, name, target);
        Ok(Some(marker))
    }

    fn mark_scope_target(candidate: &mut QueryCandidate, name: Node<'_>, target: usize) {
        candidate.role = StructuralRole::Signature;
        if target < name.start_byte() {
            candidate.syntax = "python.scope_target_before";
            candidate.start = target;
        } else {
            candidate.syntax = "python.scope_target_after";
            candidate.end = target + name.byte_range().len();
        }
    }

    fn scope_leaves_name_unbound(
        &mut self,
        scope: Node<'_>,
        name: NameKey,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        let id = scope.id();
        if !self.copied_scopes.contains_key(&id) {
            let changes = module_scope::ModuleBindings::copied_scope(self, scope, cancel)?;
            self.copied_scopes
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            self.copied_scopes.insert(id, changes);
        }
        Ok(self.copied_scopes[&id].can_read_original_binding(name))
    }

    fn file_has_type_parameters(
        &mut self,
        root: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        if let Some(present) = self.has_type_parameters {
            return Ok(present);
        }
        let mut walk = root.walk();
        loop {
            if !self.step(cancel)? {
                return Ok(false);
            }
            let node = walk.node();
            if matches!(node.kind(), "class_definition" | "function_definition")
                && node.child_by_field_name("type_parameters").is_some()
            {
                self.has_type_parameters = Some(true);
                return Ok(true);
            }
            if walk.goto_first_child() {
                continue;
            }
            loop {
                if walk.goto_next_sibling() {
                    break;
                }
                if !walk.goto_parent() {
                    self.has_type_parameters = Some(false);
                    return Ok(false);
                }
            }
        }
    }

    /// Certify the written generic binding of an annotation or subscription operand.
    pub(super) fn refine_type_use(
        &mut self,
        root: Node<'_>,
        name: Node<'_>,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<Option<QueryCandidate>, AdapterError> {
        if !self.complete
            || name.kind() != "identifier"
            || (name.start_byte(), name.end_byte()) != (candidate.start, candidate.end)
            || !self.file_has_type_parameters(root, cancel)?
        {
            return Ok(None);
        }
        let written_read = candidate.syntax == "python.written_name_load";
        let mut current = name;
        let mut annotation = false;
        let mut subscription_operand = false;
        let mut key = None;
        while let Some(parent) = current.parent() {
            if !self.step(cancel)? {
                return Ok(None);
            }
            match parent.kind() {
                "type" => annotation = true,
                "subscript" if parent.child_by_field_name("value") != Some(current) => {
                    subscription_operand = true;
                }
                "attribute" if parent.child_by_field_name("attribute") == Some(current) => {
                    return Ok(None);
                }
                "member_type" if parent.named_child(0) != Some(current) => return Ok(None),
                "lambda"
                | "list_comprehension"
                | "set_comprehension"
                | "dictionary_comprehension"
                | "generator_expression"
                | "type_alias_statement" => {
                    return Ok(None);
                }
                "class_definition" | "function_definition" => {
                    let body = parent.child_by_field_name("body") == Some(current);
                    let base = parent.child_by_field_name("superclasses") == Some(current);
                    annotation |= base && subscription_operand;
                    if (!annotation && !subscription_operand) || (written_read && annotation) {
                        return Ok(None);
                    }
                    let key = if let Some(key) = key {
                        key
                    } else {
                        let Some(spelling) = self
                            .source
                            .get(name.byte_range())
                            .filter(|spelling| !spelling.starts_with(b"__"))
                        else {
                            return Ok(None);
                        };
                        let Some(spelling) = spelling_key(spelling, || self.step(cancel))? else {
                            return Ok(None);
                        };
                        key = Some(spelling);
                        spelling
                    };
                    if body && !self.scope_leaves_name_unbound(parent, key, cancel)? {
                        return Ok(None);
                    }
                    if (annotation || body)
                        && let Some(parameters) = parent.child_by_field_name("type_parameters")
                    {
                        let mut cursor = parameters.walk();
                        let mut selected = None;
                        for item in parameters.named_children(&mut cursor) {
                            if !self.step(cancel)? {
                                return Ok(None);
                            }
                            if item.kind() == "comment" {
                                continue;
                            }
                            let Some(binder) =
                                super::python_parameters::type_parameter_binder(item)
                            else {
                                return Ok(None);
                            };
                            let Some(binder_key) = self.key(binder, cancel)? else {
                                return Ok(None);
                            };
                            if binder_key == key && selected.replace(binder).is_some() {
                                return Ok(None);
                            }
                        }
                        if let Some(binder) = selected {
                            if binder == name
                                || (!annotation
                                    && !super::python_written_effects::written_identifier_load(
                                        name, cancel,
                                    )?)
                            {
                                return Ok(None);
                            }
                            candidate.syntax = if annotation {
                                "python.type_parameter_use"
                            } else if written_read {
                                "python.type_parameter_value_read"
                            } else {
                                "python.type_parameter_value"
                            };
                            candidate.required = true;
                            let mut marker = *candidate;
                            Self::mark_scope_target(&mut marker, name, binder.start_byte());
                            return Ok(Some(marker));
                        }
                    }
                }
                _ => {}
            }
            current = parent;
        }
        Ok(None)
    }

    fn step(&mut self, cancel: &Cancellation) -> Result<bool, AdapterError> {
        cancel.check()?;
        let Some(next) = self.remaining.checked_sub(1) else {
            self.exhausted = true;
            return Ok(false);
        };
        self.remaining = next;
        Ok(true)
    }

    fn key(
        &mut self,
        node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<NameKey>, AdapterError> {
        if !self.step(cancel)? || node.is_error() || node.is_missing() || node.has_error() {
            return Ok(None);
        }
        let Some(raw) = self.source.get(node.byte_range()) else {
            return Ok(None);
        };
        spelling_key(raw, || self.step(cancel))
    }

    fn record(&mut self, node: Node<'_>, cancel: &Cancellation) -> Result<(), AdapterError> {
        self.record_origin(node, None, cancel)
    }

    fn record_origin(
        &mut self,
        node: Node<'_>,
        module_update: Option<usize>,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        let Some(key) = self.key(node, cancel)? else {
            // Unknown spelling can normalize to an ASCII Python identifier.
            self.ambiguous = true;
            return Ok(());
        };
        self.bindings
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        let count = self.bindings.entry(key).or_default();
        // Only uniqueness is stored; this is not a reported operation count.
        *count = count.saturating_add(1).min(2);
        if let Some(start) = module_update {
            self.first_module_update
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            self.first_module_update
                .entry(key)
                .and_modify(|first| *first = (*first).min(start))
                .or_insert(start);
        } else {
            self.ordinary_bindings
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            let count = self.ordinary_bindings.entry(key).or_default();
            *count = count.saturating_add(1).min(2);
        }
        Ok(())
    }

    fn target(&mut self, target: Node<'_>, cancel: &Cancellation) -> Result<(), AdapterError> {
        let mut walk = target.walk();
        loop {
            if !self.step(cancel)? {
                return Ok(());
            }
            let node = walk.node();
            let skip = if !node.is_named() {
                false
            } else {
                match node.kind() {
                    "attribute" | "subscript" => true,
                    "identifier" => {
                        self.record(node, cancel)?;
                        true
                    }
                    "as_pattern_target" if node.named_child_count() == 0 => {
                        self.record(node, cancel)?;
                        true
                    }
                    "tuple_pattern"
                    | "list_pattern"
                    | "pattern_list"
                    | "list_splat_pattern"
                    | "dictionary_splat_pattern"
                    | "as_pattern_target" => false,
                    _ => {
                        self.ambiguous = true;
                        true
                    }
                }
            };
            if !skip && walk.goto_first_child() {
                continue;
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

    fn inspect(&mut self, root: Node<'_>, cancel: &Cancellation) -> Result<(), AdapterError> {
        if self.initialized {
            return Ok(());
        }
        self.initialized = true;
        self.available = self.complete
            && root.kind() == "module"
            && root.parent().is_none()
            && (root.start_byte() == 0
                || (root.start_byte() == 3 && self.source.starts_with(b"\xef\xbb\xbf")))
            && root.end_byte() == self.source.len()
            && !root.has_error()
            && !root.is_missing()
            && !root.is_error();
        if !self.available {
            return Ok(());
        }
        let mut walk = root.walk();
        loop {
            if !self.step(cancel)? {
                return Ok(());
            }
            let node = walk.node();
            match node.kind() {
                // Comprehension targets bind their implicit local scope. Keep
                // descending so walrus and dynamic namespace barriers remain.
                "for_in_clause"
                    if node.parent().is_some_and(|parent| {
                        matches!(
                            parent.kind(),
                            "list_comprehension"
                                | "set_comprehension"
                                | "dictionary_comprehension"
                                | "generator_expression"
                        )
                    }) => {}
                "assignment" | "augmented_assignment" | "for_statement" | "for_in_clause" => {
                    if let Some(left) = node.child_by_field_name("left") {
                        if node.kind() == "augmented_assignment"
                            && left.kind() == "identifier"
                            && self.same_module_update(node, cancel)?
                        {
                            self.record_origin(left, Some(node.start_byte()), cancel)?;
                        } else {
                            self.target(left, cancel)?;
                        }
                    } else {
                        self.ambiguous = true;
                    }
                    if node.kind() == "assignment"
                        && node.child_by_field_name("type").is_none()
                        && node
                            .child_by_field_name("right")
                            .is_some_and(|right| right.kind() != "assignment")
                        && let Some(name) = node
                            .child_by_field_name("left")
                            .filter(|name| name.kind() == "identifier")
                        && let Some(key) = self.key(name, cancel)?
                    {
                        if Self::direct_module_assignment(node) {
                            self.module_names
                                .try_reserve(1)
                                .map_err(|_| SinkError::AllocationFailed)?;
                            self.module_names.insert(key);
                            self.initial_assignments
                                .try_reserve(1)
                                .map_err(|_| SinkError::AllocationFailed)?;
                            self.initial_assignments
                                .entry(key)
                                .and_modify(|old| *old = None)
                                .or_insert(Some((name.end_byte(), node.end_byte())));
                        } else if self.conditional_module_assignment(node, cancel)? {
                            self.conditional_names
                                .try_reserve(1)
                                .map_err(|_| SinkError::AllocationFailed)?;
                            self.conditional_names.insert(key);
                        }
                    }
                }
                "named_expression" => {
                    if let Some(name) = node.child_by_field_name("name") {
                        self.target(name, cancel)?;
                    } else {
                        self.ambiguous = true;
                    }
                }
                "function_definition" | "class_definition" => {
                    if let Some(name) = node.child_by_field_name("name") {
                        self.record(name, cancel)?;
                    } else {
                        self.ambiguous = true;
                    }
                }
                "as_pattern" => {
                    if let Some(alias) = node.child_by_field_name("alias") {
                        self.target(alias, cancel)?;
                    }
                }
                "import_statement" | "import_from_statement" | "future_import_statement" => {
                    let mut names = node.walk();
                    for name in node.children_by_field_name("name", &mut names) {
                        if !self.step(cancel)? {
                            return Ok(());
                        }
                        let binder = if name.kind() == "aliased_import" {
                            name.child_by_field_name("alias")
                        } else if name.kind() == "dotted_name" {
                            name.named_child(0)
                        } else {
                            None
                        };
                        if let Some(binder) = binder {
                            self.record(binder, cancel)?;
                        } else {
                            self.ambiguous = true;
                        }
                    }
                }
                "global_statement"
                | "nonlocal_statement"
                | "delete_statement"
                | "match_statement"
                | "except_clause"
                | "type_alias_statement"
                | "wildcard_import"
                | "exec_statement" => self.ambiguous = true,
                "identifier"
                    if self.source.get(node.byte_range()).is_some_and(|raw| {
                        [b"exec".as_slice(), b"eval", b"globals", b"locals", b"vars"].contains(&raw)
                    }) =>
                {
                    self.ambiguous = true;
                }
                _ => {}
            }
            // A nested write conservatively withholds a same-name module binder.
            // Scope-sensitive rebinding and dynamic aliases remain unproven.
            if walk.goto_first_child() {
                continue;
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

    fn same_module_update(
        &mut self,
        mut node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        loop {
            if !self.step(cancel)? {
                return Ok(false);
            }
            let Some(parent) = node.parent() else {
                return Ok(false);
            };
            match parent.kind() {
                "module" => return Ok(true),
                "expression_statement"
                | "block"
                | "for_statement"
                | "while_statement"
                | "if_statement"
                | "elif_clause"
                | "else_clause" => node = parent,
                _ => return Ok(false),
            }
        }
    }

    fn admitted_assignment(&self, assignment: Node<'_>, key: NameKey) -> bool {
        self.module_names.contains(&key)
            && self.ordinary_bindings.get(&key) == Some(&1)
            && self.bindings.get(&key)
                == Some(&if self.first_module_update.contains_key(&key) {
                    2
                } else {
                    1
                })
            && self.first_module_update.get(&key).is_none_or(|first| {
                // The update is a use/write of the existing lexical slot. Its
                // source order is evidence, never proof that execution reaches it.
                *first >= assignment.end_byte()
            })
    }

    fn flat_rhs(&mut self, owner: Node<'_>, cancel: &Cancellation) -> Result<bool, AdapterError> {
        if let Some(valid) = self.flat_rhs.get(&owner.id()).copied() {
            return Ok(valid);
        }
        let Some(rhs) = owner.child_by_field_name("right") else {
            return Ok(false);
        };
        let valid = self.flat_expression(rhs, cancel)?;
        self.flat_rhs
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        self.flat_rhs.insert(owner.id(), valid);
        Ok(valid)
    }

    fn flat_expression(
        &mut self,
        rhs: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        let mut valid = true;
        let mut walk = rhs.walk();
        loop {
            if !self.step(cancel)? {
                return Ok(false);
            }
            let node = walk.node();
            if node.is_missing()
                || node.is_error()
                || node.has_error()
                || (node.is_named()
                    && !matches!(
                        node.kind(),
                        "identifier"
                            | "integer"
                            | "float"
                            | "binary_operator"
                            | "unary_operator"
                            | "parenthesized_expression"
                    ))
                || (!node.is_named()
                    && !matches!(
                        node.kind(),
                        "+" | "-"
                            | "*"
                            | "/"
                            | "//"
                            | "%"
                            | "**"
                            | "~"
                            | "&"
                            | "|"
                            | "^"
                            | "<<"
                            | ">>"
                            | "("
                            | ")"
                    ))
            {
                valid = false;
                break;
            }
            if walk.goto_first_child() {
                continue;
            }
            loop {
                if walk.goto_next_sibling() {
                    break;
                }
                if !walk.goto_parent() {
                    return Ok(valid);
                }
            }
        }
        Ok(valid)
    }

    fn iterable_header(
        &mut self,
        owner: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<usize>, AdapterError> {
        if let Some(end) = self.iterable_headers.get(&owner.id()).copied() {
            return Ok(end);
        }
        let selected = self.inspect_iterable_header(owner, cancel)?;
        self.iterable_headers
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        self.iterable_headers.insert(owner.id(), selected);
        Ok(selected)
    }

    fn iterable_prefix_limit(
        &mut self,
        cancel: &Cancellation,
    ) -> Result<Option<usize>, AdapterError> {
        if let Some(limit) = self.iterable_prefix_limit {
            return Ok(Some(limit));
        }
        let raw = self.source;
        let mut quote = None;
        let mut comment = false;
        for (chunk_index, chunk) in raw.chunks(64).enumerate() {
            if !self.step(cancel)? {
                return Ok(None);
            }
            let start = chunk_index * 64;
            for (offset, byte) in chunk.iter().enumerate() {
                let at = start + offset;
                if comment {
                    if *byte == b'\n' {
                        comment = false;
                    }
                    continue;
                }
                if quote.is_none() && *byte == b'#' {
                    comment = true;
                    continue;
                }
                let tail = &raw[at..];
                let quoted = matches!(byte, b'\'' | b'"');
                let f_string = quote.is_none()
                    && quoted
                    && (at
                        .checked_sub(1)
                        .and_then(|index| raw.get(index))
                        .is_some_and(|byte| matches!(byte, b'f' | b'F'))
                        || (at
                            .checked_sub(1)
                            .and_then(|index| raw.get(index))
                            .is_some_and(|byte| matches!(byte, b'r' | b'R'))
                            && at
                                .checked_sub(2)
                                .and_then(|index| raw.get(index))
                                .is_some_and(|byte| matches!(byte, b'f' | b'F'))));
                if *byte == b'\\'
                    || (quote.is_none()
                        && (tail.starts_with(&[34, 34, 34]) || tail.starts_with(&[39, 39, 39])))
                    || f_string
                    || (*byte == b'\n' && quote.is_some())
                {
                    self.iterable_prefix_limit = Some(at);
                    return Ok(Some(at));
                }
                if quoted {
                    if quote == Some(*byte) {
                        quote = None;
                    } else if quote.is_none() {
                        quote = Some(*byte);
                    }
                }
            }
        }
        self.iterable_prefix_limit = Some(raw.len());
        Ok(Some(raw.len()))
    }

    fn inspect_iterable_header(
        &mut self,
        owner: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<usize>, AdapterError> {
        if !self.step(cancel)?
            || owner.kind() != "for_statement"
            || owner
                .parent()
                .is_none_or(|parent| parent.kind() != "module")
            || owner.child(0).is_none_or(|token| token.kind() != "for")
        {
            return Ok(None);
        }
        let Some(limit) = self.iterable_prefix_limit(cancel)? else {
            return Ok(None);
        };
        let start = owner.start_byte();
        let bom_start = start == 3 && self.source.starts_with(b"\xef\xbb\xbf");
        if start > limit || (start != 0 && !bom_start && self.source.get(start - 1) != Some(&b'\n'))
        {
            return Ok(None);
        }
        let Some(target) = owner
            .child_by_field_name("left")
            .filter(|node| node.kind() == "identifier")
        else {
            return Ok(None);
        };
        let Some(call) = owner
            .child_by_field_name("right")
            .filter(|node| node.kind() == "call")
        else {
            return Ok(None);
        };
        let Some(function) = call
            .child_by_field_name("function")
            .filter(|node| node.kind() == "identifier")
        else {
            return Ok(None);
        };
        if self.key(target, cancel)?.is_none() || self.key(function, cancel)?.is_none() {
            return Ok(None);
        }
        let Some(arguments) = call.child_by_field_name("arguments") else {
            return Ok(None);
        };
        let mut walk = arguments.walk();
        for argument in arguments.named_children(&mut walk) {
            if !self.flat_expression(argument, cancel)? {
                return Ok(None);
            }
        }
        let mut children = owner.walk();
        let mut header_end = None;
        for child in owner.children(&mut children) {
            if !self.step(cancel)? {
                return Ok(None);
            }
            if child.kind() == ":" {
                header_end = Some(child.end_byte());
                break;
            }
        }
        let Some(end) = header_end else {
            return Ok(None);
        };
        let Some(header) = self.source.get(owner.start_byte()..end) else {
            return Ok(None);
        };
        // The independent lowering lexer proves one complete physical header.
        // Continuations and comments cannot borrow its positional-operand proof.
        for chunk in header.chunks(64) {
            if !self.step(cancel)?
                || chunk
                    .iter()
                    .any(|byte| matches!(byte, b'\r' | b'\n' | b'\\' | b'#'))
            {
                return Ok(None);
            }
        }
        Ok(Some(end))
    }

    fn read_target(
        &mut self,
        root: Node<'_>,
        node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<(usize, usize)>, AdapterError> {
        self.inspect(root, cancel)?;
        if !self.available || self.ambiguous || node.kind() != "identifier" {
            return Ok(None);
        }
        if let Some(target) = self.reads.get(&node.id()).copied() {
            return Ok(target);
        }
        let mut current = node;
        let (owner, iterable) = loop {
            if !self.step(cancel)? {
                return Ok(None);
            }
            let Some(parent) = current.parent() else {
                return Ok(None);
            };
            if parent.kind() == "assignment" && parent.child_by_field_name("right") == Some(current)
            {
                break (parent, false);
            }
            if parent.kind() == "argument_list"
                && let Some(call) = parent.parent().filter(|call| call.kind() == "call")
                && call.child_by_field_name("arguments") == Some(parent)
                && let Some(owner) = call.parent().filter(|owner| {
                    owner.kind() == "for_statement"
                        && owner.child_by_field_name("right") == Some(call)
                })
            {
                break (owner, true);
            }
            if !matches!(
                parent.kind(),
                "binary_operator" | "unary_operator" | "parenthesized_expression"
            ) {
                return Ok(None);
            }
            current = parent;
        };
        let context = if iterable {
            self.iterable_header(owner, cancel)?.is_some()
        } else if Self::direct_module_assignment(owner)
            && owner.child_by_field_name("type").is_none()
            && let Some(owner_name) = owner
                .child_by_field_name("left")
                .filter(|name| name.kind() == "identifier")
            && let Some(owner_key) = self.key(owner_name, cancel)?
            && self.admitted_assignment(owner, owner_key)
        {
            self.flat_rhs(owner, cancel)?
        } else {
            false
        };
        let selected = if context
            && let Some(key) = self.key(node, cancel)?
            && self.module_names.contains(&key)
            && self.ordinary_bindings.get(&key) == Some(&1)
            && self.bindings.get(&key)
                == Some(&if self.first_module_update.contains_key(&key) {
                    2
                } else {
                    1
                })
            && let Some(target) = self.initial_assignments.get(&key).copied().flatten()
            && target.1 <= owner.start_byte()
            && self
                .first_module_update
                .get(&key)
                .is_none_or(|first| *first >= target.1)
        {
            Some(target)
        } else {
            None
        };
        self.reads
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        self.reads.insert(node.id(), selected);
        Ok(selected)
    }

    fn direct_module_assignment(node: Node<'_>) -> bool {
        node.parent()
            .filter(|statement| statement.kind() == "expression_statement")
            .and_then(|statement| statement.parent())
            .is_some_and(|root| root.kind() == "module")
    }

    fn direct_module_initializer(assignment: Node<'_>) -> bool {
        Self::direct_module_assignment(assignment)
            && assignment
                .child_by_field_name("right")
                .is_some_and(|right| right.kind() != "assignment")
    }

    fn conditional_module_assignment(
        &mut self,
        mut node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        let mut conditional = false;
        while let Some(parent) = node.parent() {
            if !self.step(cancel)? {
                return Ok(false);
            }
            match parent.kind() {
                "module" => return Ok(conditional),
                "if_statement" | "elif_clause" | "else_clause" => conditional = true,
                "expression_statement" | "block" => {}
                // A loop/try and every lexical scope need their own proof.
                _ => return Ok(false),
            }
            node = parent;
        }
        Ok(false)
    }

    fn admitted_conditional_assignment(
        &mut self,
        root: Node<'_>,
        assignment: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        self.inspect(root, cancel)?;
        if !self.available
            || !self.conditional_module_assignment(assignment, cancel)?
            || assignment.child_by_field_name("type").is_some()
            || assignment
                .child_by_field_name("right")
                .is_none_or(|right| right.kind() == "assignment")
        {
            return Ok(false);
        }
        let Some(name) = assignment
            .child_by_field_name("left")
            .filter(|name| name.kind() == "identifier")
        else {
            return Ok(false);
        };
        let Some(key) = self.key(name, cancel)? else {
            return Ok(false);
        };
        if self.conditional_scope.is_none() {
            self.conditional_scope = Some(module_scope::ModuleBindings::build(self, root, cancel)?);
        }
        Ok(self
            .conditional_scope
            .as_ref()
            .is_some_and(|scope| scope.is_unique(key)))
    }

    fn evaluation_scope<'tree>(
        &mut self,
        node: Node<'tree>,
        cancel: &Cancellation,
    ) -> Result<Option<EvaluationScope<'tree>>, AdapterError> {
        self.evaluation_scope_with_headers(node, false, cancel)
    }

    fn evaluation_scope_with_headers<'tree>(
        &mut self,
        mut node: Node<'tree>,
        include_headers: bool,
        cancel: &Cancellation,
    ) -> Result<Option<EvaluationScope<'tree>>, AdapterError> {
        let mut in_for_iterable = false;
        while let Some(parent) = node.parent() {
            if !self.step(cancel)? {
                return Ok(None);
            }
            match parent.kind() {
                "module" => return Ok(Some(EvaluationScope::Module)),
                "function_definition" | "lambda"
                    if include_headers
                        && parent.child_by_field_name("parameters") == Some(node) => {}
                "class_definition"
                    if include_headers
                        && parent.child_by_field_name("type_parameters").is_none()
                        && parent.child_by_field_name("superclasses") == Some(node) => {}
                "typed_parameter" if include_headers => return Ok(None),
                "default_parameter" | "typed_default_parameter"
                    if include_headers && parent.child_by_field_name("value") != Some(node) =>
                {
                    return Ok(None);
                }
                "function_definition" => {
                    return Ok((parent.child_by_field_name("body") == Some(node))
                        .then_some(EvaluationScope::Function(parent)));
                }
                "class_definition" | "lambda" | "type_alias_statement" => return Ok(None),
                "assignment" if parent.child_by_field_name("type") == Some(node) => {
                    return Ok(None);
                }
                // Only the leftmost iterable is evaluated by the outer function.
                "list_comprehension"
                | "set_comprehension"
                | "dictionary_comprehension"
                | "generator_expression"
                    if !in_for_iterable
                        || !super::python_written_effects::first_comprehension_clause(
                            parent,
                            node,
                            || self.step(cancel),
                        )? =>
                {
                    return Ok(Some(EvaluationScope::Comprehension(parent)));
                }
                _ => {}
            }
            in_for_iterable = parent.kind() == "for_in_clause"
                && parent.child_by_field_name("right") == Some(node);
            node = parent;
        }
        Ok(None)
    }

    fn local_owner<'tree>(
        &mut self,
        node: Node<'tree>,
        cancel: &Cancellation,
    ) -> Result<Option<Node<'tree>>, AdapterError> {
        Ok(match self.evaluation_scope(node, cancel)? {
            Some(EvaluationScope::Function(function)) => Some(function),
            _ => None,
        })
    }

    fn named_assignment_owner<'tree>(
        &mut self,
        root: Node<'_>,
        mut node: Node<'tree>,
        key: NameKey,
        cancel: &Cancellation,
    ) -> Result<Option<(Node<'tree>, bool)>, AdapterError> {
        let mut in_comprehension = false;
        while let Some(parent) = node.parent() {
            if !self.step(cancel)? {
                return Ok(None);
            }
            match parent.kind() {
                "function_definition" => {
                    return Ok((parent.child_by_field_name("body") == Some(node))
                        .then_some((parent, in_comprehension)));
                }
                "class_definition" | "lambda" | "type_alias_statement" => return Ok(None),
                "for_in_clause" if parent.child_by_field_name("right") == Some(node) => {
                    return Ok(None);
                }
                "list_comprehension"
                | "set_comprehension"
                | "dictionary_comprehension"
                | "generator_expression" => {
                    self.cache_comprehension(root, parent, cancel)?;
                    if self
                        .comprehensions
                        .get(&parent.id())
                        .and_then(Option::as_ref)
                        .is_none_or(|names| names.contains_key(&key))
                    {
                        // A named expression cannot rebind a comprehension's iteration name.
                        return Ok(None);
                    }
                    in_comprehension = true;
                }
                _ => {}
            }
            node = parent;
        }
        Ok(None)
    }

    pub(super) fn lexical_identifier_at<'tree>(
        capture: Node<'tree>,
        candidate: &QueryCandidate,
    ) -> Option<Node<'tree>> {
        capture
            .descendant_for_byte_range(candidate.start, candidate.end)
            .filter(|node| {
                node.kind() == "identifier"
                    && node.start_byte() == candidate.start
                    && node.end_byte() == candidate.end
                    && node
                        .parent()
                        .is_none_or(|parent| parent.kind() != "attribute")
            })
    }

    fn inspect_comprehension(
        &mut self,
        root: Node<'_>,
        scope: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<ComprehensionBindings>, AdapterError> {
        if !self.complete
            || root.kind() != "module"
            || root.end_byte() != self.source.len()
            || root.has_error()
        {
            return Ok(None);
        }
        let source = self.source;
        let mut binders = ComprehensionBindings::new();
        let mut uncertain = false;
        let mut children = scope.walk();
        for clause in scope.named_children(&mut children) {
            if !self.step(cancel)? {
                return Ok(None);
            }
            if clause.kind() != "for_in_clause" {
                continue;
            }
            super::python_written_effects::record(clause, source, cancel, &mut |candidate| {
                let Some(name) = Self::lexical_identifier_at(clause, &candidate) else {
                    return Ok(());
                };
                let Some(key) = self.key(name, cancel)? else {
                    uncertain = true;
                    return Ok(());
                };
                if source
                    .get(name.byte_range())
                    .is_some_and(|raw| raw.starts_with(b"__") && !raw.ends_with(b"__"))
                {
                    // Raw names may alias an explicitly mangled spelling inside a class.
                    let mut ancestor = scope.parent();
                    while let Some(parent) = ancestor {
                        if !self.step(cancel)? || parent.kind() == "class_definition" {
                            uncertain = true;
                            return Ok(());
                        }
                        ancestor = parent.parent();
                    }
                }
                binders
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                binders
                    .entry(key)
                    .and_modify(|previous| *previous = None)
                    .or_insert(Some(name.start_byte()));
                Ok(())
            })?;
            if uncertain {
                return Ok(None);
            }
        }
        Ok(Some(binders))
    }

    fn cache_comprehension(
        &mut self,
        root: Node<'_>,
        scope: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        if !self.comprehensions.contains_key(&scope.id()) {
            let bindings = self.inspect_comprehension(root, scope, cancel)?;
            self.comprehensions
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            self.comprehensions.insert(scope.id(), bindings);
        }
        Ok(())
    }

    fn comprehension_binding(
        &mut self,
        root: Node<'_>,
        name: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<Option<usize>>, AdapterError> {
        if name.kind() != "identifier" {
            return Ok(None);
        }
        let Some(EvaluationScope::Comprehension(scope)) = self.evaluation_scope(name, cancel)?
        else {
            return Ok(None);
        };
        self.cache_comprehension(root, scope, cancel)?;
        let Some(key) = self.key(name, cancel)? else {
            return Ok(None);
        };
        Ok(self
            .comprehensions
            .get(&scope.id())
            .and_then(Option::as_ref)
            .and_then(|names| names.get(&key))
            .copied())
    }

    fn enclosing_assignment_in_comprehension(
        &mut self,
        root: Node<'_>,
        name: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<usize>, AdapterError> {
        if name.kind() != "identifier" {
            return Ok(None);
        }
        let Some(EvaluationScope::Comprehension(author)) = self.evaluation_scope(name, cancel)?
        else {
            return Ok(None);
        };
        let Some(key) = self.key(name, cancel)? else {
            return Ok(None);
        };
        let Some((function, true)) = self.named_assignment_owner(root, name, key, cancel)? else {
            return Ok(None);
        };
        self.cache_locals(root, function, cancel)?;
        let Some((start, _)) = self
            .local_functions
            .get(&function.id())
            .and_then(Option::as_ref)
            .and_then(|locals| locals.proof.unique_written_assignment(key))
        else {
            return Ok(None);
        };
        let Some(end) = start.checked_add(name.end_byte() - name.start_byte()) else {
            return Ok(None);
        };
        let Some(binder) = root.descendant_for_byte_range(start, end).filter(|binder| {
            binder.kind() == "identifier"
                && binder.byte_range() == (start..end)
                && binder.parent().is_some_and(|parent| {
                    parent.kind() == "named_expression"
                        && parent.child_by_field_name("name") == Some(*binder)
                })
        }) else {
            return Ok(None);
        };
        Ok(matches!(
            self.evaluation_scope(binder, cancel)?,
            Some(EvaluationScope::Comprehension(scope)) if scope == author
        )
        .then_some(start))
    }

    fn callee_binding_in_comprehension(
        &mut self,
        root: Node<'_>,
        name: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<CapturedBinding>, AdapterError> {
        if name.kind() != "identifier"
            || !name.parent().is_some_and(|call| {
                call.kind() == "call" && call.child_by_field_name("function") == Some(name)
            })
        {
            return Ok(None);
        }
        let Some(key) = self.key(name, cancel)? else {
            return Ok(None);
        };
        let Some((function, true)) = self.named_assignment_owner(root, name, key, cancel)? else {
            return Ok(None);
        };
        self.cache_locals(root, function, cancel)?;
        let Some(locals) = self
            .local_functions
            .get(&function.id())
            .and_then(Option::as_ref)
        else {
            return Ok(None);
        };
        if let Some(start) = locals.proof.written_formal(key) {
            return Ok(Some(CapturedBinding::Formal(start)));
        }
        let Some(callable) = locals.proof.written_local_callable(key) else {
            return Ok(None);
        };
        let undeleted = locals.proof.local_binding_is_not_deleted(key);
        let direct = undeleted && callable.direct_dispatch(self, name, cancel)?;
        let static_dispatch = direct && self.callable_has_no_nonlocal_write(root, key, cancel)?;
        Ok(Some(CapturedBinding::Callable {
            start: callable.name_start,
            static_dispatch,
            direct: true,
        }))
    }

    pub(super) fn refine_comprehension(
        &mut self,
        root: Node<'_>,
        name: Node<'_>,
        role: StructuralRole,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<Option<bool>, AdapterError> {
        if !matches!(
            role,
            StructuralRole::Scope | StructuralRole::Reference | StructuralRole::Call
        ) {
            return Ok(None);
        }
        let (binding, reference, call) =
            if let Some(binding) = self.comprehension_binding(root, name, cancel)? {
                (
                    binding,
                    "python.comprehension_read",
                    "python.local_call_unavailable",
                )
            } else if let Some(binding) =
                self.enclosing_assignment_in_comprehension(root, name, cancel)?
            {
                (
                    Some(binding),
                    "python.enclosing_assignment_read",
                    "python.local_call_unavailable",
                )
            } else {
                match self.callee_binding_in_comprehension(root, name, cancel)? {
                    Some(CapturedBinding::Formal(start)) => (
                        Some(start),
                        "python.comprehension_formal_read",
                        "python.parameter_callee",
                    ),
                    Some(CapturedBinding::Callable {
                        start,
                        static_dispatch,
                        ..
                    }) => {
                        let call = if static_dispatch {
                            "python.comprehension_local_callable"
                        } else {
                            "python.local_call_unavailable"
                        };
                        (Some(start), "python.comprehension_callable_read", call)
                    }
                    _ => return Ok(None),
                }
            };
        if role == StructuralRole::Call {
            candidate.syntax = call;
            candidate.required = true;
            return Ok(Some(true));
        }
        if binding == Some(name.start_byte()) {
            return Ok(Some(false));
        }
        if !super::python_written_effects::written_identifier_load(name, cancel)? {
            return Ok(None);
        }
        candidate.required = true;
        match (role, binding) {
            (StructuralRole::Reference, Some(_)) => candidate.syntax = reference,
            (StructuralRole::Reference, None) => {
                candidate.syntax = "python.local_binding_unavailable"
            }
            (StructuralRole::Scope, Some(start)) => Self::mark_scope_target(candidate, name, start),
            _ => return Ok(Some(false)),
        }
        Ok(Some(true))
    }

    pub(super) fn refine_comprehension_read(
        &mut self,
        root: Node<'_>,
        name: Node<'_>,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        match self.comprehension_binding(root, name, cancel)? {
            None if self
                .enclosing_assignment_in_comprehension(root, name, cancel)?
                .is_some() =>
            {
                candidate.syntax = "python.enclosing_assignment_value_read";
                candidate.required = true;
                Ok(true)
            }
            None => {
                candidate.syntax = match self.callee_binding_in_comprehension(root, name, cancel)? {
                    Some(CapturedBinding::Formal(_)) => "python.comprehension_formal_value_read",
                    Some(CapturedBinding::Callable { .. }) => {
                        "python.comprehension_callable_value_read"
                    }
                    _ => return Ok(false),
                };
                candidate.required = true;
                Ok(true)
            }
            Some(None) => Ok(true),
            Some(Some(_)) => {
                candidate.syntax = "python.comprehension_value_read";
                candidate.required = true;
                Ok(true)
            }
        }
    }

    pub(super) fn refine_binding_write(
        &mut self,
        root: Node<'_>,
        capture: Node<'_>,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
        emit: &mut impl FnMut(QueryCandidate) -> Result<(), AdapterError>,
    ) -> Result<(), AdapterError> {
        if !matches!(
            capture.kind(),
            "for_in_clause"
                | "for_statement"
                | "assignment"
                | "augmented_assignment"
                | "with_item"
                | "named_expression"
                | "except_clause"
                | "case_clause"
        ) {
            return Ok(());
        }
        // The write walker also emits attribute names, which belong to the receiver.
        let Some(name) = Self::lexical_identifier_at(capture, candidate) else {
            return Ok(());
        };
        let direct = capture.kind() == "assignment" && Self::direct_module_assignment(capture);
        let module = (direct
            || matches!(
                capture.kind(),
                "with_item" | "named_expression" | "except_clause" | "for_statement"
            ))
            && matches!(
                self.evaluation_scope(name, cancel)?,
                Some(EvaluationScope::Module)
            );
        let (declaration, definition, write) = if module {
            let Some(binding) = self.module_context_slot(root, name, cancel)? else {
                return Ok(());
            };
            if binding.name_start != name.start_byte() {
                if capture.kind() == "for_statement" {
                    let mut marker = *candidate;
                    Self::mark_scope_target(&mut marker, name, binding.name_start);
                    marker.required = true;
                    emit(marker)?;
                    candidate.syntax = "python.module_context_write";
                    candidate.required = true;
                }
                return Ok(());
            }
            if direct {
                candidate.syntax = "python.module_context_write";
                return Ok(());
            }
            (
                "python.module_context_variable",
                "python.module_context_variable_name",
                "python.module_context_write",
            )
        } else if capture.kind() == "for_in_clause" {
            if self.comprehension_binding(root, name, cancel)? != Some(Some(name.start_byte())) {
                return Ok(());
            }
            (
                "python.comprehension_variable",
                "python.comprehension_variable_name",
                "python.comprehension_write",
            )
        } else {
            let Some(key) = self.key(name, cancel)? else {
                return Ok(());
            };
            let owner = if capture.kind() == "named_expression" {
                self.named_assignment_owner(root, name, key, cancel)?
            } else {
                self.local_owner(name, cancel)?
                    .map(|function| (function, false))
            };
            let Some((function, in_comprehension)) = owner else {
                return Ok(());
            };
            self.cache_locals(root, function, cancel)?;
            let Some(locals) = self
                .local_functions
                .get(&function.id())
                .and_then(Option::as_ref)
            else {
                return Ok(());
            };
            if matches!(
                capture.kind(),
                "assignment"
                    | "augmented_assignment"
                    | "for_statement"
                    | "with_item"
                    | "except_clause"
                    | "case_clause"
            ) && let Some(first) = locals.proof.repeated_assignment(key)
            {
                if first != name.start_byte() {
                    let mut marker = *candidate;
                    Self::mark_scope_target(&mut marker, name, first);
                    marker.required = true;
                    emit(marker)?;
                    candidate.syntax = "python.rebound_local_write";
                    candidate.required = true;
                    return Ok(());
                }
                (
                    "python.rebound_local_variable",
                    "python.local_variable_name",
                    "python.rebound_local_initial_write",
                )
            } else if capture.kind() == "for_statement" {
                if locals.proof.unique_local_iteration(key) != Some(name.start_byte()) {
                    return Ok(());
                }
                (
                    "python.local_iteration_variable",
                    "python.local_iteration_variable_name",
                    "python.local_iteration_write",
                )
            } else {
                if locals.assignments.contains_key(&key)
                    || locals
                        .proof
                        .unique_written_assignment(key)
                        .map(|(start, _)| start)
                        != Some(name.start_byte())
                {
                    return Ok(());
                }
                if self.possible_directives(cancel)? && self.conditional_scope.is_none() {
                    self.conditional_scope =
                        Some(module_scope::ModuleBindings::build(self, root, cancel)?);
                }
                if self
                    .conditional_scope
                    .as_ref()
                    .is_some_and(|scope| scope.defines_directive_slot(capture))
                {
                    return Ok(());
                }
                if in_comprehension {
                    (
                        "python.enclosing_assignment_variable",
                        "python.local_variable_name",
                        "python.enclosing_assignment_write",
                    )
                } else {
                    (
                        "python.local_variable",
                        "python.local_variable_name",
                        "python.local_assignment_write",
                    )
                }
            }
        };
        candidate.syntax = write;
        candidate.required = true;
        emit(QueryCandidate {
            syntax: declaration,
            role: StructuralRole::Declaration,
            ..*candidate
        })?;
        emit(QueryCandidate {
            syntax: definition,
            role: StructuralRole::Definition,
            ..*candidate
        })
    }

    pub(super) fn refine_import_bindings(
        &mut self,
        root: Node<'_>,
        statement: Node<'_>,
        cancel: &Cancellation,
        emit: &mut impl FnMut(QueryCandidate) -> Result<(), AdapterError>,
    ) -> Result<(), AdapterError> {
        let function = self.local_owner(statement, cancel)?;
        if let Some(function) = function {
            self.cache_locals(root, function, cancel)?;
        } else {
            if !self.complete || statement.kind() != "import_from_statement" {
                return Ok(());
            }
            if self.conditional_scope.is_none() {
                self.conditional_scope =
                    Some(module_scope::ModuleBindings::build(self, root, cancel)?);
            }
        }
        let mut names = statement.walk();
        for imported in statement.children_by_field_name("name", &mut names) {
            if !self.step(cancel)? {
                return Ok(());
            }
            let Some(name) = super::python_import_binder(imported) else {
                continue;
            };
            let Some(key) = self.key(name, cancel)? else {
                continue;
            };
            let (binding, declaration, definition) = if let Some(function) = function {
                let binding = self
                    .local_functions
                    .get(&function.id())
                    .and_then(Option::as_ref)
                    .and_then(|locals| locals.proof.unique_written_import(key))
                    .map(|(start, _)| start);
                (
                    binding,
                    "python.local_variable",
                    "python.local_variable_name",
                )
            } else {
                let binding = self
                    .conditional_scope
                    .as_ref()
                    .and_then(|scope| scope.preceding_import(key, statement.end_byte()));
                (
                    binding,
                    "python.module_context_variable",
                    "python.module_context_variable_name",
                )
            };
            if binding != Some(name.start_byte()) {
                continue;
            }
            // The local slot is separate from the import's provider identity.
            let declaration = QueryCandidate {
                start: name.start_byte(),
                end: name.end_byte(),
                role: StructuralRole::Declaration,
                syntax: declaration,
                required: true,
                native_depth: 0,
            };
            emit(declaration)?;
            emit(QueryCandidate {
                role: StructuralRole::Definition,
                syntax: definition,
                ..declaration
            })?;
        }
        Ok(())
    }

    fn annotation_header<'tree>(
        &mut self,
        mut node: Node<'tree>,
        cancel: &Cancellation,
    ) -> Result<Option<Node<'tree>>, AdapterError> {
        while let Some(parent) = node.parent() {
            if !self.step(cancel)? {
                return Ok(None);
            }
            match parent.kind() {
                "type" | "generic_type" | "type_parameter" | "union_type" | "member_type"
                | "splat_type" => node = parent,
                "binary_operator"
                    if parent
                        .child_by_field_name("operator")
                        .is_some_and(|op| op.kind() == "|") =>
                {
                    node = parent;
                }
                "typed_parameter" | "typed_default_parameter"
                    if parent.child_by_field_name("type") == Some(node) =>
                {
                    return Ok(parent
                        .parent()
                        .filter(|parameters| parameters.kind() == "parameters")
                        .and_then(|parameters| {
                            parameters.parent().filter(|function| {
                                function.kind() == "function_definition"
                                    && function.child_by_field_name("parameters")
                                        == Some(parameters)
                            })
                        }));
                }
                "function_definition"
                    if parent.child_by_field_name("return_type") == Some(node) =>
                {
                    return Ok(Some(parent));
                }
                _ => return Ok(None),
            }
        }
        Ok(None)
    }

    fn refine_union_annotation_import(
        &mut self,
        root: Node<'_>,
        name: Node<'_>,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        if !self.complete || name.kind() != "identifier" {
            return Ok(false);
        }
        let union_arm = name.parent().is_some_and(|parent| {
            (parent.kind() == "type"
                && parent
                    .parent()
                    .is_some_and(|node| node.kind() == "union_type"))
                || (parent.kind() == "binary_operator"
                    && parent
                        .child_by_field_name("operator")
                        .is_some_and(|op| op.kind() == "|"))
        });
        if !union_arm {
            return Ok(false);
        }
        let Some(function) = self.annotation_header(name, cancel)? else {
            return Ok(false);
        };
        if function.parent() != Some(root)
            || function.child_by_field_name("type_parameters").is_some()
            || self.stringified_annotations(root, cancel)?
        {
            return Ok(false);
        }
        let Some(key) = self.key(name, cancel)? else {
            return Ok(false);
        };
        if self.conditional_scope.is_none() {
            self.conditional_scope = Some(module_scope::ModuleBindings::build(self, root, cancel)?);
        }
        let Some(start) = self
            .conditional_scope
            .as_ref()
            .and_then(|scope| scope.preceding_import(key, name.start_byte()))
        else {
            return Ok(false);
        };
        candidate.role = StructuralRole::Signature;
        candidate.syntax = "python.union_annotation_import_target";
        candidate.start = start;
        candidate.required = true;
        Ok(true)
    }

    fn stringified_annotations(
        &mut self,
        root: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        if let Some(stringified) = self.stringified_annotations {
            return Ok(stringified);
        }
        let mut children = root.walk();
        for statement in root.named_children(&mut children) {
            if !self.step(cancel)? {
                return Ok(true);
            }
            if statement.kind() != "future_import_statement" {
                continue;
            }
            let mut names = statement.walk();
            for name in statement.children_by_field_name("name", &mut names) {
                if !self.step(cancel)? {
                    return Ok(true);
                }
                let imported = if name.kind() == "aliased_import" {
                    name.child_by_field_name("name")
                } else {
                    Some(name)
                };
                if imported
                    .is_some_and(|node| self.source.get(node.byte_range()) == Some(b"annotations"))
                {
                    self.stringified_annotations = Some(true);
                    return Ok(true);
                }
            }
        }
        self.stringified_annotations = Some(false);
        Ok(false)
    }

    fn refine_import_annotation(
        &mut self,
        root: Node<'_>,
        name: Node<'_>,
        role: StructuralRole,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<Option<bool>, AdapterError> {
        if !matches!(role, StructuralRole::Scope | StructuralRole::Reference)
            || name.kind() != "identifier"
            || !name.parent().is_some_and(|parent| {
                matches!(parent.kind(), "type" | "generic_type" | "splat_type")
            })
            || !super::python_written_effects::written_identifier_load(name, cancel)?
        {
            return Ok(None);
        }
        let Some(function) = self.annotation_header(name, cancel)? else {
            return Ok(None);
        };
        if function.child_by_field_name("type_parameters").is_some() {
            return Ok(None);
        }
        let Some(owner) = self.local_owner(function, cancel)? else {
            return Ok(None);
        };
        let Some(key) = self.key(name, cancel)? else {
            return Ok(None);
        };
        self.cache_locals(root, owner, cancel)?;
        let Some((start, end)) = self
            .local_functions
            .get(&owner.id())
            .and_then(Option::as_ref)
            .and_then(|locals| locals.proof.unique_written_import(key))
        else {
            return Ok(None);
        };
        if end > name.start_byte() || self.stringified_annotations(root, cancel)? {
            return Ok(None);
        }
        if role == StructuralRole::Scope {
            Self::mark_scope_target(candidate, name, start);
        } else {
            candidate.syntax = "python.import_annotation_read";
        }
        candidate.required = true;
        Ok(Some(true))
    }

    pub(super) fn refine_annotation_declaration(
        &mut self,
        root: Node<'_>,
        assignment: Node<'_>,
        cancel: &Cancellation,
        emit: &mut impl FnMut(QueryCandidate) -> Result<(), AdapterError>,
    ) -> Result<(), AdapterError> {
        if assignment.child_by_field_name("right").is_some()
            || assignment.child_by_field_name("type").is_none()
        {
            return Ok(());
        }
        let Some(name) = assignment
            .child_by_field_name("left")
            .filter(|node| node.kind() == "identifier")
        else {
            return Ok(());
        };
        let Some(owner) = self.local_owner(name, cancel)? else {
            return Ok(());
        };
        let Some(key) = self.key(name, cancel)? else {
            return Ok(());
        };
        self.cache_locals(root, owner, cancel)?;
        let first = self
            .local_functions
            .get(&owner.id())
            .and_then(Option::as_ref)
            .and_then(|locals| locals.proof.repeated_assignment(key));
        if first != Some(name.start_byte()) {
            return Ok(());
        }
        let declaration = QueryCandidate {
            start: name.start_byte(),
            end: name.end_byte(),
            role: StructuralRole::Declaration,
            syntax: "python.rebound_local_variable",
            required: true,
            native_depth: 0,
        };
        emit(declaration)?;
        emit(QueryCandidate {
            role: StructuralRole::Definition,
            syntax: "python.local_variable_name",
            ..declaration
        })
    }

    fn inspect_locals(
        &mut self,
        root: Node<'_>,
        function: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<FunctionLocals>, AdapterError> {
        if !self.complete
            || root.kind() != "module"
            || root.parent().is_some()
            || (root.start_byte() != 0
                && !(root.start_byte() == 3 && self.source.starts_with(b"\xef\xbb\xbf")))
            || root.has_error()
            || root.end_byte() != self.source.len()
        {
            return Ok(None);
        }
        let mut ancestor = function.parent();
        let mut class_private = false;
        let mut enclosing_function = false;
        // Class name mangling also applies within nested functions defined in the class.
        while let Some(node) = ancestor {
            if !self.step(cancel)? {
                return Ok(None);
            }
            class_private |= node.kind() == "class_definition";
            enclosing_function |= node.kind() == "function_definition";
            ancestor = node.parent();
        }
        let Some(body) = function.child_by_field_name("body") else {
            return Ok(None);
        };
        let proof = module_scope::ModuleBindings::for_local_function(
            self,
            function,
            class_private,
            enclosing_function,
            cancel,
        )?;
        let mut assignments = HashMap::new();
        let mut children = body.walk();
        for statement in body.named_children(&mut children) {
            if !self.step(cancel)? {
                return Ok(None);
            }
            let Some(assignment) = statement.named_child(0).filter(|node| {
                statement.kind() == "expression_statement" && node.kind() == "assignment"
            }) else {
                continue;
            };
            let Some(name) = assignment
                .child_by_field_name("left")
                .filter(|left| left.kind() == "identifier")
            else {
                continue;
            };
            if assignment.child_by_field_name("type").is_some()
                || assignment
                    .child_by_field_name("right")
                    .is_none_or(|right| right.kind() == "assignment")
            {
                continue;
            }
            if let Some(key) = self.key(name, cancel)?
                && proof.unique_local_initializer(key, assignment.end_byte())
            {
                assignments
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                assignments.insert(key, (assignment.id(), assignment.end_byte()));
            }
        }
        Ok(Some(FunctionLocals { proof, assignments }))
    }

    fn cache_locals(
        &mut self,
        root: Node<'_>,
        function: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        if !self.local_functions.contains_key(&function.id()) {
            let inspected = self.inspect_locals(root, function, cancel)?;
            self.local_functions
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            self.local_functions.insert(function.id(), inspected);
        }
        Ok(())
    }

    fn captured_binding(
        &mut self,
        root: Node<'_>,
        name: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<CapturedBinding>, AdapterError> {
        let Some(mut function) = self.local_owner(name, cancel)? else {
            return Ok(None);
        };
        let Some(key) = self.key(name, cancel)? else {
            return Ok(None);
        };
        let reader = function.id();
        let mut outer = false;
        loop {
            self.cache_locals(root, function, cancel)?;
            let Some(locals) = self
                .local_functions
                .get(&function.id())
                .and_then(Option::as_ref)
            else {
                return Ok(None);
            };
            if outer {
                if let Some(binding) = locals.proof.written_formal(key) {
                    return Ok(Some(CapturedBinding::Formal(binding)));
                }
                if let Some((binding, _)) = locals.proof.unique_written_assignment(key) {
                    return Ok(Some(CapturedBinding::Variable(binding)));
                }
            }
            if let Some(callable) = locals.proof.written_local_callable(key) {
                let direct = if outer {
                    callable.captured_dispatch(reader, name.start_byte())
                } else {
                    callable.direct_dispatch(self, name, cancel)?
                };
                let static_dispatch =
                    direct && self.callable_has_no_nonlocal_write(root, key, cancel)?;
                return Ok(Some(CapturedBinding::Callable {
                    start: callable.name_start,
                    static_dispatch,
                    direct: !outer,
                }));
            }
            if !locals.proof.can_read_original_binding(key) {
                return Ok(None);
            }
            // A class namespace does not participate in a method's closure.
            let mut child = function;
            function = loop {
                let Some(parent) = child.parent() else {
                    return Ok(None);
                };
                if !self.step(cancel)? {
                    return Ok(None);
                }
                if parent.kind() == "function_definition"
                    && parent.child_by_field_name("body") == Some(child)
                {
                    break parent;
                }
                child = parent;
            };
            outer = true;
        }
    }

    fn callable_has_no_nonlocal_write(
        &mut self,
        root: Node<'_>,
        key: NameKey,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        if !self.possible_directives(cancel)? {
            return Ok(true);
        }
        if self.conditional_scope.is_none() {
            self.conditional_scope = Some(module_scope::ModuleBindings::build(self, root, cancel)?);
        }
        Ok(self
            .conditional_scope
            .as_ref()
            .is_some_and(|scope| scope.confirms_no_nonlocal_write(key)))
    }

    fn refine_captured_binding(
        &mut self,
        root: Node<'_>,
        node: Node<'_>,
        role: StructuralRole,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<Option<bool>, AdapterError> {
        if !matches!(
            role,
            StructuralRole::Scope | StructuralRole::Reference | StructuralRole::Call
        ) || node.kind() != "identifier"
            || !super::python_written_effects::written_identifier_load(node, cancel)?
        {
            return Ok(None);
        }
        let Some(binding) = self.captured_binding(root, node, cancel)? else {
            return Ok(None);
        };
        match (role, binding) {
            (
                StructuralRole::Scope,
                CapturedBinding::Formal(start)
                | CapturedBinding::Variable(start)
                | CapturedBinding::Callable { start, .. },
            ) => {
                Self::mark_scope_target(candidate, node, start);
            }
            (StructuralRole::Reference, CapturedBinding::Formal(_)) => {
                candidate.syntax = "python.captured_formal_read";
            }
            (StructuralRole::Reference, CapturedBinding::Variable(_)) => {
                candidate.syntax = "python.captured_local_read";
            }
            (StructuralRole::Reference, CapturedBinding::Callable { direct, .. }) => {
                candidate.syntax = if direct {
                    "python.local_callable_read"
                } else {
                    "python.captured_callable_read"
                };
            }
            (StructuralRole::Call, CapturedBinding::Formal(_)) => {
                candidate.syntax = "python.parameter_callee";
            }
            (
                StructuralRole::Call,
                CapturedBinding::Callable {
                    static_dispatch: true,
                    direct,
                    ..
                },
            ) => {
                candidate.syntax = if direct {
                    "python.declared_local_callable"
                } else {
                    "python.declared_captured_callable"
                };
            }
            (
                StructuralRole::Call,
                CapturedBinding::Variable(_)
                | CapturedBinding::Callable {
                    static_dispatch: false,
                    ..
                },
            ) => {
                candidate.syntax = "python.local_call_unavailable";
            }
            _ => return Ok(None),
        }
        candidate.required = true;
        Ok(Some(true))
    }

    fn local_read(
        &mut self,
        function: Node<'_>,
        node: Node<'_>,
        assignment_end: usize,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        if !self.step(cancel)? {
            return Ok(false);
        }
        Ok(node.kind() == "identifier"
            && node.start_byte() >= assignment_end
            && function.child_by_field_name("body").is_some_and(|body| {
                node.start_byte() >= body.start_byte() && node.end_byte() <= body.end_byte()
            })
            && super::python_written_effects::written_identifier_load(node, cancel)?)
    }

    fn is_lexical_augmented_target(
        &mut self,
        mut node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        if node.kind() != "identifier" {
            return Ok(false);
        }
        while let Some(parent) = node.parent() {
            match parent.kind() {
                "augmented_assignment" => {
                    return Ok(parent.child_by_field_name("left") == Some(node));
                }
                "tuple_pattern" | "parenthesized_expression"
                    if self.step(cancel)? && Self::parenthesized_target(parent) == Some(node) =>
                {
                    node = parent;
                }
                _ => return Ok(false),
            }
        }
        Ok(false)
    }

    fn is_write_only_local_target(
        &mut self,
        mut node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        while let Some(parent) = node.parent() {
            match parent.kind() {
                "assignment" | "for_statement" => {
                    return Ok(parent.child_by_field_name("left") == Some(node));
                }
                "as_pattern" => {
                    return Ok(parent.child_by_field_name("alias") == Some(node)
                        && parent
                            .parent()
                            .is_some_and(|owner| owner.kind() == "with_item"));
                }
                "tuple_pattern"
                | "list_pattern"
                | "pattern_list"
                | "list_splat_pattern"
                | "tuple"
                | "list"
                | "list_splat"
                | "as_pattern_target"
                | "parenthesized_expression"
                    if self.step(cancel)? =>
                {
                    node = parent;
                }
                _ => return Ok(false),
            }
        }
        Ok(false)
    }

    fn parenthesized_target(wrapper: Node<'_>) -> Option<Node<'_>> {
        // The grammar parses a parenthesized target as a tuple pattern, even without a comma.
        let mut cursor = wrapper.walk();
        let mut contents = wrapper
            .children(&mut cursor)
            .filter(|child| !matches!(child.kind(), "(" | ")" | "comment"));
        let inner = contents.next()?;
        contents.next().is_none().then_some(inner)
    }

    fn augmented_assignment_name<'tree>(
        &mut self,
        assignment: Node<'tree>,
        cancel: &Cancellation,
    ) -> Result<Option<Node<'tree>>, AdapterError> {
        let Some(mut target) = assignment.child_by_field_name("left") else {
            return Ok(None);
        };
        while matches!(target.kind(), "tuple_pattern" | "parenthesized_expression") {
            if !self.step(cancel)? {
                return Ok(None);
            }
            let Some(inner) = Self::parenthesized_target(target) else {
                return Ok(None);
            };
            target = inner;
        }
        Ok((target.kind() == "identifier").then_some(target))
    }

    fn refine_local(
        &mut self,
        root: Node<'_>,
        node: Node<'_>,
        role: StructuralRole,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<Option<bool>, AdapterError> {
        let Some(function) = self.local_owner(node, cancel)? else {
            return Ok(None);
        };
        self.cache_locals(root, function, cancel)?;
        let assignment = if node.kind() == "assignment" {
            Some(node)
        } else {
            node.parent().filter(|parent| {
                parent.kind() == "assignment" && parent.child_by_field_name("left") == Some(node)
            })
        };
        let augmented_signature =
            role == StructuralRole::Signature && node.kind() == "augmented_assignment";
        let name = if augmented_signature {
            self.augmented_assignment_name(node, cancel)?
        } else {
            assignment
                .and_then(|a| a.child_by_field_name("left"))
                .filter(|n| n.kind() == "identifier")
                .or_else(|| (node.kind() == "identifier").then_some(node))
        };
        let Some(name) = name else {
            return Ok(None);
        };
        let Some(key) = self.key(name, cancel)? else {
            return Ok(None);
        };
        let locals = self
            .local_functions
            .get(&function.id())
            .and_then(Option::as_ref);
        let admitted = locals
            .and_then(|locals| locals.assignments.get(&key))
            .copied();
        let written_assignment =
            locals.and_then(|locals| locals.proof.unique_written_assignment(key));
        let repeated = locals.and_then(|locals| locals.proof.repeated_assignment(key));
        if augmented_signature && repeated.is_some() {
            return Ok(Some(false));
        }
        let written = locals.is_some_and(|locals| locals.proof.has_local_write(key));
        let iteration = locals.and_then(|locals| locals.proof.unique_local_iteration(key));
        if role == StructuralRole::Reference
            && repeated.is_some()
            && self.is_write_only_local_target(node, cancel)?
        {
            return Ok(Some(false));
        }
        if let Some(binding) = iteration
            && matches!(role, StructuralRole::Scope | StructuralRole::Reference)
        {
            if node.start_byte() == binding {
                return Ok(Some(false));
            }
            // The loop variable is a lexical slot even before its first assignment.
            if self.local_read(function, node, 0, cancel)? {
                if role == StructuralRole::Scope {
                    Self::mark_scope_target(candidate, node, binding);
                } else {
                    candidate.syntax = "python.local_iteration_read";
                }
                candidate.required = true;
                return Ok(Some(true));
            }
        }
        if let Some(assignment) = assignment {
            if role == StructuralRole::Reference {
                return Ok(Some(false));
            }
            if repeated.is_some()
                && matches!(
                    role,
                    StructuralRole::Declaration
                        | StructuralRole::Definition
                        | StructuralRole::Signature
                )
            {
                return Ok(Some(false));
            }
            if admitted.is_some_and(|(id, _)| id == assignment.id()) {
                candidate.syntax = match role {
                    StructuralRole::Declaration => "python.local_variable",
                    StructuralRole::Definition => "python.local_variable_name",
                    StructuralRole::Signature => "python.local_assignment_context",
                    _ => return Ok(None),
                };
                candidate.required = true;
                return Ok(Some(true));
            }
            if matches!(
                role,
                StructuralRole::Declaration | StructuralRole::Definition
            ) {
                if written_assignment.is_some_and(|(start, _)| start == name.start_byte()) {
                    // The write capture retains its own declaration and exact name.
                    return Ok(Some(false));
                }
                candidate.role = StructuralRole::Signature;
                candidate.syntax = "python.assignment_binding_unavailable";
                candidate.start = assignment.start_byte();
                candidate.end = assignment.end_byte();
                candidate.required = true;
                return Ok(Some(true));
            }
        }
        let read_start = if repeated.is_some() {
            Some(0)
        } else {
            admitted.or(written_assignment).map(|(_, end)| end)
        };
        if let Some(end) = read_start
            && role == StructuralRole::Reference
            && (repeated.is_some() && self.is_lexical_augmented_target(node, cancel)?
                || self.local_read(function, node, end, cancel)?)
        {
            candidate.syntax = "python.local_read";
            candidate.required = true;
            return Ok(Some(true));
        }
        if written
            && matches!(role, StructuralRole::Reference | StructuralRole::Call)
            && function.child_by_field_name("body").is_some_and(|body| {
                node.start_byte() >= body.start_byte() && node.end_byte() <= body.end_byte()
            })
        {
            candidate.syntax = if role == StructuralRole::Call {
                "python.local_call_unavailable"
            } else {
                "python.local_binding_unavailable"
            };
            candidate.required = true;
            return Ok(Some(true));
        }
        Ok(None)
    }

    fn possible_module_contexts(&mut self, cancel: &Cancellation) -> Result<bool, AdapterError> {
        if let Some(possible) = self.possible_module_contexts {
            return Ok(possible);
        }
        for start in (0..self.source.len()).step_by(4096) {
            cancel.check()?;
            let end = start.saturating_add(4096 + 5).min(self.source.len());
            let part = &self.source[start..end];
            if part.contains(&b'=')
                || part.windows(3).any(|word| word == b"for")
                || part.windows(4).any(|word| word == b"with")
                || part.windows(6).any(|word| word == b"except")
            {
                self.possible_module_contexts = Some(true);
                return Ok(true);
            }
        }
        self.possible_module_contexts = Some(false);
        Ok(false)
    }

    fn module_context_slot(
        &mut self,
        root: Node<'_>,
        name: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<module_scope::ModuleContextTarget>, AdapterError> {
        if !self.complete
            || name.kind() != "identifier"
            || !self.possible_module_contexts(cancel)?
            || !matches!(
                self.evaluation_scope_with_headers(name, true, cancel)?,
                Some(EvaluationScope::Module)
            )
        {
            return Ok(None);
        }
        let Some(key) = self.key(name, cancel)? else {
            return Ok(None);
        };
        if self.conditional_scope.is_none() {
            self.conditional_scope = Some(module_scope::ModuleBindings::build(self, root, cancel)?);
        }
        Ok(self
            .conditional_scope
            .as_ref()
            .and_then(|scope| scope.module_context_target(key, name.start_byte())))
    }

    fn refine_module_context_use(
        &mut self,
        root: Node<'_>,
        node: Node<'_>,
        role: StructuralRole,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<Option<bool>, AdapterError> {
        if !matches!(
            role,
            StructuralRole::Scope | StructuralRole::Reference | StructuralRole::Call
        ) {
            return Ok(None);
        }
        let Some(binding) = self.module_context_slot(root, node, cancel)? else {
            return Ok(None);
        };
        let start = binding.name_start;
        if role == StructuralRole::Call {
            candidate.syntax = "python.module_call_unavailable";
            candidate.required = true;
            return Ok(Some(true));
        }
        if start == node.start_byte() {
            return Ok(Some(false));
        }
        if !super::python_written_effects::written_identifier_load(node, cancel)? {
            return Ok(None);
        }
        candidate.required = true;
        if node.start_byte() < binding.available_after
            || binding
                .available_until
                .is_some_and(|end| node.end_byte() > end)
        {
            if role == StructuralRole::Scope {
                return Ok(Some(false));
            }
            candidate.syntax = "python.module_binding_unavailable";
        } else if role == StructuralRole::Scope {
            Self::mark_scope_target(candidate, node, start);
        } else {
            candidate.syntax = if self.read_target(root, node, cancel)?.is_some() {
                "python.module_read"
            } else {
                "python.module_context_read"
            };
        }
        Ok(Some(true))
    }

    fn refine_class_base_import(
        &mut self,
        root: Node<'_>,
        name: Node<'_>,
        role: StructuralRole,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        if role != StructuralRole::Scope
            || name.kind() != "identifier"
            || !super::python_class_base_argument(name)
            || !self.complete
            || !matches!(
                self.evaluation_scope_with_headers(name, true, cancel)?,
                Some(EvaluationScope::Module)
            )
        {
            return Ok(false);
        }
        let Some(key) = self.key(name, cancel)? else {
            return Ok(false);
        };
        if self.conditional_scope.is_none() {
            self.conditional_scope = Some(module_scope::ModuleBindings::build(self, root, cancel)?);
        }
        let Some(start) = self
            .conditional_scope
            .as_ref()
            .and_then(|scope| scope.preceding_import(key, name.start_byte()))
        else {
            return Ok(false);
        };
        candidate.role = StructuralRole::Signature;
        candidate.syntax = "python.class_base_import_target";
        candidate.start = start;
        candidate.required = true;
        Ok(true)
    }

    fn refine_module_callable(
        &mut self,
        root: Node<'_>,
        node: Node<'_>,
        role: StructuralRole,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<Option<bool>, AdapterError> {
        if !matches!(
            role,
            StructuralRole::Call | StructuralRole::Scope | StructuralRole::Reference
        ) || node.kind() != "identifier"
            || !self.complete
        {
            return Ok(None);
        }
        let bare_callee = node.parent().is_some_and(|parent| {
            parent.kind() == "call" && parent.child_by_field_name("function") == Some(node)
        });
        if !bare_callee
            && (role == StructuralRole::Call
                || !super::python_written_effects::written_identifier_load(node, cancel)?)
        {
            return Ok(None);
        }
        if self.conditional_scope.is_none() {
            self.conditional_scope = Some(module_scope::ModuleBindings::build(self, root, cancel)?);
        }
        let Some(scope) = self.conditional_scope.take() else {
            return Ok(None);
        };
        let for_call = role == StructuralRole::Call;
        let binding = (|| -> Result<Option<(usize, bool)>, AdapterError> {
            let ordinary = scope.callee_binding(self, node, for_call, cancel)?;
            if ordinary.is_some() || !bare_callee {
                return Ok(ordinary.map(|start| (start, false)));
            }
            if let Some(start) = scope.visible_module_function(self, root, node, cancel)? {
                return Ok(Some((start, false)));
            }
            Ok(scope
                .visible_decorated_callable(self, root, node, for_call, cancel)?
                .map(|start| (start, true)))
        })();
        self.conditional_scope = Some(scope);
        let Some((start, decorated)) = binding? else {
            return Ok(None);
        };
        match role {
            StructuralRole::Scope => Self::mark_scope_target(candidate, node, start),
            StructuralRole::Reference => candidate.syntax = "python.module_callable_read",
            StructuralRole::Call if decorated => {
                candidate.syntax = "python.module_call_unavailable"
            }
            StructuralRole::Call => candidate.syntax = "python.declared_module_callable",
            _ => return Ok(None),
        }
        candidate.required |= !for_call || decorated;
        Ok(Some(true))
    }

    fn refine_from_import_binding(
        &mut self,
        root: Node<'_>,
        node: Node<'_>,
        role: StructuralRole,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        if !self.complete
            || !matches!(
                role,
                StructuralRole::Call | StructuralRole::Scope | StructuralRole::Reference
            )
            || node.kind() != "identifier"
        {
            return Ok(false);
        }
        let callee = node.parent().is_some_and(|call| {
            call.kind() == "call" && call.child_by_field_name("function") == Some(node)
        });
        if !callee
            && (role == StructuralRole::Call
                || !super::python_written_effects::written_identifier_load(node, cancel)?)
        {
            return Ok(false);
        }
        if self.conditional_scope.is_none() {
            self.conditional_scope = Some(module_scope::ModuleBindings::build(self, root, cancel)?);
        }
        let Some(scope) = self.conditional_scope.take() else {
            return Ok(false);
        };
        let binding = scope.visible_from_import(self, root, node, callee, cancel);
        self.conditional_scope = Some(scope);
        let start = match binding? {
            Some(module_scope::ModuleSlot::Written(start)) => start,
            Some(module_scope::ModuleSlot::TypeParameter) if role == StructuralRole::Call => {
                candidate.syntax = "python.module_call_unavailable";
                candidate.required = true;
                return Ok(true);
            }
            Some(module_scope::ModuleSlot::Unavailable) => {
                candidate.syntax = match role {
                    StructuralRole::Reference => "python.module_binding_unavailable",
                    StructuralRole::Call => "python.module_call_unavailable",
                    _ => return Ok(false),
                };
                candidate.required = true;
                return Ok(true);
            }
            _ => return Ok(false),
        };
        match role {
            StructuralRole::Scope => {
                candidate.start = start;
                candidate.role = StructuralRole::Signature;
                candidate.syntax = "python.from_import_target";
            }
            StructuralRole::Reference => candidate.syntax = "python.from_import_read",
            StructuralRole::Call => candidate.syntax = "python.from_import_call",
            _ => return Ok(false),
        }
        candidate.required = true;
        Ok(true)
    }

    pub(super) fn refine_lexical_load(
        &mut self,
        root: Node<'_>,
        node: Node<'_>,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        let node = if candidate.syntax == "python.augmented_target_load" {
            let Some(name) = Self::lexical_identifier_at(node, candidate) else {
                return Ok(());
            };
            name
        } else {
            node
        };
        let mut witness = *candidate;
        let mut decision = self.refine_import_annotation(
            root,
            node,
            StructuralRole::Reference,
            &mut witness,
            cancel,
        )?;
        if decision.is_none() {
            decision =
                self.refine_local(root, node, StructuralRole::Reference, &mut witness, cancel)?;
        }
        if decision.is_none() {
            decision = self.refine_captured_binding(
                root,
                node,
                StructuralRole::Reference,
                &mut witness,
                cancel,
            )?;
        }
        if decision.is_none() {
            decision = self.refine_module_context_use(
                root,
                node,
                StructuralRole::Reference,
                &mut witness,
                cancel,
            )?;
        }
        if decision.is_none() {
            decision = self.refine_module_callable(
                root,
                node,
                StructuralRole::Reference,
                &mut witness,
                cancel,
            )?;
        }
        if decision.is_none()
            && self.refine_from_import_binding(
                root,
                node,
                StructuralRole::Reference,
                &mut witness,
                cancel,
            )?
        {
            decision = Some(true);
        }
        if decision == Some(true)
            && let Some(syntax) = local_value_read_syntax(witness.syntax).or(match witness.syntax {
                "python.captured_formal_read" => Some("python.captured_formal_value_read"),
                "python.captured_callable_read" => Some("python.captured_callable_value_read"),
                "python.local_callable_read" => Some("python.local_callable_value_read"),
                "python.module_callable_read" => Some("python.module_callable_value_read"),
                "python.from_import_read" => Some("python.from_import_value_read"),
                "python.local_iteration_read" => Some("python.local_iteration_value_read"),
                "python.module_context_read" | "python.module_read" => {
                    Some("python.module_context_value_read")
                }
                _ => None,
            })
        {
            candidate.syntax = syntax;
            candidate.required |= syntax != "python.module_context_value_read";
        }
        Ok(())
    }

    fn written_receiver(
        &mut self,
        root: Node<'_>,
        function: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<NameKey>, AdapterError> {
        let Some(parameters) = function.child_by_field_name("parameters") else {
            return Ok(None);
        };
        let mut children = parameters.walk();
        let mut receiver = None;
        for parameter in parameters.named_children(&mut children) {
            if !self.step(cancel)? {
                return Ok(None);
            }
            if parameter.kind() == "comment" {
                continue;
            }
            receiver = match parameter.kind() {
                "identifier" => Some(parameter),
                "default_parameter" | "typed_default_parameter" => {
                    parameter.child_by_field_name("name")
                }
                "typed_parameter" => {
                    let mut children = parameter.walk();
                    parameter
                        .named_children(&mut children)
                        .find(|child| child.kind() != "comment")
                        .filter(|child| child.kind() == "identifier")
                }
                _ => None,
            };
            break;
        }
        let Some(receiver) = receiver else {
            return Ok(None);
        };
        let Some(key) = self.key(receiver, cancel)? else {
            return Ok(None);
        };
        self.cache_locals(root, function, cancel)?;
        Ok(self
            .local_functions
            .get(&function.id())
            .and_then(Option::as_ref)
            .filter(|locals| {
                locals.proof.written_formal(key) == Some(receiver.start_byte())
                    && !locals.proof.has_local_write(key)
            })
            .map(|_| key))
    }

    fn receiver_field_binding(
        &mut self,
        root: Node<'_>,
        expression: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<usize>, AdapterError> {
        let Some(receiver) = expression
            .child_by_field_name("object")
            .filter(|receiver| receiver.kind() == "identifier")
        else {
            return Ok(None);
        };
        let Some(receiver_key) = self.key(receiver, cancel)? else {
            return Ok(None);
        };
        let mut current = expression;
        let method = loop {
            match self.evaluation_scope(current, cancel)? {
                Some(EvaluationScope::Function(method)) => break method,
                Some(EvaluationScope::Comprehension(scope)) => {
                    self.cache_comprehension(root, scope, cancel)?;
                    if self
                        .comprehensions
                        .get(&scope.id())
                        .and_then(Option::as_ref)
                        .is_none_or(|names| names.contains_key(&receiver_key))
                    {
                        return Ok(None);
                    }
                    current = scope;
                }
                _ => return Ok(None),
            }
        };
        let Some(class) = method
            .parent()
            .filter(|parent| parent.kind() == "block")
            .and_then(|body| {
                body.parent().filter(|parent| {
                    parent.kind() == "class_definition"
                        && parent.child_by_field_name("body") == Some(body)
                })
            })
        else {
            return Ok(None);
        };
        if self.written_receiver(root, method, cancel)? != Some(receiver_key) {
            return Ok(None);
        }
        let Some((name, _)) = receiver_fields::field_name(self, expression, receiver_key, cancel)?
        else {
            return Ok(None);
        };
        self.cache_receiver_class(root, class, cancel)?;
        Ok(self
            .receiver_classes
            .get(&class.id())
            .and_then(Option::as_ref)
            .and_then(|fields| fields.binding(method.id(), name)))
    }

    fn cache_receiver_class(
        &mut self,
        root: Node<'_>,
        class: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        if !self.receiver_classes.contains_key(&class.id()) {
            let fields = receiver_fields::ClassFields::build(self, root, class, cancel)?;
            self.receiver_classes
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            self.receiver_classes.insert(class.id(), fields);
        }
        Ok(())
    }

    pub(super) fn record_receiver_slot_definitions(
        &mut self,
        root: Node<'_>,
        assignment: Node<'_>,
        cancel: &Cancellation,
        emit: &mut impl FnMut(QueryCandidate) -> Result<(), AdapterError>,
    ) -> Result<(), AdapterError> {
        if !receiver_fields::slots_assignment(self, assignment) {
            return Ok(());
        }
        let Some(class) = assignment
            .parent()
            .filter(|statement| statement.kind() == "expression_statement")
            .and_then(|statement| statement.parent())
            .and_then(|body| {
                body.parent().filter(|class| {
                    class.kind() == "class_definition"
                        && class.child_by_field_name("body") == Some(body)
                })
            })
        else {
            return Ok(());
        };
        self.cache_receiver_class(root, class, cancel)?;
        let Some(fields) = self
            .receiver_classes
            .get(&class.id())
            .and_then(Option::as_ref)
        else {
            return Ok(());
        };
        let depth = super::native_depth(assignment, cancel)?;
        for span in fields.slot_ranges(assignment.start_byte()) {
            cancel.check()?;
            let declaration = QueryCandidate {
                start: span.start,
                end: span.end,
                role: StructuralRole::Declaration,
                syntax: "python.receiver_slot_field",
                required: true,
                native_depth: depth,
            };
            emit(declaration)?;
            emit(QueryCandidate {
                role: StructuralRole::Definition,
                syntax: "python.receiver_slot_field_name",
                ..declaration
            })?;
        }
        Ok(())
    }

    pub(super) fn refine_receiver_field_effect(
        &mut self,
        root: Node<'_>,
        capture: Node<'_>,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
        emit: &mut impl FnMut(QueryCandidate) -> Result<(), AdapterError>,
    ) -> Result<bool, AdapterError> {
        let write = candidate.syntax == "python.written_store";
        if !write
            && !matches!(
                candidate.syntax,
                "python.written_expression_load" | "python.augmented_target_load"
            )
        {
            return Ok(false);
        }
        let Some(name) = capture
            .descendant_for_byte_range(candidate.start, candidate.end)
            .filter(|node| {
                node.start_byte() == candidate.start && node.end_byte() == candidate.end
            })
        else {
            return Ok(false);
        };
        let Some(attribute) = name.parent().filter(|attribute| {
            attribute.kind() == "attribute"
                && attribute.child_by_field_name("attribute") == Some(name)
        }) else {
            return Ok(false);
        };
        let Some(binding) = self.receiver_field_binding(root, attribute, cancel)? else {
            return Ok(false);
        };
        candidate.required = true;
        if write && binding == name.start_byte() {
            emit(QueryCandidate {
                role: StructuralRole::Declaration,
                syntax: "python.receiver_field",
                ..*candidate
            })?;
            emit(QueryCandidate {
                role: StructuralRole::Definition,
                syntax: "python.receiver_field_name",
                ..*candidate
            })?;
            candidate.syntax = "python.receiver_field_initial_write";
        } else {
            candidate.syntax = if write {
                "python.receiver_field_write"
            } else {
                emit(QueryCandidate {
                    syntax: "python.receiver_field_reference",
                    ..*candidate
                })?;
                "python.receiver_field_read"
            };
            let mut marker = *candidate;
            Self::mark_scope_target(&mut marker, name, binding);
            emit(marker)?;
        }
        Ok(true)
    }

    pub(super) fn receiver_effect_probe(node: Node<'_>) -> bool {
        matches!(
            node.kind(),
            "assignment"
                | "augmented_assignment"
                | "for_statement"
                | "for_in_clause"
                | "with_item"
                | "attribute"
        )
    }

    pub(super) fn refine(
        &mut self,
        root: Node<'_>,
        node: Node<'_>,
        role: StructuralRole,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        cancel.check()?;
        if role == StructuralRole::Call
            && node.kind() == "attribute"
            && self.receiver_field_binding(root, node, cancel)?.is_some()
        {
            // The initializer proves a written slot without proving its callable value.
            candidate.syntax = "python.local_call_unavailable";
            candidate.required = true;
            return Ok(true);
        }
        if role == StructuralRole::Reference
            && let Some(parent) = node.parent()
        {
            if parent.kind() == "attribute" && parent.child_by_field_name("attribute") == Some(node)
            {
                if self.receiver_field_binding(root, parent, cancel)?.is_some() {
                    return Ok(false);
                }
                candidate.syntax = "python.attribute_name";
                return Ok(true);
            }
            if parent.kind() == "keyword_argument"
                && parent.child_by_field_name("name") == Some(node)
            {
                candidate.syntax = "python.keyword_argument_name";
                return Ok(true);
            }
        }
        if let Some(keep) = self.refine_directive(root, node, role, candidate, cancel)? {
            return Ok(keep);
        }
        if role == StructuralRole::Reference
            && node.kind() == "identifier"
            && super::python_written_effects::branch_capture(node, self.source, cancel)?
        {
            return Ok(false);
        }
        let nested_assignment = match role {
            StructuralRole::Declaration if node.kind() == "assignment" => Some(node),
            StructuralRole::Definition if node.kind() == "identifier" => {
                node.parent().filter(|parent| {
                    parent.kind() == "assignment"
                        && parent.child_by_field_name("left") == Some(node)
                })
            }
            _ => None,
        };
        if nested_assignment.is_some_and(Self::chain_tail) {
            return Ok(false);
        }
        if let Some(keep) = self.refine_import_annotation(root, node, role, candidate, cancel)? {
            return Ok(keep);
        }
        if role == StructuralRole::Scope
            && self.refine_union_annotation_import(root, node, candidate, cancel)?
        {
            return Ok(true);
        }
        if let Some(keep) = self.refine_local(root, node, role, candidate, cancel)? {
            return Ok(keep);
        }
        if let Some(keep) = self.refine_captured_binding(root, node, role, candidate, cancel)? {
            return Ok(keep);
        }
        if let Some(keep) = self.refine_module_context_use(root, node, role, candidate, cancel)? {
            return Ok(keep);
        }
        if self.refine_class_base_import(root, node, role, candidate, cancel)? {
            return Ok(true);
        }
        if let Some(keep) = self.refine_module_callable(root, node, role, candidate, cancel)? {
            return Ok(keep);
        }
        if self.refine_from_import_binding(root, node, role, candidate, cancel)? {
            return Ok(true);
        }
        if role == StructuralRole::Signature && node.kind() == "module" {
            self.inspect(root, cancel)?;
            if !self.available || self.ambiguous {
                return Ok(false);
            }
            candidate.start = 0;
            candidate.end = self.source.len();
            candidate.syntax = "python.module_binding_context";
            candidate.required = true;
            return Ok(true);
        }
        if role == StructuralRole::Signature && node.kind() == "for_statement" {
            let Some(end) = self.iterable_header(node, cancel)? else {
                return Ok(false);
            };
            let arguments = node
                .child_by_field_name("right")
                .and_then(|call| call.child_by_field_name("arguments"));
            let Some(arguments) = arguments else {
                return Ok(false);
            };
            let mut walk = arguments.walk();
            loop {
                if !self.step(cancel)? {
                    return Ok(false);
                }
                let operand = walk.node();
                if operand.kind() == "identifier"
                    && self.read_target(root, operand, cancel)?.is_some()
                {
                    candidate.start = node.start_byte();
                    candidate.end = end;
                    candidate.syntax = "python.module_iterable_context";
                    candidate.required = true;
                    return Ok(true);
                }
                if walk.goto_first_child() {
                    continue;
                }
                loop {
                    if walk.goto_next_sibling() {
                        break;
                    }
                    if !walk.goto_parent() {
                        return Ok(false);
                    }
                }
            }
        }
        if role == StructuralRole::Scope && node.kind() == "identifier" {
            if let Some(target) = self.read_target(root, node, cancel)? {
                candidate.role = StructuralRole::Signature;
                candidate.syntax = "python.module_target";
                candidate.start = target.0;
                candidate.required = true;
                return Ok(true);
            }
            return Ok(false);
        }
        if role == StructuralRole::Reference
            && node.kind() == "identifier"
            && self.read_target(root, node, cancel)?.is_some()
        {
            candidate.syntax = "python.module_read";
            candidate.required = true;
            return Ok(true);
        }
        if role == StructuralRole::Signature && node.kind() == "augmented_assignment" {
            candidate.syntax = "python.augmented_assignment_binding_unavailable";
            candidate.required = true;
            return Ok(true);
        }
        if role == StructuralRole::Signature && node.kind() == "assignment" {
            candidate.syntax = if self.admitted_conditional_assignment(root, node, cancel)? {
                "python.conditional_module_assignment_context"
            } else {
                "python.assignment_binding_unavailable"
            };
            candidate.required = true;
            return Ok(true);
        }
        if matches!(role, StructuralRole::Reference | StructuralRole::Call)
            && node.kind() == "identifier"
        {
            self.inspect(root, cancel)?;
            if self.available
                && let Some(key) = self.key(node, cancel)?
                && (self.conditional_names.contains(&key)
                    || (!self.ambiguous && self.module_names.contains(&key)))
            {
                // Conditional identity survives some old whole-file refusals.
                // Its uses stay fenced independently of that older ambiguity.
                // Existing local proof runs first; formal proof can still follow.
                candidate.syntax = if role == StructuralRole::Call {
                    "python.module_call_unavailable"
                } else {
                    "python.module_binding_unavailable"
                };
            }
        }
        let assignment = if role == StructuralRole::Declaration && node.kind() == "assignment" {
            Some(node)
        } else if matches!(role, StructuralRole::Definition | StructuralRole::Reference)
            && node.kind() == "identifier"
        {
            node.parent().filter(|owner| {
                owner.kind() == "assignment" && owner.child_by_field_name("left") == Some(node)
            })
        } else {
            None
        };
        let Some(assignment) = assignment else {
            return Ok(true);
        };
        if !Self::direct_module_assignment(assignment) {
            if self.admitted_conditional_assignment(root, assignment, cancel)? {
                if role == StructuralRole::Reference {
                    return Ok(false);
                }
                candidate.syntax = if role == StructuralRole::Declaration {
                    "python.conditional_module_variable"
                } else {
                    "python.conditional_module_variable_name"
                };
                candidate.required = true;
                return Ok(true);
            }
            if matches!(
                role,
                StructuralRole::Declaration | StructuralRole::Definition
            ) {
                candidate.role = StructuralRole::Signature;
                candidate.syntax = "python.assignment_binding_unavailable";
                candidate.start = assignment.start_byte();
                candidate.end = assignment.end_byte();
                candidate.required = true;
            }
            return Ok(true);
        }
        if role == StructuralRole::Reference {
            return Ok(false);
        }
        self.inspect(root, cancel)?;
        let name = assignment
            .child_by_field_name("left")
            .filter(|name| name.kind() == "identifier");
        let key = if let Some(name) = name {
            self.key(name, cancel)?
        } else {
            None
        };
        let certified = if let Some(name) = name {
            self.module_context_slot(root, name, cancel)?
                .is_some_and(|binding| binding.name_start == name.start_byte())
        } else {
            false
        };
        let admitted = certified
            || self.available
                && !self.ambiguous
                && assignment.child_by_field_name("type").is_none()
                && assignment
                    .child_by_field_name("right")
                    .is_some_and(|right| right.kind() != "assignment")
                && key.is_some_and(|key| self.admitted_assignment(assignment, key));
        if admitted {
            candidate.syntax = if role == StructuralRole::Declaration {
                "python.module_variable"
            } else {
                "python.module_variable_name"
            };
        } else {
            candidate.role = StructuralRole::Signature;
            candidate.syntax = "python.module_assignment_unavailable";
            candidate.start = assignment.start_byte();
            candidate.end = assignment.end_byte();
        }
        candidate.required = true;
        Ok(true)
    }

    fn refine_directive(
        &mut self,
        root: Node<'_>,
        node: Node<'_>,
        role: StructuralRole,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<Option<bool>, AdapterError> {
        let parent = node.parent();
        let directive = if node.kind() == "identifier"
            && matches!(role, StructuralRole::Scope | StructuralRole::Reference)
        {
            parent
                .filter(|parent| matches!(parent.kind(), "global_statement" | "nonlocal_statement"))
        } else {
            None
        };
        let assignment = match role {
            StructuralRole::Declaration if node.kind() == "assignment" => Some(node),
            StructuralRole::Definition | StructuralRole::Reference
                if node.kind() == "identifier" =>
            {
                parent.filter(|parent| {
                    parent.kind() == "assignment"
                        && parent.child_by_field_name("left") == Some(node)
                })
            }
            _ => None,
        };
        if directive.is_none() && assignment.is_none() {
            return Ok(None);
        }
        if self.conditional_scope.is_none() {
            self.conditional_scope = Some(module_scope::ModuleBindings::build(self, root, cancel)?);
        }
        let Some(scope) = self.conditional_scope.take() else {
            return Ok(None);
        };
        let target = directive
            .map(|directive| scope.selected_directive_target(self, directive.kind(), node, cancel));
        let selected = assignment.filter(|assignment| scope.defines_directive_slot(*assignment));
        self.conditional_scope = Some(scope);
        if let Some(directive) = directive {
            let target = target.transpose()?.flatten();
            candidate.required = true;
            if role == StructuralRole::Reference {
                candidate.syntax = match (directive.kind(), target) {
                    ("global_statement", Some(_)) => "python.global_directive",
                    ("nonlocal_statement", Some(_)) => "python.nonlocal_directive",
                    _ => "python.scope_directive_unavailable",
                };
                return Ok(Some(true));
            }
            let Some(start) = target else {
                return Ok(Some(false));
            };
            Self::mark_scope_target(candidate, node, start);
            return Ok(Some(true));
        }
        let Some(assignment) = selected else {
            return Ok(None);
        };
        if role == StructuralRole::Reference {
            return Ok(Some(false));
        }
        candidate.syntax = if role == StructuralRole::Declaration {
            if (Self::chain_tail(assignment)
                || assignment
                    .child_by_field_name("right")
                    .is_some_and(|right| right.kind() == "assignment"))
                && let Some(name) = assignment.child_by_field_name("left")
            {
                // A chained target has its own slot in the surrounding scope.
                // The enclosing assignment is an expression, not its owner.
                candidate.start = name.start_byte();
                candidate.end = name.end_byte();
            }
            "python.directive_variable"
        } else {
            "python.directive_variable_name"
        };
        candidate.required = true;
        Ok(Some(true))
    }

    fn chain_tail(assignment: Node<'_>) -> bool {
        assignment.parent().is_some_and(|parent| {
            parent.kind() == "assignment" && parent.child_by_field_name("right") == Some(assignment)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(source: &[u8]) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        parser.parse(source, None).unwrap()
    }

    fn candidate(node: Node<'_>, role: StructuralRole) -> QueryCandidate {
        QueryCandidate {
            start: node.start_byte(),
            end: node.end_byte(),
            role,
            syntax: "python.identifier",
            required: true,
            native_depth: 0,
        }
    }

    #[test]
    fn function_local_census_requires_complete_bounded_uncancelled_input() {
        let source = b"def owned(seed):\n    value = seed + 1\n    return value\n";
        let parsed = tree(source);
        let root = parsed.root_node();
        let function = root.named_child(0).unwrap();
        let mut bounded = CaptureCache::new(source, 0, true);
        assert!(
            bounded
                .inspect_locals(root, function, &Cancellation::new())
                .unwrap()
                .is_none()
        );
        assert!(bounded.exhausted());
        let mut partial = CaptureCache::new(source, 256, false);
        assert!(
            partial
                .inspect_locals(root, function, &Cancellation::new())
                .unwrap()
                .is_none()
        );
        let cancel = Cancellation::new();
        cancel.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        let mut complete = CaptureCache::new(source, 256, true);
        assert!(matches!(
            complete.inspect_locals(root, function, &cancel),
            Err(AdapterError::Cancelled { .. })
        ));
        let bindings = complete
            .inspect_locals(root, function, &Cancellation::new())
            .unwrap()
            .unwrap();
        assert_eq!(bindings.assignments.len(), 1);
        let start = source
            .windows(12)
            .position(|bytes| bytes == b"return value")
            .unwrap()
            + 7;
        let read = root.descendant_for_byte_range(start, start + 5).unwrap();
        let (_, end) = bindings.assignments.values().copied().next().unwrap();
        let mut no_read_work = CaptureCache::new(source, 0, true);
        assert!(
            !no_read_work
                .local_read(function, read, end, &Cancellation::new())
                .unwrap()
        );
        assert!(no_read_work.exhausted());
        assert!(matches!(
            complete.local_read(function, read, end, &cancel),
            Err(AdapterError::Cancelled { .. })
        ));
        let mut partial = CaptureCache::new(source, 256, false);
        let mut occurrence = candidate(read, StructuralRole::Reference);
        partial
            .refine(
                root,
                read,
                StructuralRole::Reference,
                &mut occurrence,
                &Cancellation::new(),
            )
            .unwrap();
        assert_ne!(occurrence.syntax, "python.local_read");
    }

    #[test]
    fn original_unique_module_assignment_is_native_and_exact_without_runtime_binding() {
        let source =
            include_bytes!("../../tests/fixtures/written_residuals/python/query_client.py");
        let parsed = tree(source);
        assert!(!parsed.root_node().has_error());
        let name = parsed
            .root_node()
            .descendant_for_byte_range(61, 65)
            .unwrap();
        assert_eq!(name.kind(), "identifier");
        let declaration = name.parent().unwrap();
        assert_eq!(declaration.kind(), "assignment");
        let mut cache = CaptureCache::new(source, 16_384, true);
        let cancel = Cancellation::new();
        let mut declared = candidate(declaration, StructuralRole::Declaration);
        assert!(
            cache
                .refine(
                    parsed.root_node(),
                    declaration,
                    StructuralRole::Declaration,
                    &mut declared,
                    &cancel
                )
                .unwrap()
        );
        assert_eq!(declared.syntax, "python.module_variable");
        let mut definition = candidate(name, StructuralRole::Definition);
        cache
            .refine(
                parsed.root_node(),
                name,
                StructuralRole::Definition,
                &mut definition,
                &cancel,
            )
            .unwrap();
        assert_eq!(definition.syntax, "python.module_variable_name");
        assert_eq!(definition.start..definition.end, 61..65);
        assert!(!cache.exhausted());
        let mut reference = candidate(name, StructuralRole::Reference);
        assert!(
            !cache
                .refine(
                    parsed.root_node(),
                    name,
                    StructuralRole::Reference,
                    &mut reference,
                    &cancel
                )
                .unwrap()
        );
    }

    #[test]
    fn repeated_augmented_or_nested_writes_never_create_one_new_symbol_per_write() {
        for source in [
            b"value = 1\nvalue = 2\n".as_slice(),
            b"value = 1\nvalue += 1\n",
            b"value = 1\ndef owned():\n    value = 2\n",
            b"value = 1\nfor value in []:\n    pass\n",
            b"import value\nvalue = 1\n",
        ] {
            let parsed = tree(source);
            assert!(!parsed.root_node().has_error());
            let mut cache = CaptureCache::new(source, 16_384, true);
            cache
                .inspect(parsed.root_node(), &Cancellation::new())
                .unwrap();
            let offset = source.windows(5).position(|part| part == b"value").unwrap();
            let name = parsed
                .root_node()
                .descendant_for_byte_range(offset, offset + 5)
                .unwrap();
            let key = cache.key(name, &Cancellation::new()).unwrap().unwrap();
            assert_eq!(cache.bindings.get(&key), Some(&2));
        }
    }

    #[test]
    fn comments_and_strings_are_not_binders_and_written_annotations_can_define_a_slot() {
        let source = b"# sock = 7\ntext = 'sock = 9'\nsock = 1\ntyped: int = 1\n";
        let parsed = tree(source);
        assert!(!parsed.root_node().has_error());
        let offset = source
            .windows(8)
            .position(|part| part == b"sock = 1")
            .unwrap();
        let name = parsed
            .root_node()
            .descendant_for_byte_range(offset, offset + 4)
            .unwrap();
        let mut cache = CaptureCache::new(source, 16_384, true);
        let mut definition = candidate(name, StructuralRole::Definition);
        cache
            .refine(
                parsed.root_node(),
                name,
                StructuralRole::Definition,
                &mut definition,
                &Cancellation::new(),
            )
            .unwrap();
        assert_eq!(definition.role, StructuralRole::Definition);
        let offset = source.windows(5).position(|part| part == b"typed").unwrap();
        let typed = parsed
            .root_node()
            .descendant_for_byte_range(offset, offset + 5)
            .unwrap();
        let mut annotated = candidate(typed, StructuralRole::Definition);
        cache
            .refine(
                parsed.root_node(),
                typed,
                StructuralRole::Definition,
                &mut annotated,
                &Cancellation::new(),
            )
            .unwrap();
        assert_eq!(annotated.role, StructuralRole::Definition);
        assert_eq!(annotated.syntax, "python.module_variable_name");
        assert_eq!(annotated.start..annotated.end, typed.byte_range());
    }

    #[test]
    fn incomplete_work_cancel_and_recovery_cannot_promote_partial_assignment_identity() {
        let source = b"value = 1\n";
        let parsed = tree(source);
        let name = parsed.root_node().descendant_for_byte_range(0, 5).unwrap();
        for complete in [false, true] {
            let mut cache = CaptureCache::new(source, if complete { 0 } else { 16_384 }, complete);
            let mut definition = candidate(name, StructuralRole::Definition);
            cache
                .refine(
                    parsed.root_node(),
                    name,
                    StructuralRole::Definition,
                    &mut definition,
                    &Cancellation::new(),
                )
                .unwrap();
            assert_eq!(definition.role, StructuralRole::Signature);
            assert_eq!(cache.exhausted(), complete);
        }
        let cancel = Cancellation::new();
        cancel.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        let mut cache = CaptureCache::new(source, 16_384, true);
        assert!(matches!(
            cache.refine(
                parsed.root_node(),
                name,
                StructuralRole::Definition,
                &mut candidate(name, StructuralRole::Definition),
                &cancel
            ),
            Err(AdapterError::Cancelled { .. })
        ));
        let broken = tree(b"value = (\n");
        assert!(broken.root_node().has_error());
        let mut cache = CaptureCache::new(b"value = (\n", 16_384, true);
        cache
            .inspect(broken.root_node(), &Cancellation::new())
            .unwrap();
        assert!(!cache.available);
    }

    #[test]
    fn comprehension_targets_keep_module_identity_without_admitting_module_or_walrus_writes() {
        for expression in [
            "[value for value in []]",
            "{value for value in []}",
            "{value: item for value, item in []}",
            "(value for value in [])",
            "[value for value in [] for item in []]",
            "[(value, other) for (value, other) in []]",
        ] {
            let source =
                format!("value = 1\nvalue += 2\ncopy = {expression}\nresult = value + 1\n");
            let parsed = tree(source.as_bytes());
            assert!(!parsed.root_node().has_error(), "{source}");
            let name = parsed.root_node().descendant_for_byte_range(0, 5).unwrap();
            let mut cache = CaptureCache::new(source.as_bytes(), 16_384, true);
            let mut output = candidate(name, StructuralRole::Definition);
            cache
                .refine(
                    parsed.root_node(),
                    name,
                    StructuralRole::Definition,
                    &mut output,
                    &Cancellation::new(),
                )
                .unwrap();
            assert_eq!(output.syntax, "python.module_variable_name", "{source}");
        }
        for suffix in [
            "for value in []:\n    pass\n",
            "copy = [(value := item) for item in []]\n",
            "copy = [[(value := item) for item in []] for unused in []]\n",
        ] {
            let source = format!("value = 1\nvalue += 2\n{suffix}result = value + 1\n");
            let parsed = tree(source.as_bytes());
            assert!(!parsed.root_node().has_error(), "{source}");
            let name = parsed.root_node().descendant_for_byte_range(0, 5).unwrap();
            let mut cache = CaptureCache::new(source.as_bytes(), 16_384, true);
            let mut output = candidate(name, StructuralRole::Definition);
            cache
                .refine(
                    parsed.root_node(),
                    name,
                    StructuralRole::Definition,
                    &mut output,
                    &Cancellation::new(),
                )
                .unwrap();
            assert_eq!(
                output.syntax, "python.module_assignment_unavailable",
                "{source}"
            );
        }
    }
}

#[cfg(test)]
mod use_fence_tests {
    use super::*;

    #[test]
    fn earlier_reads_and_calls_stay_unknown_while_old_formal_proof_is_preserved() {
        let source = b"value()\nvalue = 1\ndef owned(value):\n    return value\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let parsed = parser.parse(source, None).unwrap();
        assert!(!parsed.root_node().has_error());
        let cancel = Cancellation::new();
        let mut cache = CaptureCache::new(source, 16_384, true);
        let mut formals = super::super::python_parameters::CaptureCache::new(source, 16_384, true);
        for (start, role, expected) in [
            (
                0,
                StructuralRole::Reference,
                "python.module_binding_unavailable",
            ),
            (0, StructuralRole::Call, "python.module_call_unavailable"),
        ] {
            let node = parsed
                .root_node()
                .descendant_for_byte_range(start, start + 5)
                .unwrap();
            let mut candidate = QueryCandidate {
                start,
                end: start + 5,
                role,
                syntax: "python.identifier",
                required: false,
                native_depth: 0,
            };
            cache
                .refine(parsed.root_node(), node, role, &mut candidate, &cancel)
                .unwrap();
            assert_eq!(candidate.syntax, expected);
        }
        let start = source
            .windows(5)
            .rposition(|part| part == b"value")
            .unwrap();
        let node = parsed
            .root_node()
            .descendant_for_byte_range(start, start + 5)
            .unwrap();
        let mut candidate = QueryCandidate {
            start,
            end: start + 5,
            role: StructuralRole::Reference,
            syntax: "python.identifier",
            required: false,
            native_depth: 0,
        };
        cache
            .refine(
                parsed.root_node(),
                node,
                StructuralRole::Reference,
                &mut candidate,
                &cancel,
            )
            .unwrap();
        assert_eq!(candidate.syntax, "python.module_binding_unavailable");
        formals
            .refine(node, StructuralRole::Reference, &mut candidate, &cancel)
            .unwrap();
        assert_eq!(candidate.syntax, "python.parameter_body");
    }
}

// Native controls retain the raw census while distinguishing same-module updates.
// They qualify initial identity only; the mandatory module-use consumer is separate.

#[cfg(test)]
mod module_update_tests {
    use super::*;

    fn tree(source: &[u8]) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        parser.parse(source, None).unwrap()
    }

    fn first_name<'tree>(
        tree: &'tree tree_sitter::Tree,
        source: &[u8],
        name: &[u8],
    ) -> Node<'tree> {
        let start = source
            .windows(name.len())
            .position(|part| part == name)
            .unwrap();
        let node = tree
            .root_node()
            .descendant_for_byte_range(start, start + name.len())
            .unwrap();
        assert_eq!(node.kind(), "identifier");
        node
    }

    fn refine(
        cache: &mut CaptureCache<'_>,
        root: Node<'_>,
        node: Node<'_>,
        role: StructuralRole,
    ) -> QueryCandidate {
        let mut candidate = QueryCandidate {
            start: node.start_byte(),
            end: node.end_byte(),
            role,
            syntax: "python.identifier",
            required: false,
            native_depth: 0,
        };
        cache
            .refine(root, node, role, &mut candidate, &Cancellation::new())
            .unwrap();
        candidate
    }

    #[test]
    fn original_total_retains_all_writes_but_only_initial_definition() {
        let source = include_bytes!("../../tests/fixtures/python_module_updates/summarize_eval.py");
        let tree = tree(source);
        assert!(!tree.root_node().has_error());
        let name = tree
            .root_node()
            .descendant_for_byte_range(535, 540)
            .unwrap();
        assert_eq!(name.kind(), "identifier");
        let mut cache = CaptureCache::new(source, 16_384, true);
        let output = refine(
            &mut cache,
            tree.root_node(),
            name,
            StructuralRole::Definition,
        );
        assert_eq!(output.role, StructuralRole::Definition);
        assert_eq!(output.syntax, "python.module_variable_name");
        assert_eq!(output.start..output.end, 535..540);
        let key = cache.key(name, &Cancellation::new()).unwrap().unwrap();
        assert_eq!(cache.bindings.get(&key), Some(&2));
        assert_eq!(cache.ordinary_bindings.get(&key), Some(&1));
        assert!(cache.first_module_update.contains_key(&key));
    }

    #[test]
    fn renamed_direct_loop_and_conditional_updates_keep_one_initial_slot() {
        for source in [
            b"value = 1\nvalue += 2\n".as_slice(),
            b"amount = 7\nfor entry in []:\n    amount += entry\namount *= 3\n",
            b"tally = 9\nif ready:\n    tally -= 1\nelse:\n    tally += 4\n",
            b"score = 2\nwhile ready:\n    score /= 2\n",
        ] {
            let tree = tree(source);
            assert!(!tree.root_node().has_error());
            let end = source.iter().position(|byte| *byte == b' ').unwrap();
            let name = tree.root_node().descendant_for_byte_range(0, end).unwrap();
            let mut cache = CaptureCache::new(source, 16_384, true);
            let output = refine(
                &mut cache,
                tree.root_node(),
                name,
                StructuralRole::Definition,
            );
            assert_eq!(output.syntax, "python.module_variable_name", "{source:?}");
            let key = cache.key(name, &Cancellation::new()).unwrap().unwrap();
            assert_eq!(cache.bindings.get(&key), Some(&2));
            assert_eq!(cache.ordinary_bindings.get(&key), Some(&1));
        }
    }

    #[test]
    fn module_rebinding_withholds_the_initial_slot_but_local_writes_do_not() {
        for (source, keeps_module_definition) in [
            (b"value = 1\nvalue += 2\nvalue = 3\n".as_slice(), false),
            (b"value += 2\nvalue = 1\n", false),
            (b"value = 1\nfor value in []:\n    value += 2\n", false),
            (b"value = 1\ndef owned():\n    value += 2\n", true),
            (b"value = 1\nclass Owned:\n    value += 2\n", true),
            (b"value = 1\nimport other as value\nvalue += 2\n", false),
            (b"value = 1\nif (value := 2):\n    value += 3\n", false),
            (b"value = 1\ndel value\nvalue += 2\n", false),
            (b"value = 1\nglobals()['value'] = 2\nvalue += 3\n", false),
        ] {
            let tree = tree(source);
            assert!(!tree.root_node().has_error());
            let start = source
                .windows(7)
                .position(|bytes| bytes == b"value =")
                .unwrap();
            let name = tree
                .root_node()
                .descendant_for_byte_range(start, start + 5)
                .unwrap();
            let mut cache = CaptureCache::new(source, 16_384, true);
            let output = refine(
                &mut cache,
                tree.root_node(),
                name,
                StructuralRole::Definition,
            );
            if keeps_module_definition {
                assert_eq!(output.role, StructuralRole::Definition, "{source:?}");
                assert_eq!(output.syntax, "python.module_variable_name", "{source:?}");
                assert_eq!(output.start..output.end, name.byte_range());
            } else {
                assert_ne!(output.role, StructuralRole::Definition, "{source:?}");
            }
        }
    }

    #[test]
    fn explicit_global_update_uses_the_written_module_slot() {
        let source = b"value = 1\ndef owned():\n    global value\n    value += 2\n";
        let tree = tree(source);
        let root = tree.root_node();
        let name = root.descendant_for_byte_range(0, 5).unwrap();
        let mut cache = CaptureCache::new(source, 16_384, true);
        let written = refine(&mut cache, root, name, StructuralRole::Definition);
        assert_eq!(written.role, StructuralRole::Definition);
        assert_eq!(written.syntax, "python.directive_variable_name");
        assert_eq!(written.start..written.end, 0..5);

        let start = source
            .windows(8)
            .rposition(|part| part == b"value +=")
            .unwrap();
        let update = root.descendant_for_byte_range(start, start + 5).unwrap();
        let mut read = QueryCandidate {
            start,
            end: start + 5,
            role: StructuralRole::Reference,
            syntax: "python.augmented_target_load",
            required: false,
            native_depth: 0,
        };
        let marker = cache
            .refine_directive_effect(root, update, &mut read, &Cancellation::new())
            .unwrap()
            .expect("exact module target for the augmented read");
        assert_eq!(read.syntax, "python.global_name_read");
        assert_eq!(marker.syntax, "python.scope_target_before");
        assert_eq!(marker.start..marker.end, 0..start + 5);
    }

    #[test]
    fn augmented_operand_reads_and_calls_never_escape_unavailable_fence() {
        let source =
            b"value = 1\nvalue += 2\ncopy = value\nvalue()\nshadow = lambda value: value\n";
        let tree = tree(source);
        assert!(!tree.root_node().has_error());
        let mut cache = CaptureCache::new(source, 16_384, true);
        for start in source
            .windows(5)
            .enumerate()
            .filter_map(|(start, bytes)| (bytes == b"value" && start != 0).then_some(start))
        {
            let name = tree
                .root_node()
                .descendant_for_byte_range(start, start + 5)
                .unwrap();
            let output = refine(
                &mut cache,
                tree.root_node(),
                name,
                StructuralRole::Reference,
            );
            let expected = if source.get(start.saturating_sub(7)..start) == Some(b"copy = ") {
                "python.module_read"
            } else {
                "python.module_binding_unavailable"
            };
            assert_eq!(output.syntax, expected);
        }
        let start = source
            .windows(7)
            .position(|bytes| bytes == b"value()")
            .unwrap();
        let call = tree
            .root_node()
            .descendant_for_byte_range(start, start + 5)
            .unwrap();
        let output = refine(&mut cache, tree.root_node(), call, StructuralRole::Call);
        assert_eq!(output.syntax, "python.module_call_unavailable");
    }

    #[test]
    fn augmented_source_metadata_is_required_without_a_new_definition() {
        let source = b"value = 1\nvalue += 2\n";
        let tree = tree(source);
        let name = tree.root_node().descendant_for_byte_range(10, 15).unwrap();
        let update = name.parent().unwrap();
        assert_eq!(update.kind(), "augmented_assignment");
        let mut cache = CaptureCache::new(source, 16_384, true);
        let output = refine(
            &mut cache,
            tree.root_node(),
            update,
            StructuralRole::Signature,
        );
        assert_eq!(
            output.syntax,
            "python.augmented_assignment_binding_unavailable"
        );
        assert_eq!(output.role, StructuralRole::Signature);
        assert!(output.required);
        assert_eq!(output.start..output.end, update.byte_range());
    }

    #[test]
    fn updated_binding_still_refuses_partial_recovery_zero_work_and_cancellation() {
        let source = b"value = 1\nvalue += 2\n";
        let tree = tree(source);
        let name = first_name(&tree, source, b"value");
        for (maximum, complete) in [(0, true), (16_384, false)] {
            let mut cache = CaptureCache::new(source, maximum, complete);
            let output = refine(
                &mut cache,
                tree.root_node(),
                name,
                StructuralRole::Definition,
            );
            assert_eq!(output.role, StructuralRole::Signature);
        }
        let cancel = Cancellation::new();
        cancel.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        let mut cache = CaptureCache::new(source, 16_384, true);
        let mut candidate = QueryCandidate {
            start: 0,
            end: 5,
            role: StructuralRole::Definition,
            syntax: "python.identifier",
            required: false,
            native_depth: 0,
        };
        assert!(matches!(
            cache.refine(
                tree.root_node(),
                name,
                StructuralRole::Definition,
                &mut candidate,
                &cancel
            ),
            Err(AdapterError::Cancelled { .. })
        ));
        let broken = b"value = 1\nvalue += (\n";
        let tree = self::tree(broken);
        assert!(tree.root_node().has_error());
        let name = first_name(&tree, broken, b"value");
        let mut cache = CaptureCache::new(broken, 16_384, true);
        assert_eq!(
            refine(
                &mut cache,
                tree.root_node(),
                name,
                StructuralRole::Definition
            )
            .role,
            StructuralRole::Signature
        );
    }
}

#[cfg(test)]
mod module_read_tests {
    use super::*;

    fn tree(source: &[u8]) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        parser.parse(source, None).unwrap()
    }

    fn candidate(node: Node<'_>, role: StructuralRole) -> QueryCandidate {
        QueryCandidate {
            start: node.start_byte(),
            end: node.end_byte(),
            role,
            syntax: "python.identifier",
            required: false,
            native_depth: 0,
        }
    }

    #[test]
    fn full_original_reference_has_exact_required_native_target_end_window() {
        let source = include_bytes!("../../tests/fixtures/python_module_updates/summarize_eval.py");
        let tree = tree(source);
        assert!(!tree.root_node().has_error());
        let root = tree.root_node();
        let node = root.descendant_for_byte_range(1020, 1025).unwrap();
        assert_eq!(node.kind(), "identifier");
        let mut cache = CaptureCache::new(source, 16_384, true);
        for role in [StructuralRole::Reference, StructuralRole::Scope] {
            let mut output = candidate(node, role);
            assert!(
                cache
                    .refine(root, node, role, &mut output, &Cancellation::new())
                    .unwrap()
            );
            assert!(output.required);
            if role == StructuralRole::Reference {
                assert_eq!(output.syntax, "python.module_read");
                assert_eq!(output.start..output.end, 1020..1025);
            } else {
                assert_eq!(output.role, StructuralRole::Signature);
                assert_eq!(output.syntax, "python.module_target");
                assert_eq!(output.start..output.end, 540..1025);
            }
        }
        let mut context = candidate(root, StructuralRole::Signature);
        assert!(
            cache
                .refine(
                    root,
                    root,
                    StructuralRole::Signature,
                    &mut context,
                    &Cancellation::new()
                )
                .unwrap()
        );
        assert_eq!(context.syntax, "python.module_binding_context");
        assert_eq!(context.start..context.end, 0..source.len());
        assert!(context.required);
    }

    #[test]
    fn only_current_flat_module_assignment_operands_gain_read_certificates() {
        for (source, allowed) in [
            ("value = 1\nvalue += 2\ncopy = value / 2", true),
            (
                "amount = 3\nfor entry in []:\n    amount += entry\ncopy = (amount + 1) / 2\n",
                true,
            ),
            ("value = 1\nvalue += 2\ncopy = lambda value: value\n", false),
            ("value = 1\nvalue += 2\ncopy = value()\n", false),
            ("value = 1\nvalue += 2\ncopy = holder.value\n", false),
            ("value = 1\nvalue += 2\ncopy = value[0]\n", false),
            (
                "value = 1\nvalue += 2\ncopy = [value for value in []]\n",
                false,
            ),
            (
                "value = 1\nvalue += 2\ndef owned(value=value):\n    return value\n",
                false,
            ),
            (
                "value = 1\nvalue += 2\ncopy = value if ready else 0\n",
                false,
            ),
            ("value = 1\nvalue = 2\ncopy = value\n", false),
        ] {
            let source = source.as_bytes();
            let tree = tree(source);
            assert!(!tree.root_node().has_error());
            let name = if source.starts_with(b"amount") {
                b"amount".as_slice()
            } else {
                b"value".as_slice()
            };
            let start = source
                .windows(name.len())
                .rposition(|part| part == name)
                .unwrap();
            let node = tree
                .root_node()
                .descendant_for_byte_range(start, start + name.len())
                .unwrap();
            let mut cache = CaptureCache::new(source, 16_384, true);
            let mut output = candidate(node, StructuralRole::Scope);
            assert_eq!(
                cache
                    .refine(
                        tree.root_node(),
                        node,
                        StructuralRole::Scope,
                        &mut output,
                        &Cancellation::new()
                    )
                    .unwrap(),
                allowed,
                "{source:?}"
            );
        }
    }

    #[test]
    fn direct_module_iterable_operands_keep_exact_assignment_markers() {
        for source in [
            "LIMIT = 4\nfor item in producer(LIMIT):\n    unrelated = 1\n",
            "BASE = 1\nLIMIT = 4\nfor entry in make(BASE, (LIMIT + 1) / 2):\n    pass\n",
            "LIMIT = 4\nLIMIT += 1\nfor renamed in arbitrary(LIMIT): pass\n",
            "note = 'leaf'\nLIMIT = 4\nfor item in producer(LIMIT): pass\n",
            "note = \"surf\"\nLIMIT = 4\nfor item in producer(LIMIT): pass\n",
            "# quotes \"'''\" are comment text\nLIMIT = 4\nfor item in producer(LIMIT): pass\n",
        ] {
            let source = source.as_bytes();
            let parsed = tree(source);
            assert!(!parsed.root_node().has_error());
            let root = parsed.root_node();
            let start = source
                .windows(5)
                .rposition(|part| part == b"LIMIT")
                .unwrap();
            let node = root.descendant_for_byte_range(start, start + 5).unwrap();
            let mut cache = CaptureCache::new(source, 16_384, true);
            for role in [StructuralRole::Reference, StructuralRole::Scope] {
                let mut output = candidate(node, role);
                assert!(
                    cache
                        .refine(root, node, role, &mut output, &Cancellation::new())
                        .unwrap()
                );
                assert!(output.required);
                if role == StructuralRole::Reference {
                    assert_eq!(output.syntax, "python.module_read");
                    assert_eq!(output.start..output.end, start..start + 5);
                } else {
                    let declaration = source.windows(5).position(|part| part == b"LIMIT").unwrap();
                    assert_eq!(output.role, StructuralRole::Signature);
                    let witness_start = match output.syntax {
                        "python.scope_target_before" => declaration,
                        "python.module_target" => declaration + 5,
                        other => panic!("unexpected module read carrier: {other}"),
                    };
                    assert_eq!(output.start..output.end, witness_start..start + 5);
                }
            }
            let mut owner = node;
            while owner.kind() != "for_statement" {
                owner = owner.parent().unwrap();
            }
            let mut output = candidate(owner, StructuralRole::Signature);
            assert!(
                cache
                    .refine(
                        root,
                        owner,
                        StructuralRole::Signature,
                        &mut output,
                        &Cancellation::new()
                    )
                    .unwrap()
            );
            assert_eq!(output.syntax, "python.module_iterable_context");
            assert!(output.required);
            assert_eq!(
                source.get(output.start..output.start + 4),
                Some(b"for ".as_slice())
            );
            assert_eq!(source.get(output.end - 1), Some(&b':'));
            assert!(output.end < owner.end_byte());
        }
    }

    #[test]
    fn module_iterable_context_rejects_shadowed_and_nonflat_operands() {
        for source in [
            "LIMIT = 1\nfor LIMIT in producer(LIMIT): pass\n",
            "LIMIT = 1\nLIMIT = 2\nfor item in producer(LIMIT): pass\n",
            "for item in producer(LIMIT): pass\nLIMIT = 1\n",
            "LIMIT = 1\ndef nested():\n    LIMIT = 2\nfor item in producer(LIMIT): pass\n",
            "LIMIT = 1\nimport other as LIMIT\nfor item in producer(LIMIT): pass\n",
            "LIMIT = 1\nexec(code)\nfor item in producer(LIMIT): pass\n",
            "LIMIT = 1\ndef nested():\n    for item in producer(LIMIT): pass\n",
            "LIMIT = 1\nfor outer in things:\n    for item in producer(LIMIT): pass\n",
            "LIMIT = 1\nfor item in producer(stop=LIMIT): pass\n",
            "LIMIT = 1\nfor item in producer(*LIMIT): pass\n",
            "LIMIT = 1\nfor item in holder.producer(LIMIT): pass\n",
            "LIMIT = 1\nfor item in producer(LIMIT[0]): pass\n",
            "LIMIT = 1\nfor item in producer(nested(LIMIT)): pass\n",
            "LIMIT = 1\nfor item in producer([LIMIT for entry in things]): pass\n",
            "LIMIT = 1\nfor item in producer((LIMIT := 2)): pass\n",
            "LIMIT = 1\nfor item in producer(\n    LIMIT\n): pass\n",
            "LIMIT = 1\nfor item in producer(LIMIT, 'text'): pass\n",
        ] {
            let source = source.as_bytes();
            let parsed = tree(source);
            assert!(!parsed.root_node().has_error(), "{source:?}");
            let root = parsed.root_node();
            let call = source
                .windows(9)
                .position(|part| part == b"producer(")
                .unwrap();
            let start = call
                + source[call..]
                    .windows(5)
                    .position(|part| part == b"LIMIT")
                    .unwrap();
            let node = root.descendant_for_byte_range(start, start + 5).unwrap();
            let mut cache = CaptureCache::new(source, 16_384, true);
            assert!(
                cache
                    .read_target(root, node, &Cancellation::new())
                    .unwrap()
                    .is_none(),
                "{source:?}"
            );
            let mut owner = node;
            while owner.kind() != "for_statement" {
                owner = owner.parent().unwrap();
            }
            let mut output = candidate(owner, StructuralRole::Signature);
            assert!(
                !cache
                    .refine(
                        root,
                        owner,
                        StructuralRole::Signature,
                        &mut output,
                        &Cancellation::new()
                    )
                    .unwrap(),
                "{source:?}"
            );
        }
    }

    #[test]
    fn module_iterable_context_preserves_partial_work_and_cancellation_refusals() {
        let source = b"LIMIT = 4\nfor item in producer(LIMIT): pass\n";
        let parsed = tree(source);
        let root = parsed.root_node();
        let owner = root.named_child(1).unwrap();
        for (maximum, complete) in [(0, true), (16_384, false)] {
            let mut cache = CaptureCache::new(source, maximum, complete);
            let mut output = candidate(owner, StructuralRole::Signature);
            assert!(
                !cache
                    .refine(
                        root,
                        owner,
                        StructuralRole::Signature,
                        &mut output,
                        &Cancellation::new()
                    )
                    .unwrap()
            );
        }
        let cancellation = Cancellation::new();
        cancellation.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        let mut cache = CaptureCache::new(source, 16_384, true);
        let mut output = candidate(owner, StructuralRole::Signature);
        assert!(matches!(
            cache.refine(
                root,
                owner,
                StructuralRole::Signature,
                &mut output,
                &cancellation
            ),
            Err(AdapterError::Cancelled { .. })
        ));
    }

    #[test]
    fn multiline_prefixes_withhold_only_the_new_iterable_context() {
        for prefix in [
            "note = \"\"\"closed\"\"\"\n",
            "note = f\"{1}\"\n",
            "note = 1 + \\\n    2\n",
        ] {
            let source = format!("{prefix}LIMIT = 4\nfor item in producer(LIMIT): pass\n");
            let parsed = tree(source.as_bytes());
            assert!(!parsed.root_node().has_error(), "{source}");
            let root = parsed.root_node();
            let at = source.rfind("LIMIT").unwrap();
            let node = root.descendant_for_byte_range(at, at + 5).unwrap();
            let mut cache = CaptureCache::new(source.as_bytes(), 16_384, true);
            assert!(
                cache
                    .read_target(root, node, &Cancellation::new())
                    .unwrap()
                    .is_none(),
                "{source}"
            );
            let mut output = candidate(node, StructuralRole::Scope);
            assert!(
                cache
                    .refine(
                        root,
                        node,
                        StructuralRole::Scope,
                        &mut output,
                        &Cancellation::new()
                    )
                    .unwrap()
            );
            assert_eq!(output.syntax, "python.scope_target_before");
            assert_eq!(output.start..output.end, prefix.len()..at + 5);
        }
    }
}

#[cfg(test)]
mod conditional_tests {
    use super::*;

    fn parsed(source: &[u8]) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        parser.parse(source, None).unwrap()
    }

    fn name<'tree>(root: Node<'tree>, source: &[u8]) -> Node<'tree> {
        let start = source
            .windows(7)
            .position(|part| part == b"value =")
            .unwrap();
        let name = root.descendant_for_byte_range(start, start + 5).unwrap();
        assert_eq!(name.kind(), "identifier");
        name
    }

    #[test]
    fn conditional_identity_requires_complete_clean_bounded_uncancelled_source() {
        let source = b"if ready:\n    value = 1\n";
        let tree = parsed(source);
        let root = tree.root_node();
        let assignment = name(root, source).parent().unwrap();
        let cancel = Cancellation::new();
        let mut bounded = CaptureCache::new(source, 0, true);
        assert!(
            !bounded
                .admitted_conditional_assignment(root, assignment, &cancel)
                .unwrap()
        );
        assert!(bounded.exhausted());
        let mut partial = CaptureCache::new(source, 256, false);
        assert!(
            !partial
                .admitted_conditional_assignment(root, assignment, &cancel)
                .unwrap()
        );
        let cancel = Cancellation::new();
        cancel.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        let mut complete = CaptureCache::new(source, 256, true);
        assert!(matches!(
            complete.admitted_conditional_assignment(root, assignment, &cancel),
            Err(AdapterError::Cancelled { .. })
        ));
        let malformed = b"if ready:\n    value = 1\nif broken\n    pass\n";
        let tree = parsed(malformed);
        let root = tree.root_node();
        let assignment = name(root, malformed).parent().unwrap();
        assert!(root.has_error());
        let mut cache = CaptureCache::new(malformed, 256, true);
        assert!(
            !cache
                .admitted_conditional_assignment(root, assignment, &Cancellation::new())
                .unwrap()
        );
    }

    #[test]
    fn conditional_census_fences_uses_without_granting_direct_read_targets() {
        let source = b"if ready:\n    value = 1\nresult = value + 2\nvalue()\n";
        let tree = parsed(source);
        let root = tree.root_node();
        let name = name(root, source);
        let mut cache = CaptureCache::new(source, 256, true);
        let cancel = Cancellation::new();
        assert!(
            cache
                .admitted_conditional_assignment(root, name.parent().unwrap(), &cancel)
                .unwrap()
        );
        let key = cache.key(name, &cancel).unwrap().unwrap();
        assert!(cache.conditional_names.contains(&key));
        assert!(!cache.module_names.contains(&key));
        assert!(!cache.initial_assignments.contains_key(&key));
        for (start, role, expected) in [
            (
                source
                    .windows(9)
                    .position(|part| part == b"value + 2")
                    .unwrap(),
                StructuralRole::Reference,
                "python.module_binding_unavailable",
            ),
            (
                source
                    .windows(7)
                    .position(|part| part == b"value()")
                    .unwrap(),
                StructuralRole::Call,
                "python.module_call_unavailable",
            ),
        ] {
            let node = root.descendant_for_byte_range(start, start + 5).unwrap();
            assert!(cache.read_target(root, node, &cancel).unwrap().is_none());
            let mut candidate = QueryCandidate {
                start,
                end: start + 5,
                role,
                syntax: "python.identifier",
                required: false,
                native_depth: 0,
            };
            assert!(
                cache
                    .refine(root, node, role, &mut candidate, &cancel)
                    .unwrap()
            );
            assert_eq!(candidate.syntax, expected);
        }
    }

    #[test]
    fn conditional_ancestry_rejects_other_control_families_and_lexical_owners() {
        for source in [
            "if ready:\n    value = 1\nelse:\n    value = 2\n",
            "value = 0\nif ready:\n    value = 1\n",
            "if ready:\n    value = 1\nvalue += 2\n",
            "class Owner:\n    if ready:\n        value = 1\n",
            "def owner():\n    if ready:\n        value = 1\n",
            "for item in []:\n    if ready:\n        value = 1\n",
            "while ready:\n    pass\nelse:\n    value = 1\n",
            "if ready:\n    value = 1\n\u{212a} = 2\n",
        ] {
            let tree = parsed(source.as_bytes());
            let root = tree.root_node();
            assert!(!root.has_error(), "{source}");
            let assignment = name(root, source.as_bytes()).parent().unwrap();
            let mut cache = CaptureCache::new(source.as_bytes(), 16_384, true);
            assert!(
                !cache
                    .admitted_conditional_assignment(root, assignment, &Cancellation::new())
                    .unwrap(),
                "{source}"
            );
        }
    }
}
