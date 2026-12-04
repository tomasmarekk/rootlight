//! Certify written bindings using a complete census of native lexical scopes.

use super::{CaptureCache, EvaluationScope, NameKey, returned_functions::returned_binding};
use std::collections::{HashMap, HashSet};
use std::ops::Range;

use rootlight_adapter_sdk::{AdapterError, SinkError};
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

/// One bounded complete-source certificate for written module binders.
#[derive(Default)]
pub(super) struct ModuleBindings {
    complete: bool,
    unknown: bool,
    generic_headers: bool,
    generic_subscription_unknown: bool,
    copied_namespace: bool,
    bindings: HashMap<NameKey, u8>,
    context_targets: HashMap<NameKey, ModuleContextTarget>,
    module_iterations: HashMap<NameKey, Vec<ModuleContextTarget>>,
    direct_imports: HashMap<NameKey, WrittenImport>,
    attribute_writes: HashSet<(NameKey, NameKey)>,
    directives: HashMap<usize, Directives>,
    callables: HashMap<NameKey, WrittenCallable>,
    function_locals: HashMap<usize, LocalNames>,
    directive_names: HashSet<NameKey>,
    directive_slots: HashMap<(Option<usize>, NameKey), Option<(usize, usize)>>,
    directive_definitions: HashSet<usize>,
    nonlocal_writes: HashSet<NameKey>,
    directive_unknown: bool,
    local: Option<LocalScopeBindings>,
}

#[derive(Default)]
struct LocalScopeBindings {
    class_private: bool,
    enclosing_function: bool,
    formals: HashMap<NameKey, Option<usize>>,
    first_reads: HashMap<NameKey, usize>,
    assignment_targets: HashMap<NameKey, (usize, usize)>,
    imports: HashSet<NameKey>,
    repeated_assignments: HashMap<NameKey, Option<RepeatedAssignment>>,
    iterations: HashMap<NameKey, usize>,
    callables: HashMap<NameKey, WrittenLocalCallable>,
    written: HashSet<NameKey>,
    deleted: HashSet<NameKey>,
}

#[derive(Clone, Copy)]
pub(super) struct WrittenLocalCallable {
    pub(super) name_start: usize,
    declaration: usize,
    direct_body: bool,
    decorated: bool,
    direct_suite: Option<(usize, usize)>,
}

impl WrittenLocalCallable {
    pub(super) fn captured_dispatch(self, reader: usize, site: usize) -> bool {
        !self.decorated
            && self.name_start < site
            && (self.direct_body || self.declaration == reader)
    }

    pub(super) fn direct_dispatch(
        self,
        cache: &mut CaptureCache<'_>,
        mut site: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        let Some((suite, declaration_end)) = self.direct_suite else {
            return Ok(false);
        };
        if site.start_byte() < declaration_end {
            return Ok(false);
        }
        // Reaching a later statement in the same suite requires executing the definition.
        while let Some(parent) = site.parent() {
            if !cache.step(cancel)? {
                return Ok(false);
            }
            if parent.id() == suite {
                return Ok(site.start_byte() >= declaration_end);
            }
            site = parent;
        }
        Ok(false)
    }
}

struct RepeatedAssignment {
    first: usize,
    needs_explicit_declaration: bool,
    exception_alias: bool,
}

#[derive(Default)]
struct Directives {
    global: HashSet<NameKey>,
    nonlocal: HashSet<NameKey>,
}

#[derive(Default)]
struct LocalNames {
    unknown: bool,
    decorated: bool,
    names: HashSet<NameKey>,
}

struct WrittenCallable {
    name_start: usize,
    declaration_end: usize,
    generic: bool,
    function: bool,
    returned_function: Option<Range<usize>>,
    decorated: bool,
    decorator: Option<WrittenDecorator>,
    plain_generic_class: bool,
}

#[derive(Clone, Copy)]
struct WrittenDecorator {
    key: NameKey,
    start: usize,
}

struct WrittenImport {
    name_start: usize,
    available_after: usize,
    from_module: bool,
    conditional_suite: Option<Range<usize>>,
}

impl WrittenImport {
    fn available_at(&self, position: usize) -> bool {
        self.available_after <= position
            && self
                .conditional_suite
                .as_ref()
                .is_none_or(|suite| position <= suite.end)
    }
}

pub(super) enum ModuleSlot {
    Written(usize),
    TypeParameter,
    Unavailable,
}

#[derive(Clone, Copy)]
pub(super) struct ModuleContextTarget {
    pub(super) name_start: usize,
    pub(super) available_after: usize,
    pub(super) available_until: Option<usize>,
}

#[derive(Clone, Copy)]
enum Owner {
    Module,
    Local(usize),
    Comprehension,
}

#[derive(Clone, Copy)]
enum Target {
    Ordinary,
    Formal,
    Assignment,
    InitializedAssignment(usize),
    PlainAssignment(usize),
    AnnotationOnly,
    Import(usize),
    AugmentedAssignment,
    Deletion,
    ContextAssignment(usize),
    Iteration,
    ModuleIteration { begin: usize, end: usize },
    Walrus(usize),
    PatternCapture,
    ExceptionAlias { begin: usize, end: usize },
}

#[derive(Clone, Copy)]
enum Pass {
    Directives,
    Bindings,
    ScopeBindings,
    DirectiveTargets,
    DirectiveNames,
}

impl ModuleBindings {
    pub(super) fn empty_copied_namespace() -> Self {
        Self {
            complete: true,
            copied_namespace: true,
            ..Self::default()
        }
    }

    /// Admit one written binder only when ownership and uniqueness are complete.
    pub(super) fn is_unique(&self, key: NameKey) -> bool {
        !self.generic_headers && self.unique_written_name(key)
    }

    pub(super) fn unique_written_name(&self, key: NameKey) -> bool {
        self.complete && !self.unknown && self.bindings.get(&key) == Some(&1)
    }

    pub(super) fn has_written_count(&self, key: NameKey, writes: usize) -> bool {
        self.complete
            && !self.unknown
            && u8::try_from(writes)
                .is_ok_and(|count| count != u8::MAX && self.bindings.get(&key) == Some(&count))
    }

    pub(super) fn confirms_no_nonlocal_write(&self, key: NameKey) -> bool {
        self.complete && !self.unknown && !self.nonlocal_writes.contains(&key)
    }

    pub(super) fn module_context_target(
        &self,
        key: NameKey,
        position: usize,
    ) -> Option<ModuleContextTarget> {
        if let Some(iterations) = self
            .module_iterations
            .get(&key)
            .filter(|iterations| self.has_written_count(key, iterations.len()))
        {
            let first = *iterations.first()?;
            let active = iterations.iter().find(|iteration| {
                iteration.name_start == position
                    || (iteration.available_after <= position
                        && iteration
                            .available_until
                            .is_some_and(|last| position <= last))
            });
            return Some(ModuleContextTarget {
                name_start: first.name_start,
                ..active.copied().unwrap_or(first)
            });
        }
        self.unique_written_name(key).then_some(())?;
        self.context_targets.get(&key).copied()
    }

    pub(super) fn preceding_import(&self, key: NameKey, use_start: usize) -> Option<usize> {
        self.unique_written_name(key).then_some(())?;
        let binding = self.direct_imports.get(&key)?;
        binding
            .available_at(use_start)
            .then_some(binding.name_start)
    }

    pub(super) fn visible_from_import(
        &self,
        cache: &mut CaptureCache<'_>,
        root: Node<'_>,
        site: Node<'_>,
        direct_callee: bool,
        cancel: &Cancellation,
    ) -> Result<Option<ModuleSlot>, AdapterError> {
        let Some(key) = cache.key(site, cancel)? else {
            return Ok(None);
        };
        let Some(binding) = self
            .direct_imports
            .get(&key)
            .filter(|binding| binding.from_module && self.unique_written_name(key))
        else {
            return Ok(None);
        };
        let available = binding.available_at(site.start_byte());
        if !available && binding.conditional_suite.is_none() {
            return Ok(None);
        }
        let visible = Self::visible_module_binding(
            cache,
            root,
            site,
            key,
            binding.name_start,
            direct_callee,
            cancel,
        )?;
        // A conditional import can reach later code in its own suite only.
        if !available && matches!(visible, Some(ModuleSlot::Written(_))) {
            return Ok(Some(ModuleSlot::Unavailable));
        }
        Ok(visible)
    }

    fn visible_module_binding(
        cache: &mut CaptureCache<'_>,
        root: Node<'_>,
        site: Node<'_>,
        key: NameKey,
        binding_start: usize,
        direct_callee: bool,
        cancel: &Cancellation,
    ) -> Result<Option<ModuleSlot>, AdapterError> {
        let mut current = site;
        let mut skips_class_namespace = false;
        let mut in_for_iterable = false;
        while let Some(scope) = current.parent() {
            if !cache.step(cancel)? {
                return Ok(None);
            }
            if scope.kind() == "class_definition"
                && ((!direct_callee && scope.child_by_field_name("superclasses") == Some(current))
                    || cache.source.get(site.byte_range()).is_some_and(|spelling| {
                        spelling.starts_with(b"__") && !spelling.ends_with(b"__")
                    }))
            {
                return Ok(None);
            }
            if let Some(parameters) = scope.child_by_field_name("type_parameters") {
                let mut cursor = parameters.walk();
                for parameter in parameters.named_children(&mut cursor) {
                    if !cache.step(cancel)? {
                        return Ok(None);
                    }
                    if parameter.kind() == "comment" {
                        continue;
                    }
                    let Some(binder) =
                        super::super::python_parameters::type_parameter_binder(parameter)
                    else {
                        return Ok(None);
                    };
                    let Some(binder_key) = cache.key(binder, cancel)? else {
                        return Ok(None);
                    };
                    if binder_key == key {
                        return Ok(Some(ModuleSlot::TypeParameter));
                    }
                }
            }
            let body = scope.child_by_field_name("body") == Some(current);
            match scope.kind() {
                "module" => return Ok(Some(ModuleSlot::Written(binding_start))),
                "function_definition" if body => {
                    cache.cache_locals(root, scope, cancel)?;
                    if !cache
                        .local_functions
                        .get(&scope.id())
                        .and_then(Option::as_ref)
                        .is_some_and(|locals| locals.proof.can_read_original_binding(key))
                    {
                        return Ok(None);
                    }
                    skips_class_namespace = true;
                }
                "class_definition" if body && !skips_class_namespace => {
                    // The written namespace can certify lexical fallback without certifying a call.
                    if let Some(arguments) = scope.child_by_field_name("superclasses")
                        && (direct_callee
                            || Self::explicit_class_namespace(cache, arguments, cancel)?)
                    {
                        return Ok(None);
                    }
                    if !cache.scope_leaves_name_unbound(scope, key, cancel)? {
                        return Ok(None);
                    }
                }
                "lambda" if body => return Ok(None),
                "type" | "type_alias_statement" | "type_parameter" => return Ok(None),
                "list_comprehension"
                | "set_comprehension"
                | "dictionary_comprehension"
                | "generator_expression"
                    if !in_for_iterable
                        || !super::super::python_written_effects::first_comprehension_clause(
                            scope,
                            current,
                            || cache.step(cancel),
                        )? =>
                {
                    cache.cache_comprehension(root, scope, cancel)?;
                    if !cache
                        .comprehensions
                        .get(&scope.id())
                        .and_then(Option::as_ref)
                        .is_some_and(|names| !names.contains_key(&key))
                    {
                        return Ok(None);
                    }
                    skips_class_namespace = true;
                }
                _ => {}
            }
            in_for_iterable = scope.kind() == "for_in_clause"
                && scope.child_by_field_name("right") == Some(current);
            current = scope;
        }
        Ok(None)
    }

    fn explicit_class_namespace(
        cache: &mut CaptureCache<'_>,
        arguments: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        let mut cursor = arguments.walk();
        for argument in arguments.named_children(&mut cursor) {
            if !cache.step(cancel)?
                || argument.kind() == "dictionary_splat"
                || (argument.kind() == "keyword_argument"
                    && argument.child_by_field_name("name").is_some_and(|name| {
                        cache.source.get(name.byte_range()) == Some(b"metaclass")
                    }))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn generic_origin(&self, key: NameKey) -> Option<usize> {
        (!self.generic_subscription_unknown && self.unique_written_name(key)).then_some(())?;
        self.callables
            .get(&key)
            .filter(|item| item.plain_generic_class)
            .map(|item| item.name_start)
    }

    pub(super) fn visible_generic_origin(
        &self,
        cache: &mut CaptureCache<'_>,
        root: Node<'_>,
        receiver: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<usize>, AdapterError> {
        let Some(key) = cache.key(receiver, cancel)? else {
            return Ok(None);
        };
        let Some(start) = self
            .generic_origin(key)
            .filter(|start| *start < receiver.start_byte())
        else {
            return Ok(None);
        };
        if self.callables[&key].declaration_end > receiver.start_byte()
            && cache.local_owner(receiver, cancel)?.is_none()
        {
            return Ok(None);
        }
        let visible =
            Self::visible_module_binding(cache, root, receiver, key, start, true, cancel)?;
        Ok(matches!(visible, Some(ModuleSlot::Written(_))).then_some(start))
    }

    /// Certify the module binding visible to one bare callee, without claiming dispatch.
    pub(super) fn callee_binding(
        &self,
        cache: &mut CaptureCache<'_>,
        site: Node<'_>,
        for_call: bool,
        cancel: &Cancellation,
    ) -> Result<Option<usize>, AdapterError> {
        let Some(key) = cache.key(site, cancel)? else {
            return Ok(None);
        };
        let unique = if for_call {
            self.is_unique(key)
        } else {
            self.unique_written_name(key)
        };
        let in_class_base = !for_call && super::super::python_class_base_argument(site);
        let Some(callable) = self.callables.get(&key).filter(|callable| {
            unique
                && (for_call || !callable.generic || in_class_base)
                && (!callable.decorated || in_class_base && !callable.function)
        }) else {
            return Ok(None);
        };
        let owner = if for_call {
            Self::owner(cache, site, Target::Ordinary, cancel)?
        } else {
            match cache.evaluation_scope_with_headers(site, in_class_base, cancel)? {
                Some(EvaluationScope::Module) => Some(Owner::Module),
                Some(EvaluationScope::Function(function)) => Some(Owner::Local(function.id())),
                Some(EvaluationScope::Comprehension(_)) | None => None,
            }
        };
        let visible = match owner {
            Some(Owner::Module) => callable.declaration_end <= site.start_byte(),
            Some(Owner::Local(id)) => self.function_locals.get(&id).is_some_and(|locals| {
                !locals.unknown && (!for_call || !locals.decorated) && !locals.names.contains(&key)
            }),
            Some(Owner::Comprehension) | None => false,
        };
        Ok(visible.then_some(callable.name_start))
    }

    pub(super) fn visible_module_function(
        &self,
        cache: &mut CaptureCache<'_>,
        root: Node<'_>,
        site: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<usize>, AdapterError> {
        let Some(key) = cache.key(site, cancel)? else {
            return Ok(None);
        };
        let Some(function) = self
            .callables
            .get(&key)
            .filter(|item| item.function && !item.decorated && self.unique_written_name(key))
        else {
            return Ok(None);
        };
        if function.declaration_end > site.start_byte()
            && cache.local_owner(site, cancel)?.is_none()
        {
            return Ok(None);
        }
        let start = function.name_start;
        let slot = Self::visible_module_binding(cache, root, site, key, start, true, cancel)?;
        Ok(matches!(slot, Some(ModuleSlot::Written(_))).then_some(start))
    }

    pub(super) fn visible_decorated_callable(
        &self,
        cache: &mut CaptureCache<'_>,
        root: Node<'_>,
        site: Node<'_>,
        for_call: bool,
        cancel: &Cancellation,
    ) -> Result<Option<usize>, AdapterError> {
        let Some(key) = cache.key(site, cancel)? else {
            return Ok(None);
        };
        let Some(callable) = self.callables.get(&key).filter(|item| {
            item.decorated && (!for_call || item.function) && self.unique_written_name(key)
        }) else {
            return Ok(None);
        };
        if callable.declaration_end > site.start_byte()
            && cache.local_owner(site, cancel)?.is_none()
        {
            return Ok(None);
        }
        let start = callable.name_start;
        let slot = Self::visible_module_binding(cache, root, site, key, start, true, cancel)?;
        Ok(matches!(slot, Some(ModuleSlot::Written(_))).then_some(start))
    }

    pub(super) fn decorated_wrapper(
        &self,
        cache: &mut CaptureCache<'_>,
        root: Node<'_>,
        site: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<(Range<usize>, usize)>, AdapterError> {
        let Some(key) = cache.key(site, cancel)? else {
            return Ok(None);
        };
        let Some(decorator) = self.callables.get(&key).and_then(|item| item.decorator) else {
            return Ok(None);
        };
        let Some(factory) = self.callables.get(&decorator.key) else {
            return Ok(None);
        };
        if !factory.function
            || factory.decorated
            || self.has_attribute_write(key)
            || factory.declaration_end > decorator.start
            || self
                .visible_decorated_callable(cache, root, site, true, cancel)?
                .is_none()
        {
            return Ok(None);
        }
        Ok(self
            .returned_function(decorator.key)
            .map(|nested| (nested, decorator.start)))
    }

    pub(super) fn returned_function(&self, key: NameKey) -> Option<Range<usize>> {
        (self.unique_written_name(key) && !self.has_attribute_write(key)).then_some(())?;
        self.callables.get(&key)?.returned_function.clone()
    }

    pub(super) fn written_export(&self, key: NameKey, start: usize) -> bool {
        self.unique_written_name(key)
            && self
                .callables
                .get(&key)
                .is_some_and(|item| item.name_start == start && !item.decorated)
    }

    pub(super) fn member_written(&self, receiver: NameKey, member: NameKey) -> bool {
        self.attribute_writes.contains(&(receiver, member))
    }

    fn has_attribute_write(&self, key: NameKey) -> bool {
        self.attribute_writes
            .iter()
            .any(|(receiver, _)| *receiver == key)
    }

    /// Inspect native scope ownership without changing the older read census.
    /// Incomplete, unsupported or exhausted inputs retain a refusing certificate.
    ///
    /// # Errors
    /// Returns typed cancellation or allocation failures from the shared budget.
    pub(super) fn build(
        cache: &mut CaptureCache<'_>,
        root: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Self, AdapterError> {
        Self::scan(cache, root, false, None, cancel)
    }

    pub(super) fn copied_namespace(
        cache: &mut CaptureCache<'_>,
        root: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Self, AdapterError> {
        Self::scan(cache, root, true, None, cancel)
    }

    pub(super) fn copied_fence_namespace(
        cache: &mut CaptureCache<'_>,
        root: Node<'_>,
        fence: Range<usize>,
        cancel: &Cancellation,
    ) -> Result<Self, AdapterError> {
        Self::scan(cache, root, true, Some(fence), cancel)
    }

    pub(super) fn copied_scope(
        cache: &mut CaptureCache<'_>,
        scope: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Self, AdapterError> {
        Self::scan_copied_scope(Self::empty_copied_namespace(), cache, scope, cancel)
    }

    fn scan_copied_scope(
        mut proof: Self,
        cache: &mut CaptureCache<'_>,
        scope: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let Some(body) = scope.child_by_field_name("body") else {
            proof.invalidate();
            return Ok(proof);
        };
        if scope.kind() == "function_definition" {
            proof.record_formals(cache, scope, cancel)?;
        }
        proof.walk(cache, body, Pass::ScopeBindings, cancel)?;
        proof.walk(cache, body, Pass::DirectiveNames, cancel)?;
        proof.complete = !cache.exhausted() && !scope.has_error() && !proof.directive_unknown;
        Ok(proof)
    }

    pub(super) fn for_local_function(
        cache: &mut CaptureCache<'_>,
        function: Node<'_>,
        class_private: bool,
        enclosing_function: bool,
        cancel: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let mut proof = Self::empty_copied_namespace();
        proof.local = Some(LocalScopeBindings {
            class_private,
            enclosing_function,
            ..LocalScopeBindings::default()
        });
        Self::scan_copied_scope(proof, cache, function, cancel)
    }

    pub(super) fn unique_local_initializer(&self, key: NameKey, assignment_end: usize) -> bool {
        self.is_unique(key)
            && self.local.as_ref().is_some_and(|local| {
                local
                    .first_reads
                    .get(&key)
                    .is_none_or(|start| *start >= assignment_end)
            })
    }

    pub(super) fn has_local_write(&self, key: NameKey) -> bool {
        self.local
            .as_ref()
            .is_some_and(|local| local.written.contains(&key))
    }

    pub(super) fn unique_local_iteration(&self, key: NameKey) -> Option<usize> {
        if !self.is_unique(key) {
            return None;
        }
        self.local.as_ref()?.iterations.get(&key).copied()
    }

    pub(super) fn unique_written_assignment(&self, key: NameKey) -> Option<(usize, usize)> {
        let binding = self.local.as_ref()?.assignment_targets.get(&key).copied()?;
        self.unique_local_initializer(key, binding.1)
            .then_some(binding)
    }

    pub(super) fn unique_written_import(&self, key: NameKey) -> Option<(usize, usize)> {
        self.local.as_ref()?.imports.contains(&key).then_some(())?;
        self.unique_written_assignment(key)
    }

    pub(super) fn repeated_assignment(&self, key: NameKey) -> Option<usize> {
        if !self.complete || self.unknown {
            return None;
        }
        let local = self.local.as_ref()?;
        let binding = local.repeated_assignments.get(&key)?.as_ref()?;
        (binding.needs_explicit_declaration || local.deleted.contains(&key))
            .then_some(binding.first)
    }

    fn record_local_read(
        &mut self,
        cache: &mut CaptureCache<'_>,
        node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        let Some(local) = self.local.as_mut() else {
            return Ok(());
        };
        if node.kind() == "identifier"
            && super::super::python_written_effects::written_identifier_load(node, cancel)?
            && cache.local_owner(node, cancel)?.is_some()
            && let Some(key) = cache.key(node, cancel)?
        {
            local
                .first_reads
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            local
                .first_reads
                .entry(key)
                .and_modify(|start| *start = (*start).min(node.start_byte()))
                .or_insert(node.start_byte());
        }
        Ok(())
    }

    pub(super) fn knows_callable(&self, key: NameKey) -> bool {
        self.is_unique(key)
            && self.callables.get(&key).is_some_and(|callable| {
                !callable.decorated && (!self.copied_namespace || !callable.generic)
            })
    }

    pub(super) fn can_read_original_binding(&self, key: NameKey) -> bool {
        self.complete && !self.unknown && !self.bindings.contains_key(&key)
    }

    pub(super) fn keeps_generic_origin(&self, key: NameKey) -> bool {
        !self.generic_subscription_unknown && self.can_read_original_binding(key)
    }

    pub(super) fn keeps_factory_origin(&self, key: NameKey) -> bool {
        self.can_read_original_binding(key) && !self.has_attribute_write(key)
    }

    pub(super) fn written_formal(&self, key: NameKey) -> Option<usize> {
        (self.complete && !self.unknown).then_some(())?;
        self.local.as_ref()?.formals.get(&key).copied().flatten()
    }

    pub(super) fn written_local_callable(&self, key: NameKey) -> Option<WrittenLocalCallable> {
        self.unique_written_name(key).then_some(())?;
        self.local.as_ref()?.callables.get(&key).copied()
    }

    pub(super) fn local_binding_is_not_deleted(&self, key: NameKey) -> bool {
        self.local
            .as_ref()
            .is_some_and(|local| !local.deleted.contains(&key))
    }

    pub(super) fn invalidate(&mut self) {
        self.complete = false;
    }

    pub(super) fn merge_written_names(
        &mut self,
        incoming: Self,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        self.complete &= incoming.complete;
        self.unknown |= incoming.unknown;
        self.generic_subscription_unknown |= incoming.generic_subscription_unknown;
        for (key, count) in incoming.bindings {
            cancel.check()?;
            self.record_binding_count(key, count)?;
        }
        self.attribute_writes
            .try_reserve(incoming.attribute_writes.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        for written in incoming.attribute_writes {
            cancel.check()?;
            self.attribute_writes.insert(written);
        }
        Ok(())
    }

    fn scan(
        cache: &mut CaptureCache<'_>,
        root: Node<'_>,
        copied_namespace: bool,
        fence: Option<Range<usize>>,
        cancel: &Cancellation,
    ) -> Result<Self, AdapterError> {
        cancel.check()?;
        let mut proof = Self {
            copied_namespace,
            ..Self::default()
        };
        let owns_source = if let Some(fence) = fence {
            fence.start <= root.start_byte()
                && root.end_byte() <= fence.end
                && fence.end <= cache.source.len()
        } else {
            (root.start_byte() == 0
                || root.start_byte() == 3 && cache.source.starts_with(b"\xef\xbb\xbf"))
                && root.end_byte() == cache.source.len()
        };
        if !cache.complete
            || !owns_source
            || root.kind() != "module"
            || root.parent().is_some()
            || root.has_error()
            || root.is_error()
            || root.is_missing()
        {
            return Ok(proof);
        }
        // A later global statement governs earlier writes in the same scope.
        if !copied_namespace {
            proof.walk(cache, root, Pass::Directives, cancel)?;
        }
        if !proof.unknown && !cache.exhausted() {
            proof.walk(cache, root, Pass::Bindings, cancel)?;
        }
        if !proof.unknown
            && !proof.directive_unknown
            && !proof.directive_names.is_empty()
            && !cache.exhausted()
        {
            proof.walk(cache, root, Pass::DirectiveTargets, cancel)?;
        }
        cancel.check()?;
        proof.complete = !cache.exhausted();
        Ok(proof)
    }

    fn owner(
        cache: &mut CaptureCache<'_>,
        mut node: Node<'_>,
        target: Target,
        cancel: &Cancellation,
    ) -> Result<Option<Owner>, AdapterError> {
        while let Some(parent) = node.parent() {
            if !cache.step(cancel)? {
                return Ok(None);
            }
            match parent.kind() {
                "module" => return Ok(Some(Owner::Module)),
                "function_definition" | "class_definition" | "lambda"
                    if parent.child_by_field_name("body") == Some(node) =>
                {
                    return Ok(Some(Owner::Local(parent.id())));
                }
                "list_comprehension"
                | "set_comprehension"
                | "dictionary_comprehension"
                | "generator_expression"
                    if !matches!(target, Target::Walrus(_)) =>
                {
                    return Ok(Some(Owner::Comprehension));
                }
                _ => {}
            }
            // Definition headers stay in the enclosing owner. Walrus targets
            // escape comprehension scopes, stopping at a lambda/function body.
            node = parent;
        }
        Ok(None)
    }

    fn directive(
        &mut self,
        cache: &mut CaptureCache<'_>,
        node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        let Some(owner) = Self::owner(cache, node, Target::Ordinary, cancel)? else {
            return Ok(());
        };
        let local = match owner {
            Owner::Local(id) => Some(id),
            Owner::Module if node.kind() == "global_statement" => None,
            Owner::Module | Owner::Comprehension => {
                self.unknown = true;
                return Ok(());
            }
        };
        let mut names = node.walk();
        for name in node.named_children(&mut names) {
            if name.kind() == "comment" {
                continue;
            }
            let Some(key) = cache.key(name, cancel)? else {
                self.unknown = true;
                return Ok(());
            };
            self.directive_names
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            self.directive_names.insert(key);
            let Some(id) = local else {
                continue;
            };
            self.directives
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            let directives = self.directives.entry(id).or_default();
            let (selected, other) = if node.kind() == "global_statement" {
                (&mut directives.global, &directives.nonlocal)
            } else {
                (&mut directives.nonlocal, &directives.global)
            };
            if other.contains(&key) {
                self.unknown = true;
            }
            selected
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            selected.insert(key);
        }
        Ok(())
    }

    fn record_directive_slot(
        &mut self,
        cache: &mut CaptureCache<'_>,
        owner: Owner,
        node: Node<'_>,
        site: Option<(usize, usize)>,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        if self.directive_names.is_empty() || matches!(owner, Owner::Comprehension) {
            return Ok(());
        }
        let Some(key) = cache.key(node, cancel)? else {
            self.directive_unknown = true;
            return Ok(());
        };
        // A class-private spelling can collide with an explicitly mangled name.
        if cache
            .source
            .get(node.byte_range())
            .is_some_and(|raw| raw.starts_with(b"__") && !raw.ends_with(b"__"))
            && matches!(owner, Owner::Local(_))
        {
            self.directive_unknown = true;
        }
        let local = match owner {
            Owner::Local(id) => Some(id),
            Owner::Module => None,
            Owner::Comprehension => return Ok(()),
        };
        let directives = local.and_then(|id| self.directives.get(&id));
        if directives.is_some_and(|scope| scope.nonlocal.contains(&key)) {
            self.nonlocal_writes
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            self.nonlocal_writes.insert(key);
            return Ok(());
        }
        if !self.directive_names.contains(&key)
            || directives.is_some_and(|scope| scope.global.contains(&key))
        {
            return Ok(());
        }
        self.directive_slots
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        self.directive_slots
            .entry((local, key))
            .and_modify(|slot| *slot = None)
            .or_insert(site);
        Ok(())
    }

    fn record_formals(
        &mut self,
        cache: &mut CaptureCache<'_>,
        function: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        let Some(parameters) = function.child_by_field_name("parameters") else {
            return Ok(());
        };
        let mut cursor = parameters.walk();
        for mut parameter in parameters.named_children(&mut cursor) {
            loop {
                if !cache.step(cancel)? {
                    return Ok(());
                }
                let binder = match parameter.kind() {
                    "identifier" => Some(parameter),
                    "default_parameter" | "typed_default_parameter" => {
                        parameter.child_by_field_name("name")
                    }
                    "typed_parameter" | "list_splat_pattern" | "dictionary_splat_pattern" => {
                        if let Some(first) = parameter.named_child(0) {
                            parameter = first;
                            continue;
                        }
                        None
                    }
                    "positional_separator" | "keyword_separator" | "comment" => break,
                    _ => None,
                };
                if let Some(binder) = binder {
                    if self.copied_namespace {
                        self.name(cache, binder, Target::Formal, cancel)?;
                    } else {
                        self.record_directive_slot(
                            cache,
                            Owner::Local(function.id()),
                            binder,
                            None,
                            cancel,
                        )?;
                    }
                } else {
                    self.directive_unknown = true;
                }
                break;
            }
        }
        Ok(())
    }

    fn directive_target(
        &self,
        cache: &mut CaptureCache<'_>,
        kind: &str,
        name: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<(usize, usize)>, AdapterError> {
        if self.unknown
            || self.directive_unknown
            || cache
                .source
                .get(name.byte_range())
                .is_some_and(|raw| raw.starts_with(b"__") && !raw.ends_with(b"__"))
        {
            return Ok(None);
        }
        let Some(key) = cache.key(name, cancel)? else {
            return Ok(None);
        };
        if kind == "global_statement" {
            return Ok(self.directive_slots.get(&(None, key)).copied().flatten());
        }
        let mut current = name;
        let mut inside_declaring_scope = true;
        while let Some(parent) = current.parent() {
            if !cache.step(cancel)? {
                return Ok(None);
            }
            if matches!(parent.kind(), "function_definition" | "class_definition")
                && parent.child_by_field_name("body") == Some(current)
            {
                if inside_declaring_scope {
                    inside_declaring_scope = false;
                } else if parent.kind() == "function_definition" {
                    if self
                        .directives
                        .get(&parent.id())
                        .is_some_and(|directives| directives.global.contains(&key))
                    {
                        return Ok(None);
                    }
                    if let Some(slot) = self.directive_slots.get(&(Some(parent.id()), key)) {
                        return Ok(*slot);
                    }
                }
            }
            current = parent;
        }
        Ok(None)
    }

    pub(super) fn selected_directive_target(
        &self,
        cache: &mut CaptureCache<'_>,
        kind: &str,
        name: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<usize>, AdapterError> {
        if !self.complete {
            return Ok(None);
        }
        Ok(self
            .directive_target(cache, kind, name, cancel)?
            .map(|(_, start)| start))
    }

    pub(super) fn defines_directive_slot(&self, assignment: Node<'_>) -> bool {
        self.complete && self.directive_definitions.contains(&assignment.id())
    }

    pub(super) fn written_effect_target(
        &self,
        cache: &mut CaptureCache<'_>,
        name: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<(&'static str, usize)>, AdapterError> {
        if !self.complete
            || self.directive_names.is_empty()
            || self.unknown
            || self.directive_unknown
        {
            return Ok(None);
        }
        let target_mode = if name.parent().is_some_and(|parent| {
            parent.kind() == "named_expression" && parent.child_by_field_name("name") == Some(name)
        }) {
            Target::Walrus(name.end_byte())
        } else {
            Target::Ordinary
        };
        let Some(Owner::Local(owner)) = Self::owner(cache, name, target_mode, cancel)? else {
            return Ok(None);
        };
        let Some(directives) = self.directives.get(&owner) else {
            return Ok(None);
        };
        let Some(key) = cache.key(name, cancel)? else {
            return Ok(None);
        };
        let kind = if directives.global.contains(&key) {
            "global_statement"
        } else if directives.nonlocal.contains(&key) {
            "nonlocal_statement"
        } else {
            return Ok(None);
        };
        Ok(self
            .selected_directive_target(cache, kind, name, cancel)?
            .map(|start| (kind, start)))
    }

    fn name(
        &mut self,
        cache: &mut CaptureCache<'_>,
        node: Node<'_>,
        target: Target,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        if self.copied_namespace {
            if (self.local.is_some() || matches!(target, Target::Iteration))
                && matches!(
                    Self::owner(cache, node, target, cancel)?,
                    Some(Owner::Comprehension)
                )
            {
                return Ok(());
            }
            // Treat a competing written name as opaque without executing the
            // surrounding code or following references between namespaces.
            if let Some(key) = cache.key(node, cancel)? {
                if let Some(local) = self.local.as_mut() {
                    if local.class_private
                        && cache
                            .source
                            .get(node.byte_range())
                            .is_some_and(|raw| raw.starts_with(b"__") && !raw.ends_with(b"__"))
                    {
                        // The raw spelling cannot certify a class-mangled slot.
                        self.unknown = true;
                    }
                    if matches!(target, Target::Formal) {
                        local
                            .formals
                            .try_reserve(1)
                            .map_err(|_| SinkError::AllocationFailed)?;
                        local
                            .formals
                            .entry(key)
                            .and_modify(|previous| *previous = None)
                            .or_insert(Some(node.start_byte()));
                    }
                    if matches!(target, Target::Iteration) {
                        local
                            .iterations
                            .try_reserve(1)
                            .map_err(|_| SinkError::AllocationFailed)?;
                        local.iterations.insert(key, node.start_byte());
                    }
                    if let Target::InitializedAssignment(end)
                    | Target::PlainAssignment(end)
                    | Target::ContextAssignment(end)
                    | Target::Import(end)
                    | Target::Walrus(end) = target
                    {
                        local
                            .assignment_targets
                            .try_reserve(1)
                            .map_err(|_| SinkError::AllocationFailed)?;
                        local
                            .assignment_targets
                            .insert(key, (node.start_byte(), end));
                    }
                    if matches!(target, Target::Import(_)) {
                        local
                            .imports
                            .try_reserve(1)
                            .map_err(|_| SinkError::AllocationFailed)?;
                        local.imports.insert(key);
                    }
                    local
                        .repeated_assignments
                        .try_reserve(1)
                        .map_err(|_| SinkError::AllocationFailed)?;
                    if matches!(
                        target,
                        Target::PlainAssignment(_)
                            | Target::InitializedAssignment(_)
                            | Target::AnnotationOnly
                            | Target::AugmentedAssignment
                            | Target::Iteration
                            | Target::ContextAssignment(_)
                            | Target::PatternCapture
                            | Target::ExceptionAlias { .. }
                    ) {
                        let exception_alias = matches!(target, Target::ExceptionAlias { .. });
                        local
                            .repeated_assignments
                            .entry(key)
                            .and_modify(|previous| {
                                if let Some(binding) = previous {
                                    // Handler cleanup makes a mixed alias and assignment
                                    // sequence require separate control-flow evidence.
                                    if binding.exception_alias != exception_alias {
                                        *previous = None;
                                    } else {
                                        binding.first = binding.first.min(node.start_byte());
                                        binding.needs_explicit_declaration = true;
                                    }
                                }
                            })
                            .or_insert(Some(RepeatedAssignment {
                                first: node.start_byte(),
                                needs_explicit_declaration: exception_alias
                                    || matches!(target, Target::PatternCapture),
                                exception_alias,
                            }));
                    } else if matches!(target, Target::Deletion) {
                        // Deletion keeps the lexical slot and provides no initializer.
                        local
                            .deleted
                            .try_reserve(1)
                            .map_err(|_| SinkError::AllocationFailed)?;
                        local.deleted.insert(key);
                    } else {
                        // A parameter, import, directive or another writing form
                        // requires its own binding proof.
                        local.repeated_assignments.insert(key, None);
                    }
                    if matches!(
                        target,
                        Target::Assignment
                            | Target::Deletion
                            | Target::InitializedAssignment(_)
                            | Target::PlainAssignment(_)
                            | Target::Import(_)
                            | Target::AnnotationOnly
                            | Target::AugmentedAssignment
                            | Target::ContextAssignment(_)
                            | Target::Iteration
                            | Target::Walrus(_)
                            | Target::PatternCapture
                            | Target::ExceptionAlias { .. }
                    ) {
                        local
                            .written
                            .try_reserve(1)
                            .map_err(|_| SinkError::AllocationFailed)?;
                        local.written.insert(key);
                    }
                }
                self.record_binding(key)?;
            } else {
                self.unknown = true;
            }
            return Ok(());
        }
        let Some(owner) = Self::owner(cache, node, target, cancel)? else {
            return Ok(());
        };
        let assignment = node.parent().filter(|parent| {
            parent.kind() == "assignment" && parent.child_by_field_name("left") == Some(node)
        });
        let site = assignment.map(|assignment| (assignment.id(), node.start_byte()));
        self.record_directive_slot(cache, owner, node, site, cancel)?;
        let (global, local) = match owner {
            Owner::Module => (None, None),
            Owner::Local(id) => (
                self.directives
                    .get(&id)
                    .map(|d| &d.global)
                    .filter(|names| !names.is_empty()),
                self.function_locals.get_mut(&id),
            ),
            Owner::Comprehension => return Ok(()),
        };
        if matches!(owner, Owner::Local(_)) && global.is_none() && local.is_none() {
            return Ok(());
        }
        let Some(key) = cache.key(node, cancel)? else {
            if let Some(local) = local {
                local.unknown = true;
            }
            self.unknown |= matches!(owner, Owner::Module) || global.is_some();
            return Ok(());
        };
        if matches!(owner, Owner::Local(_)) && !global.is_some_and(|names| names.contains(&key)) {
            if let Some(local) = local {
                local
                    .names
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                local.names.insert(key);
            }
            return Ok(());
        }
        if matches!(owner, Owner::Module)
            && let Target::ModuleIteration { begin, end } = target
            && matches!(
                cache.evaluation_scope(node, cancel)?,
                Some(super::EvaluationScope::Module)
            )
        {
            // Reaching a loop body proves execution of its own target assignment.
            self.module_iterations
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            let iterations = self.module_iterations.entry(key).or_default();
            iterations
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            iterations.push(ModuleContextTarget {
                name_start: node.start_byte(),
                available_after: begin,
                available_until: Some(end),
            });
        } else if matches!(owner, Owner::Module)
            && let Some((available_after, available_until)) = match target {
                Target::ContextAssignment(end) | Target::Walrus(end) => Some((end, None)),
                Target::InitializedAssignment(end) | Target::PlainAssignment(end)
                    if assignment.is_some_and(CaptureCache::direct_module_initializer) =>
                {
                    Some((end, None))
                }
                Target::ExceptionAlias { begin, end } => Some((begin, Some(end))),
                _ => None,
            }
            && matches!(
                cache.evaluation_scope(node, cancel)?,
                Some(super::EvaluationScope::Module)
            )
        {
            self.context_targets
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            self.context_targets.insert(
                key,
                ModuleContextTarget {
                    name_start: node.start_byte(),
                    available_after,
                    available_until,
                },
            );
        }
        self.record_binding(key)
    }

    fn record_binding(&mut self, key: NameKey) -> Result<(), AdapterError> {
        self.record_binding_count(key, 1)
    }

    fn record_binding_count(&mut self, key: NameKey, added: u8) -> Result<(), AdapterError> {
        self.bindings
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        let count = self.bindings.entry(key).or_default();
        *count = count.saturating_add(added);
        Ok(())
    }

    fn declared_callable(
        &mut self,
        cache: &mut CaptureCache<'_>,
        declaration: Node<'_>,
        name: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        let Some(parent) = declaration.parent() else {
            return Ok(());
        };
        if let Some(local) = self.local.as_mut() {
            if declaration.child_by_field_name("type_parameters").is_none()
                && let Some(key) = cache.key(name, cancel)?
            {
                let decorated = parent.kind() == "decorated_definition";
                let statement = if decorated { parent } else { declaration };
                let direct_body = statement.parent().is_some_and(|block| {
                    block.parent().is_some_and(|function| {
                        function.kind() == "function_definition"
                            && function.child_by_field_name("body") == Some(block)
                    })
                });
                let direct_suite = (!decorated
                    && (declaration.kind() != "class_definition"
                        || declaration
                            .child_by_field_name("superclasses")
                            .is_none_or(|arguments| arguments.named_child_count() == 0)))
                .then(|| statement.parent())
                .flatten()
                .filter(|block| block.kind() == "block")
                .map(|block| (block.id(), statement.end_byte()));
                local
                    .callables
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                local.callables.insert(
                    key,
                    WrittenLocalCallable {
                        name_start: name.start_byte(),
                        declaration: declaration.id(),
                        direct_body,
                        decorated,
                        direct_suite,
                    },
                );
            }
            return Ok(());
        }
        let decorated = parent.kind() == "decorated_definition"
            && parent
                .parent()
                .is_some_and(|scope| scope.kind() == "module");
        if parent.kind() != "module" && !decorated {
            return Ok(());
        }
        let class = declaration.kind() == "class_definition";
        let generic = declaration.child_by_field_name("type_parameters").is_some();
        let plain_generic_class = if class
            && !decorated
            && generic
            && declaration.child_by_field_name("superclasses").is_none()
        {
            // A custom subscription hook changes the result of the indexed class.
            match super::spelling_key(b"__class_getitem__", || cache.step(cancel))? {
                Some(hook) => cache.scope_leaves_name_unbound(declaration, hook, cancel)?,
                None => false,
            }
        } else {
            false
        };
        if let Some(key) = cache.key(name, cancel)? {
            let returned_function = if class || decorated {
                None
            } else {
                returned_binding(cache, declaration, cancel)?
            };
            let decorator = if decorated && !class {
                let mut cursor = parent.walk();
                let mut decorators = parent
                    .named_children(&mut cursor)
                    .filter(|child| child.kind() == "decorator");
                if let Some(first) = decorators.next()
                    && decorators.next().is_none()
                    && let Some(binder) = first
                        .named_child(0)
                        .filter(|node| node.kind() == "identifier")
                    && let Some(key) = cache.key(binder, cancel)?
                {
                    Some(WrittenDecorator {
                        key,
                        start: binder.start_byte(),
                    })
                } else {
                    None
                }
            } else {
                None
            };
            self.callables
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            self.callables.insert(
                key,
                WrittenCallable {
                    name_start: name.start_byte(),
                    declaration_end: declaration.end_byte(),
                    generic,
                    function: !class,
                    returned_function,
                    decorated,
                    decorator,
                    plain_generic_class,
                },
            );
        }
        if self.copied_namespace || declaration.kind() != "function_definition" {
            return Ok(());
        }
        let Some(parameters) = declaration.child_by_field_name("parameters") else {
            return Ok(());
        };
        let mut locals = LocalNames {
            decorated,
            ..LocalNames::default()
        };
        let mut cursor = parameters.walk();
        for parameter in parameters.named_children(&mut cursor) {
            if !cache.step(cancel)? {
                return Ok(());
            }
            if matches!(
                parameter.kind(),
                "positional_separator" | "keyword_separator" | "comment"
            ) {
                continue;
            }
            let mut binder = Some(parameter);
            while let Some(node) = binder {
                if !cache.step(cancel)? {
                    return Ok(());
                }
                match node.kind() {
                    "identifier" => break,
                    "default_parameter" | "typed_default_parameter" => {
                        binder = node.child_by_field_name("name")
                    }
                    "typed_parameter" | "list_splat_pattern" | "dictionary_splat_pattern" => {
                        binder = node.named_child(0)
                    }
                    _ => binder = None,
                }
            }
            if let Some(binder) = binder {
                if let Some(key) = cache.key(binder, cancel)? {
                    locals
                        .names
                        .try_reserve(1)
                        .map_err(|_| SinkError::AllocationFailed)?;
                    locals.names.insert(key);
                    continue;
                }
            }
            locals.unknown = true;
        }
        self.function_locals
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        self.function_locals.insert(declaration.id(), locals);
        Ok(())
    }

    fn namespace_receiver(
        cache: &mut CaptureCache<'_>,
        mut node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        loop {
            if !cache.step(cancel)? {
                return Ok(false);
            }
            let next = match node.kind() {
                "parenthesized_expression" => node.named_child(0),
                "subscript" => node.child_by_field_name("value"),
                "attribute" => node.child_by_field_name("object"),
                "call" => return Self::module_namespace_call(cache, node, cancel),
                _ => return Ok(false),
            };
            let Some(next) = next else {
                return Ok(false);
            };
            node = next;
        }
    }

    fn captured_namespace(
        cache: &mut CaptureCache<'_>,
        value: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        let mut walk = value.walk();
        loop {
            if !cache.step(cancel)? {
                return Ok(false);
            }
            let node = walk.node();
            let condition_only = node.parent().is_some_and(|parent| {
                parent.kind() == "conditional_expression" && parent.named_child(1) == Some(node)
            });
            if condition_only {
                loop {
                    if walk.goto_next_sibling() {
                        break;
                    }
                    if !walk.goto_parent() {
                        return Ok(false);
                    }
                }
                continue;
            }
            let descend = match node.kind() {
                "call" => {
                    if Self::module_namespace_call(cache, node, cancel)? {
                        return Ok(true);
                    }
                    // An arbitrary callee's result is not a certified alias of
                    // its namespace arguments (including benchmark dictionaries).
                    false
                }
                "parenthesized_expression"
                | "expression_list"
                | "type"
                | "generic_type"
                | "type_parameter"
                | "tuple"
                | "list"
                | "set"
                | "dictionary"
                | "pair"
                | "boolean_operator"
                | "conditional_expression" => true,
                _ => false,
            };
            if descend && walk.goto_first_child() {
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

    fn module_namespace_call(
        cache: &mut CaptureCache<'_>,
        node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        let Some(function) = node
            .child_by_field_name("function")
            .filter(|function| function.kind() == "identifier")
        else {
            return Ok(false);
        };
        let spelling = cache.source.get(function.byte_range());
        if spelling == Some(b"globals".as_slice()) {
            return Ok(true);
        }
        if spelling == Some(b"vars".as_slice())
            && node
                .child_by_field_name("arguments")
                .is_some_and(|arguments| arguments.named_child_count() != 0)
        {
            // vars(object) can expose a module dictionary from any scope.
            return Ok(true);
        }
        // Optimized function and comprehension frames expose their own locals.
        // Module and class namespaces, and unproved header scopes, may be shared.
        Ok(
            [Some(b"locals".as_slice()), Some(b"vars".as_slice())].contains(&spelling)
                && !matches!(
                    cache.evaluation_scope(node, cancel)?,
                    Some(
                        super::EvaluationScope::Function(_)
                            | super::EvaluationScope::Comprehension(_)
                    )
                ),
        )
    }

    fn target(
        &mut self,
        cache: &mut CaptureCache<'_>,
        target: Node<'_>,
        mode: Target,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        let mut walk = target.walk();
        loop {
            if !cache.step(cancel)? {
                return Ok(());
            }
            let node = walk.node();
            let skip = if !node.is_named() {
                false
            } else {
                match node.kind() {
                    "identifier" | "keyword_identifier" => {
                        self.name(cache, node, mode, cancel)?;
                        true
                    }
                    "as_pattern_target" if node.named_child_count() == 0 => {
                        self.name(cache, node, mode, cancel)?;
                        true
                    }
                    "attribute" | "subscript" => {
                        if self.local.is_none() && Self::namespace_receiver(cache, node, cancel)? {
                            self.unknown = true;
                        }
                        if self.local.is_none()
                            && let Some((receiver, member)) = super::module_calls::bare_member(node)
                            && let (Some(receiver), Some(member)) =
                                (cache.key(receiver, cancel)?, cache.key(member, cancel)?)
                        {
                            self.attribute_writes
                                .try_reserve(1)
                                .map_err(|_| SinkError::AllocationFailed)?;
                            self.attribute_writes.insert((receiver, member));
                        }
                        true
                    }
                    "tuple_pattern"
                    | "list_pattern"
                    | "pattern_list"
                    | "expression_list"
                    | "tuple"
                    | "list"
                    | "parenthesized_expression"
                    | "list_splat"
                    | "list_splat_pattern"
                    | "dictionary_splat_pattern"
                    | "as_pattern_target" => false,
                    _ => {
                        self.unknown = true;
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

    fn pattern(
        &mut self,
        cache: &mut CaptureCache<'_>,
        root: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        let mut pending = Vec::new();
        pending
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        pending.push(root);
        while let Some(node) = pending.pop() {
            if !cache.step(cancel)? {
                return Ok(());
            }
            let skip_first = match node.kind() {
                "identifier" => {
                    if cache.source.get(node.byte_range()) != Some(b"_".as_slice()) {
                        self.name(cache, node, Target::PatternCapture, cancel)?;
                    }
                    continue;
                }
                "dotted_name" => {
                    if node.named_child_count() == 1
                        && let Some(name) = node.named_child(0)
                        && cache.source.get(name.byte_range()) != Some(b"_".as_slice())
                    {
                        self.name(cache, name, Target::PatternCapture, cancel)?;
                    }
                    continue;
                }
                "class_pattern" | "keyword_pattern" => true,
                "string"
                | "concatenated_string"
                | "integer"
                | "float"
                | "true"
                | "false"
                | "none"
                | "complex_pattern" => continue,
                "case_pattern" | "as_pattern" | "list_pattern" | "tuple_pattern"
                | "union_pattern" | "splat_pattern" | "dict_pattern" => false,
                _ => {
                    self.unknown = true;
                    continue;
                }
            };
            let mut children = node.walk();
            for (index, child) in node.named_children(&mut children).enumerate() {
                if !cache.step(cancel)? {
                    return Ok(());
                }
                if skip_first && index == 0 {
                    continue;
                }
                if node.kind() == "dict_pattern"
                    && child.kind() != "splat_pattern"
                    && node.child_by_field_name("value") != Some(child)
                {
                    // Every dictionary value is a case_pattern; keys are values.
                    if child.kind() != "case_pattern" {
                        continue;
                    }
                }
                pending
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                pending.push(child);
            }
        }
        Ok(())
    }

    fn imports(
        &mut self,
        cache: &mut CaptureCache<'_>,
        node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        let target = if node.kind() == "future_import_statement" {
            Target::Ordinary
        } else {
            Target::Import(node.end_byte())
        };
        let suite = node.parent().and_then(|block| {
            if block.kind() == "module" {
                return Some(None);
            }
            let branch = block.parent()?;
            (branch.kind() == "if_statement"
                && branch.child_by_field_name("consequence") == Some(block)
                && branch
                    .parent()
                    .is_some_and(|parent| parent.kind() == "module"))
            .then(|| Some(block.byte_range()))
        });
        let mut names = node.walk();
        for name in node.children_by_field_name("name", &mut names) {
            if !cache.step(cancel)? {
                return Ok(());
            }
            if let Some(binder) = super::super::python_import_binder(name) {
                self.name(cache, binder, target, cancel)?;
                if matches!(target, Target::Import(_))
                    && !self.copied_namespace
                    && let Some(suite) = &suite
                    && let Some(key) = cache.key(binder, cancel)?
                {
                    self.direct_imports
                        .try_reserve(1)
                        .map_err(|_| SinkError::AllocationFailed)?;
                    self.direct_imports.insert(
                        key,
                        WrittenImport {
                            name_start: binder.start_byte(),
                            available_after: node.end_byte(),
                            from_module: node.kind() == "import_from_statement",
                            conditional_suite: suite.clone(),
                        },
                    );
                }
            } else {
                self.unknown = true;
            }
        }
        Ok(())
    }

    fn captured_fields(
        &mut self,
        cache: &mut CaptureCache<'_>,
        node: Node<'_>,
        fields: &[&str],
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        if self.local.is_some() {
            // Reflective mutations can change the value in a function slot.
            // They do not change which written namespace owns the slot.
            return Ok(());
        }
        for field in fields {
            if !cache.step(cancel)? {
                return Ok(());
            }
            if let Some(value) = node.child_by_field_name(field)
                && Self::captured_namespace(cache, value, cancel)?
            {
                self.unknown = true;
            }
        }
        Ok(())
    }

    fn record_literal_attribute_change(
        &mut self,
        cache: &mut CaptureCache<'_>,
        callee: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        let literal = callee
            .parent()
            .filter(|call| {
                call.kind() == "call" && call.child_by_field_name("function") == Some(callee)
            })
            .and_then(|call| call.child_by_field_name("arguments"))
            .and_then(|arguments| {
                let mut cursor = arguments.walk();
                let mut items = arguments
                    .named_children(&mut cursor)
                    .filter(|child| child.kind() != "comment");
                let object = items.next()?;
                if matches!(
                    object.kind(),
                    "list_splat" | "dictionary_splat" | "keyword_argument"
                ) {
                    return None;
                }
                items.next().filter(|argument| argument.kind() == "string")
            })
            .and_then(|name| cache.source.get(name.byte_range()))
            .and_then(|raw| {
                let (&quote, tail) = raw.split_first()?;
                matches!(quote, b'\'' | b'"')
                    .then(|| tail.strip_suffix(&[quote]))
                    .flatten()
            });
        if let Some(literal) = literal
            && let Some(key) = super::spelling_key(literal, || cache.step(cancel))?
        {
            // A literal object attribute update only exposes its written key.
            self.record_binding(key)?;
        } else {
            self.unknown = true;
        }
        Ok(())
    }

    fn bindings(
        &mut self,
        cache: &mut CaptureCache<'_>,
        node: Node<'_>,
        function_scope: bool,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        match node.kind() {
            "type_alias_statement" | "wildcard_import" | "exec_statement"
                if self.copied_namespace =>
            {
                self.unknown = true;
            }
            "assignment" | "augmented_assignment" | "for_statement" | "for_in_clause" => {
                if let Some(left) = node.child_by_field_name("left") {
                    let annotation_only = node.kind() == "assignment"
                        && node.child_by_field_name("right").is_none()
                        && node.child_by_field_name("type").is_some();
                    let target = match node.kind() {
                        "for_statement"
                            if !function_scope
                                && left.kind() == "identifier"
                                && let Some(body) = node.child_by_field_name("body") =>
                        {
                            Target::ModuleIteration {
                                begin: body.start_byte(),
                                end: body.end_byte(),
                            }
                        }
                        "for_statement" | "for_in_clause" => Target::Iteration,
                        "augmented_assignment"
                            if cache.augmented_assignment_name(node, cancel)?.is_some() =>
                        {
                            Target::AugmentedAssignment
                        }
                        "assignment" if node.child_by_field_name("right").is_some() => {
                            if node.child_by_field_name("type").is_some() {
                                Target::InitializedAssignment(node.end_byte())
                            } else {
                                Target::PlainAssignment(node.end_byte())
                            }
                        }
                        "assignment" if annotation_only => Target::AnnotationOnly,
                        _ => Target::Assignment,
                    };
                    // A parenthesized annotation without a value does not bind the name.
                    if !annotation_only || left.kind() == "identifier" {
                        self.target(cache, left, target, cancel)?;
                    }
                } else {
                    self.unknown = true;
                }
                if node.kind() == "assignment" {
                    // Retained maps can later be mutated through aliases. Call
                    // arguments stay ordinary expressions, without value flow.
                    self.captured_fields(cache, node, &["right", "type"], cancel)?;
                }
            }
            "named_expression" => {
                if let Some(name) = node.child_by_field_name("name") {
                    self.name(cache, name, Target::Walrus(node.end_byte()), cancel)?;
                } else {
                    self.unknown = true;
                }
                self.captured_fields(cache, node, &["value"], cancel)?;
            }
            "default_parameter" | "typed_default_parameter" => {
                self.captured_fields(cache, node, &["value", "type"], cancel)?;
            }
            "typed_parameter" => {
                self.captured_fields(cache, node, &["type"], cancel)?;
            }
            "function_definition" | "class_definition" => {
                if let Some(name) = node.child_by_field_name("name") {
                    self.name(cache, name, Target::Ordinary, cancel)?;
                    self.declared_callable(cache, node, name, cancel)?;
                } else {
                    self.unknown = true;
                }
                self.captured_fields(cache, node, &["return_type"], cancel)?;
                if !self.directive_names.is_empty() && node.kind() == "function_definition" {
                    self.record_formals(cache, node, cancel)?;
                }
            }
            "as_pattern" => {
                if node
                    .parent()
                    .is_some_and(|parent| parent.kind() == "except_clause")
                {
                    return Ok(());
                }
                if let Some(alias) = node.child_by_field_name("alias") {
                    let target = if node.parent().is_some_and(|parent| {
                        parent.kind() == "with_item"
                            && parent.child_by_field_name("value") == Some(node)
                    }) {
                        Target::ContextAssignment(node.end_byte())
                    } else {
                        Target::Assignment
                    };
                    self.target(cache, alias, target, cancel)?;
                }
            }
            "except_clause" => {
                let mut children = node.walk();
                if let Some(alias) = super::super::python_written_effects::exception_alias(node)
                    && let Some(body) = node
                        .named_children(&mut children)
                        .find(|child| child.kind() == "block")
                {
                    self.target(
                        cache,
                        alias,
                        Target::ExceptionAlias {
                            begin: body.start_byte(),
                            end: body.end_byte(),
                        },
                        cancel,
                    )?;
                }
            }
            "delete_statement" => {
                let mut children = node.walk();
                for target in node.named_children(&mut children) {
                    self.target(cache, target, Target::Deletion, cancel)?;
                }
            }
            "case_clause" => {
                let mut children = node.walk();
                for pattern in node.named_children(&mut children) {
                    if pattern.kind() == "case_pattern" {
                        self.pattern(cache, pattern, cancel)?;
                    }
                }
            }
            "import_statement" | "import_from_statement" | "future_import_statement" => {
                self.imports(cache, node, cancel)?;
            }
            "identifier"
                if self.local.is_none()
                    && function_scope
                    && cache
                        .source
                        .get(node.byte_range())
                        .is_some_and(|raw| [b"setattr".as_slice(), b"delattr"].contains(&raw)) =>
            {
                self.record_literal_attribute_change(cache, node, cancel)?;
            }
            "identifier"
                if self.local.is_none()
                    && cache.source.get(node.byte_range()).is_some_and(|raw| {
                        [b"exec".as_slice(), b"eval"].contains(&raw)
                            || (self.copied_namespace
                                && [
                                    b"globals".as_slice(),
                                    b"locals",
                                    b"vars",
                                    b"__import__",
                                    b"__dict__",
                                    b"setattr",
                                    b"delattr",
                                ]
                                .contains(&raw))
                    }) =>
            {
                self.unknown = true;
            }
            "call" if self.local.is_none() => {
                if let Some(function) = node
                    .child_by_field_name("function")
                    .filter(|function| function.kind() == "attribute")
                    && let Some(object) = function.child_by_field_name("object")
                    && Self::namespace_receiver(cache, object, cancel)?
                {
                    self.unknown = true;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn walk(
        &mut self,
        cache: &mut CaptureCache<'_>,
        root: Node<'_>,
        pass: Pass,
        cancel: &Cancellation,
    ) -> Result<(), AdapterError> {
        let function_scope = matches!(pass, Pass::ScopeBindings)
            && root
                .parent()
                .is_some_and(|parent| parent.kind() == "function_definition");
        let mut walk = root.walk();
        loop {
            if !cache.step(cancel)? {
                return Ok(());
            }
            let node = walk.node();
            let nested_body = matches!(pass, Pass::ScopeBindings | Pass::DirectiveNames)
                && node != root
                && node.parent().is_some_and(|parent| {
                    matches!(
                        parent.kind(),
                        "function_definition" | "class_definition" | "lambda"
                    ) && parent.child_by_field_name("body") == Some(node)
                });
            match pass {
                Pass::ScopeBindings if nested_body => {}
                Pass::Directives => match node.kind() {
                    "global_statement" | "nonlocal_statement" => {
                        self.directive(cache, node, cancel)?;
                    }
                    "function_definition" | "class_definition"
                        if node.child_by_field_name("type_parameters").is_some() =>
                    {
                        // Type parameters have a separate annotation namespace.
                        // Keep the older directive and callable proofs conservative.
                        self.generic_headers = true;
                        self.directive_unknown = true;
                    }
                    "type_alias_statement" | "wildcard_import" | "exec_statement" => {
                        self.unknown = true;
                    }
                    _ => {}
                },
                Pass::Bindings | Pass::ScopeBindings => {
                    if matches!(pass, Pass::Bindings)
                        && !self.generic_subscription_unknown
                        && node.kind() == "identifier"
                        && match cache.source.get(node.byte_range()) {
                            Some(b"__class_getitem__") => node.parent().is_some_and(|parent| {
                                parent.kind() == "attribute"
                                    && parent.child_by_field_name("attribute") == Some(node)
                            }),
                            Some(
                                b"__bases__" | b"__dict__" | b"setattr" | b"delattr" | b"getattr",
                            ) => true,
                            _ => false,
                        }
                    {
                        self.generic_subscription_unknown = true;
                    }
                    self.record_local_read(cache, node, cancel)?;
                    self.bindings(cache, node, function_scope, cancel)?;
                }
                Pass::DirectiveNames
                    if matches!(node.kind(), "global_statement" | "nonlocal_statement") =>
                {
                    if node.kind() == "nonlocal_statement"
                        && self
                            .local
                            .as_ref()
                            .is_some_and(|local| !local.enclosing_function)
                    {
                        self.unknown = true;
                    }
                    // A directive changes lookup for each named binding individually.
                    let mut children = node.walk();
                    for child in node.named_children(&mut children) {
                        if child.kind() == "identifier" {
                            if let Some(local) = &mut self.local
                                && let Some(key) = cache.key(child, cancel)?
                                && let Some(formal) = local.formals.get_mut(&key)
                            {
                                *formal = None;
                            }
                            self.name(cache, child, Target::Assignment, cancel)?;
                        }
                    }
                }
                Pass::DirectiveTargets
                    if matches!(node.kind(), "global_statement" | "nonlocal_statement") =>
                {
                    let mut children = node.walk();
                    for name in node
                        .named_children(&mut children)
                        .filter(|name| name.kind() == "identifier")
                    {
                        if let Some((assignment, _)) =
                            self.directive_target(cache, node.kind(), name, cancel)?
                        {
                            self.directive_definitions
                                .try_reserve(1)
                                .map_err(|_| SinkError::AllocationFailed)?;
                            self.directive_definitions.insert(assignment);
                        }
                    }
                }
                Pass::DirectiveTargets | Pass::DirectiveNames => {}
            }
            if !nested_body && walk.goto_first_child() {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query_pack::{QueryCandidate, StructuralRole};

    fn tree(source: &[u8]) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{}",
            String::from_utf8_lossy(source)
        );
        tree
    }

    fn unique(source: &str) -> bool {
        let tree = tree(source.as_bytes());
        let root = tree.root_node();
        let start = source.find("value = 1").unwrap();
        let name = root.descendant_for_byte_range(start, start + 5).unwrap();
        let mut cache = CaptureCache::new(source.as_bytes(), 16_384, true);
        let cancel = Cancellation::new();
        let key = cache.key(name, &cancel).unwrap().unwrap();
        ModuleBindings::build(&mut cache, root, &cancel)
            .unwrap()
            .is_unique(key)
    }

    #[test]
    fn bare_callees_use_only_a_visible_unique_module_declaration() {
        for (prefix, suffix, qualified) in [
            ("", "def caller():\n    return route()\n", true),
            ("", "answer = route()\n", true),
            ("", "def caller(*, route):\n    return route()\n", false),
            (
                "",
                "def caller():\n    answer = route()\n    route = callback\n    return answer\n",
                false,
            ),
            (
                "",
                "class Box:\n    def route(self):\n        return 2\n    answer = route()\n",
                false,
            ),
            (
                "",
                "def caller():\n    return [route() for route in callbacks]\n",
                false,
            ),
            ("", "route = fallback\nanswer = route()\n", false),
            ("answer = route()\n", "", false),
        ] {
            let source = format!("{prefix}def route():\n    return 3\n{suffix}");
            let tree = tree(source.as_bytes());
            let root = tree.root_node();
            let start = if prefix.is_empty() {
                source.rfind("route()").unwrap()
            } else {
                source.find("route()").unwrap()
            };
            let name = root.descendant_for_byte_range(start, start + 5).unwrap();
            let cancel = Cancellation::new();
            let mut cache = CaptureCache::new(source.as_bytes(), 16_384, true);
            let scope = ModuleBindings::build(&mut cache, root, &cancel).unwrap();
            let expected = qualified.then(|| source.find("def route(").unwrap() + "def ".len());
            assert_eq!(
                scope
                    .callee_binding(&mut cache, name, true, &cancel)
                    .unwrap(),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    fn function_class_lambda_and_comprehension_names_keep_separate_lexical_owners() {
        for suffix in [
            "def owned(value):\n    value = 2\n    return value\n",
            "def owned(argument: list[int]) -> dict[str, int]:\n    value = 2\n    return {'value': value}\n",
            "class Owner:\n    value = 2\n",
            "callback = lambda value: (value := 2)\n",
            "items = [value for value in []]\n",
            "items = {value for value in []}\n",
            "items = {value: value for value in []}\n",
            "items = (value for value in [])\n",
            "def outer():\n    value = 2\n    def inner():\n        nonlocal value\n        value = 3\n",
            "def owned():\n    global other\n    try:\n        value = 2\n        del other\n    except ValueError as error:\n        value += 3\n",
            "def outer():\n    def inner(arg=(value := 2)):\n        return arg\n",
            "def owned():\n    items = [(value := item) for item in []]\n",
            "items = [(lambda: (value := item))() for item in []]\n",
        ] {
            assert!(
                unique(&format!("if ready:\n    value = 1\n{suffix}")),
                "{suffix}"
            );
        }
    }

    #[test]
    fn every_static_module_binding_family_competes_with_the_conditional_name() {
        for suffix in [
            "value = 2\n",
            "value: int\n",
            "value += 2\n",
            "for value in []:\n    pass\n",
            "with opened() as value:\n    pass\n",
            "try:\n    pass\nexcept ValueError as value:\n    pass\n",
            "match subject:\n    case value:\n        pass\n",
            "match subject:\n    case [head, *value]:\n        pass\n",
            "match subject:\n    case {'x': value}:\n        pass\n",
            "match subject:\n    case {'x': other, **value}:\n        pass\n",
            "match subject:\n    case Point() as value:\n        pass\n",
            "match subject:\n    case Point(field=value):\n        pass\n",
            "del value\n",
            "import package as value\n",
            "from package import value\n",
            "def value():\n    pass\n",
            "class value:\n    pass\n",
            "copy = (value := 2)\n",
            "items = [(value := item) for item in []]\n",
            "def owned(arg=(value := 2)):\n    pass\n",
            "@decorate(value := 2)\ndef owned():\n    pass\n",
            "class Owner((value := Base)):\n    pass\n",
            "callback = lambda arg=(value := 2): arg\n",
        ] {
            assert!(
                !unique(&format!("if ready:\n    value = 1\n{suffix}")),
                "{suffix}"
            );
        }
    }

    #[test]
    fn explicit_global_directives_redirect_nested_targets_to_the_module() {
        for statement in [
            "value = 2",
            "value: int",
            "value += 2",
            "copy = (value := 2)",
            "for value in []:\n        pass",
            "with opened() as value:\n        pass",
            "try:\n        pass\n    except ValueError as value:\n        pass",
            "match subject:\n        case value:\n            pass",
            "del value",
            "import package as value",
            "from package import value",
            "def value():\n        pass",
            "class value:\n        pass",
            "items = [(value := item) for item in []]",
        ] {
            let source = format!(
                "if ready:\n    value = 1\ndef owned():\n    global value\n    {statement}\n"
            );
            assert!(!unique(&source), "{source}");
        }
        assert!(!unique(
            "if ready:\n    value = 1\nclass Owner:\n    global value\n    value = 2\n"
        ));
        assert!(!unique(
            "if ready:\n    value = 1\ndef owned():\n    value = 2\n    global value\n"
        ));
    }

    #[test]
    fn pattern_value_names_keyword_labels_and_literals_are_not_capture_binders() {
        for suffix in [
            "match subject:\n    case constants.value:\n        pass\n",
            "match subject:\n    case value.Point(other):\n        pass\n",
            "match subject:\n    case Point(value=other):\n        pass\n",
            "match subject:\n    case {'value': other}:\n        pass\n",
            "match subject:\n    case {constants.value: other}:\n        pass\n",
            "match subject:\n    case _:\n        pass\n",
            "# value = 2\ntext = 'value = 3'\n",
            "benchmark('pass', globals=globals())\n",
            "copy = globals()['value']\n",
            "copy = 1 if globals() else 2\n",
            "def local():\n    parameters = locals()\n    parameters['value'] = 2\n",
        ] {
            assert!(
                unique(&format!("if ready:\n    value = 1\n{suffix}")),
                "{suffix}"
            );
        }
    }

    #[test]
    fn dynamic_namespace_and_unreviewed_spelling_or_type_parameter_scopes_refuse() {
        for suffix in [
            "exec('value = 2')\n",
            "eval('value')\n",
            "globals()['value'] = 2\n",
            "globals().update(value=2)\n",
            "namespace = globals()\nnamespace['value'] = 2\n",
            "namespace = [globals()]\nnamespace[0]['value'] = 2\n",
            "namespace, other = globals(), 0\nnamespace['value'] = 2\n",
            "def owned(namespace={'module': globals()}):\n    namespace['module']['value'] = 2\n",
            "namespace = locals()\nnamespace['value'] = 2\n",
            "def owned(namespace=globals()):\n    namespace['value'] = 2\n",
            "def owned(namespace: globals()):\n    pass\n",
            "def owned() -> globals():\n    pass\n",
            "namespace: globals()\n",
            "callback = lambda namespace=globals(): namespace.update(value=2)\n",
            "import sys\ndef owned():\n    namespace = vars(sys.modules[__name__])\n    namespace['value'] = 2\n",
            "del vars()['value']\n",
            "from package import *\n",
            "def owned[T]():\n    pass\n",
            "type Alias[T] = list[T]\n",
            "\u{212a} = 2\n",
        ] {
            assert!(
                !unique(&format!("if ready:\n    value = 1\n{suffix}")),
                "{suffix}"
            );
        }
        assert!(!unique(
            "if ready:\n    value = 1\ndef owned():\n    global value, \u{212a}\n    value = 2\n"
        ));
    }

    #[test]
    fn module_scope_work_partial_recovery_and_cancel_never_publish_a_certificate() {
        let source = b"if ready:\n    value = 1\n";
        let parsed = tree(source);
        let root = parsed.root_node();
        let mut bounded = CaptureCache::new(source, 0, true);
        let proof = ModuleBindings::build(&mut bounded, root, &Cancellation::new()).unwrap();
        assert!(bounded.exhausted());
        assert!(!proof.complete);
        let mut partial = CaptureCache::new(source, 16_384, false);
        assert!(
            !ModuleBindings::build(&mut partial, root, &Cancellation::new())
                .unwrap()
                .complete
        );
        let cancel = Cancellation::new();
        cancel.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        let mut complete = CaptureCache::new(source, 16_384, true);
        assert!(matches!(
            ModuleBindings::build(&mut complete, root, &cancel),
            Err(AdapterError::Cancelled { .. })
        ));
        let malformed = b"if ready:\n    value = 1\nif broken\n    pass\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let parsed = parser.parse(malformed, None).unwrap();
        let mut cache = CaptureCache::new(malformed, 16_384, true);
        assert!(
            !ModuleBindings::build(&mut cache, parsed.root_node(), &Cancellation::new())
                .unwrap()
                .complete
        );
    }

    #[test]
    fn conditional_use_and_call_fences_survive_the_old_whole_file_ambiguity() {
        let source = b"if ready:\n    value = 1\ndef local():\n    try:\n        pass\n    except ValueError:\n        pass\nresult = value + 2\nvalue()\n";
        let parsed = tree(source);
        let root = parsed.root_node();
        let mut cache = CaptureCache::new(source, 16_384, true);
        let start = source
            .windows(9)
            .position(|part| part == b"value = 1")
            .unwrap();
        let name = root.descendant_for_byte_range(start, start + 5).unwrap();
        let cancel = Cancellation::new();
        assert!(
            cache
                .admitted_conditional_assignment(root, name.parent().unwrap(), &cancel)
                .unwrap()
        );
        assert!(cache.ambiguous);
        let key = cache.key(name, &cancel).unwrap().unwrap();
        assert!(!cache.module_names.contains(&key));
        assert!(!cache.initial_assignments.contains_key(&key));
        for (needle, role, expected) in [
            (
                b"value + 2".as_slice(),
                StructuralRole::Reference,
                "python.module_binding_unavailable",
            ),
            (
                b"value()".as_slice(),
                StructuralRole::Call,
                "python.module_call_unavailable",
            ),
        ] {
            let start = source
                .windows(needle.len())
                .position(|part| part == needle)
                .unwrap();
            let node = root.descendant_for_byte_range(start, start + 5).unwrap();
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
            assert!(cache.read_target(root, node, &cancel).unwrap().is_none());
        }
    }
}
