//! Find written receiver slots without qualifying the value stored in them.

use std::collections::{HashMap, HashSet};

use rootlight_adapter_sdk::{AdapterError, SinkError};
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::{CaptureCache, NameKey, module_scope::ModuleBindings, spelling_key};

const CONSTRUCTOR: &[u8] = b"__init__";
const SPECIAL_NAMES: [&[u8]; 6] = [
    b"__slots__",
    b"__getattribute__",
    b"__getattr__",
    b"__setattr__",
    b"__delattr__",
    b"__new__",
];

#[derive(Default)]
pub(super) struct ClassFields {
    methods: HashSet<usize>,
    fields: HashMap<NameKey, Option<usize>>,
}

impl ClassFields {
    pub(super) fn binding(&self, method: usize, name: NameKey) -> Option<usize> {
        self.methods.contains(&method).then_some(())?;
        self.fields.get(&name).copied().flatten()
    }

    pub(super) fn build(
        cache: &mut CaptureCache<'_>,
        root: Node<'_>,
        class: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<Self>, AdapterError> {
        if class.parent() != Some(root)
            || class.child_by_field_name("type_parameters").is_some()
            || class
                .child_by_field_name("superclasses")
                .is_some_and(|args| args.named_child_count() != 0)
        {
            return Ok(None);
        }
        let class_names = ModuleBindings::copied_scope(cache, class, cancel)?;
        for name in SPECIAL_NAMES {
            let Some(key) = spelling_key(name, || cache.step(cancel))? else {
                return Ok(None);
            };
            if !class_names.can_read_original_binding(key) {
                return Ok(None);
            }
        }
        let Some(constructor_name) = spelling_key(CONSTRUCTOR, || cache.step(cancel))? else {
            return Ok(None);
        };
        if !class_names.is_unique(constructor_name) {
            return Ok(None);
        }
        let Some(body) = class.child_by_field_name("body") else {
            return Ok(None);
        };
        let mut children = body.walk();
        let mut catalogue = Self::default();
        let mut constructor = None;
        for method in body.named_children(&mut children) {
            if !cache.step(cancel)? {
                return Ok(None);
            }
            if method.kind() != "function_definition"
                || method.child_by_field_name("type_parameters").is_some()
            {
                continue;
            }
            let Some(name) = method.child_by_field_name("name") else {
                continue;
            };
            let Some(key) = cache.key(name, cancel)? else {
                continue;
            };
            if !class_names.is_unique(key) {
                continue;
            }
            catalogue
                .methods
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            catalogue.methods.insert(method.id());
            if key == constructor_name {
                constructor = Some(method);
            }
        }
        let Some(initializer) = constructor else {
            return Ok(None);
        };
        let mut parts = initializer.walk();
        for part in initializer.children(&mut parts) {
            if !cache.step(cancel)? || part.kind() == "async" {
                return Ok(None);
            }
        }
        let Some(receiver) = cache.written_receiver(root, initializer, cancel)? else {
            return Ok(None);
        };
        let Some(body) = initializer.child_by_field_name("body") else {
            return Ok(None);
        };
        let mut statements = body.walk();
        for statement in body.named_children(&mut statements) {
            if !cache.step(cancel)? {
                return Ok(None);
            }
            let Some(mut assignment) = statement
                .named_child(0)
                .filter(|_| statement.kind() == "expression_statement")
            else {
                continue;
            };
            while assignment.kind() == "assignment" {
                if !cache.step(cancel)? {
                    return Ok(None);
                }
                let Some(value) = assignment.child_by_field_name("right") else {
                    break;
                };
                if let Some(target) = assignment.child_by_field_name("left")
                    && let Some((key, name)) = field_name(cache, target, receiver, cancel)?
                    && class_names.can_read_original_binding(key)
                {
                    catalogue
                        .fields
                        .try_reserve(1)
                        .map_err(|_| SinkError::AllocationFailed)?;
                    catalogue
                        .fields
                        .entry(key)
                        .and_modify(|unique| *unique = None)
                        .or_insert(Some(name.start_byte()));
                }
                assignment = value;
            }
        }
        Ok(Some(catalogue))
    }
}

pub(super) fn field_name<'tree>(
    cache: &mut CaptureCache<'_>,
    expression: Node<'tree>,
    receiver: NameKey,
    cancel: &Cancellation,
) -> Result<Option<(NameKey, Node<'tree>)>, AdapterError> {
    if expression.kind() != "attribute" {
        return Ok(None);
    }
    let Some(object) = expression
        .child_by_field_name("object")
        .filter(|node| node.kind() == "identifier")
    else {
        return Ok(None);
    };
    if cache.key(object, cancel)? != Some(receiver) {
        return Ok(None);
    }
    let Some(name) = expression.child_by_field_name("attribute").filter(|name| {
        cache
            .source
            .get(name.byte_range())
            .is_some_and(|raw| !raw.starts_with(b"__"))
    }) else {
        return Ok(None);
    };
    Ok(cache.key(name, cancel)?.map(|key| (key, name)))
}
