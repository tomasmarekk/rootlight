//! Find written receiver slots without qualifying the value stored in them.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use rootlight_adapter_sdk::{AdapterError, SinkError};
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::{CaptureCache, NameKey, module_scope::ModuleBindings, spelling_key};

const CONSTRUCTOR: &[u8] = b"__init__";
const SLOTS: &[u8] = b"__slots__";
const SPECIAL_NAMES: [&[u8]; 5] = [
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
    slots: Option<SlotDeclarations>,
}

struct SlotDeclarations {
    assignment: usize,
    names: Vec<(NameKey, Range<usize>)>,
}

impl ClassFields {
    pub(super) fn binding(&self, method: usize, name: NameKey) -> Option<usize> {
        self.methods.contains(&method).then_some(())?;
        self.fields.get(&name).copied().flatten()
    }

    pub(super) fn slot_ranges(&self, assignment: usize) -> impl Iterator<Item = &Range<usize>> {
        self.slots
            .iter()
            .filter(move |slots| slots.assignment == assignment)
            .flat_map(|slots| slots.names.iter().map(|(_, span)| span))
    }

    pub(super) fn build(
        cache: &mut CaptureCache<'_>,
        root: Node<'_>,
        class: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<Self>, AdapterError> {
        if class.child_by_field_name("type_parameters").is_some()
            || class
                .child_by_field_name("superclasses")
                .is_some_and(|args| args.named_child_count() != 0)
        {
            return Ok(None);
        }
        let Some(body) = class.child_by_field_name("body") else {
            return Ok(None);
        };
        let class_names = ModuleBindings::copied_scope(cache, class, cancel)?;
        for name in SPECIAL_NAMES {
            let Some(key) = spelling_key(name, || cache.step(cancel))? else {
                return Ok(None);
            };
            if !class_names.can_read_original_binding(key) {
                return Ok(None);
            }
        }
        let Some(slots_key) = spelling_key(SLOTS, || cache.step(cancel))? else {
            return Ok(None);
        };
        let slots = if class_names.is_unique(slots_key) {
            let Some(slots) = literal_slots(cache, &class_names, body, cancel)? else {
                return Ok(None);
            };
            if class.parent() != Some(root)
                && !class.parent().is_some_and(|parent| {
                    parent.kind() == "block"
                        && parent.parent().is_some_and(|container| {
                            container.kind() == "class_definition"
                                && container.child_by_field_name("body") == Some(parent)
                        })
                })
            {
                return Ok(None);
            }
            Some(slots)
        } else {
            if class.parent() != Some(root) || !class_names.can_read_original_binding(slots_key) {
                return Ok(None);
            }
            None
        };
        let Some(constructor_name) = spelling_key(CONSTRUCTOR, || cache.step(cancel))? else {
            return Ok(None);
        };
        if slots.is_none() && !class_names.is_unique(constructor_name) {
            return Ok(None);
        }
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
        if let Some(slots) = slots {
            catalogue
                .fields
                .try_reserve(slots.names.len())
                .map_err(|_| SinkError::AllocationFailed)?;
            for (key, span) in &slots.names {
                cancel.check()?;
                catalogue.fields.insert(*key, Some(span.start));
            }
            catalogue.slots = Some(slots);
            return Ok(Some(catalogue));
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

pub(super) fn slots_assignment(cache: &CaptureCache<'_>, node: Node<'_>) -> bool {
    node.kind() == "assignment"
        && node
            .child_by_field_name("left")
            .is_some_and(|name| cache.source.get(name.byte_range()) == Some(SLOTS))
}

fn literal_slots(
    cache: &mut CaptureCache<'_>,
    class_names: &ModuleBindings,
    body: Node<'_>,
    cancel: &Cancellation,
) -> Result<Option<SlotDeclarations>, AdapterError> {
    let mut statements = body.walk();
    for statement in body.named_children(&mut statements) {
        if !cache.step(cancel)? {
            return Ok(None);
        }
        let Some(assignment) = statement.named_child(0).filter(|node| {
            statement.kind() == "expression_statement" && slots_assignment(cache, *node)
        }) else {
            continue;
        };
        let Some(value) = assignment.child_by_field_name("right") else {
            return Ok(None);
        };
        let mut names = Vec::new();
        let mut seen = HashSet::new();
        if matches!(value.kind(), "expression_list" | "tuple" | "list") {
            let mut items = value.walk();
            for item in value
                .named_children(&mut items)
                .filter(|item| item.kind() != "comment")
            {
                if !append_slot(cache, class_names, item, &mut names, &mut seen, cancel)? {
                    return Ok(None);
                }
            }
        } else if !append_slot(cache, class_names, value, &mut names, &mut seen, cancel)? {
            return Ok(None);
        }
        return Ok(Some(SlotDeclarations {
            assignment: assignment.start_byte(),
            names,
        }));
    }
    Ok(None)
}

fn append_slot(
    cache: &mut CaptureCache<'_>,
    class_names: &ModuleBindings,
    literal: Node<'_>,
    names: &mut Vec<(NameKey, Range<usize>)>,
    seen: &mut HashSet<NameKey>,
    cancel: &Cancellation,
) -> Result<bool, AdapterError> {
    if !cache.step(cancel)? || literal.kind() != "string" {
        return Ok(false);
    }
    let Some(raw) = cache.source.get(literal.byte_range()) else {
        return Ok(false);
    };
    let Some((&quote, tail)) = raw.split_first() else {
        return Ok(false);
    };
    if !matches!(quote, b'\'' | b'"') {
        return Ok(false);
    }
    let Some(name) = tail.strip_suffix(&[quote]) else {
        return Ok(false);
    };
    if !name
        .first()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
        || name.starts_with(b"__")
    {
        return Ok(false);
    }
    let Some(key) = spelling_key(name, || cache.step(cancel))? else {
        return Ok(false);
    };
    if !class_names.can_read_original_binding(key) {
        return Ok(false);
    }
    seen.try_reserve(1)
        .map_err(|_| SinkError::AllocationFailed)?;
    if !seen.insert(key) {
        return Ok(false);
    }
    names
        .try_reserve(1)
        .map_err(|_| SinkError::AllocationFailed)?;
    names.push((key, literal.start_byte() + 1..literal.end_byte() - 1));
    Ok(true)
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
