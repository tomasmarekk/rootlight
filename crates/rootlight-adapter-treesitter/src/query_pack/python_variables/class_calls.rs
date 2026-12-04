//! Certify calls to ordinary members of a source-owned Python class.

use rootlight_adapter_sdk::{AdapterError, SinkError};
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::{CaptureCache, module_scope};
use crate::query_pack::{QueryCandidate, StructuralRole};

impl CaptureCache<'_> {
    pub(in crate::query_pack) fn written_generic_call(
        &mut self,
        root: Node<'_>,
        head: Node<'_>,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<Option<QueryCandidate>, AdapterError> {
        if !self.complete
            || (candidate.start, candidate.end) != (head.start_byte(), head.end_byte())
        {
            return Ok(None);
        }
        let Some(receiver) = generic_receiver(head) else {
            return Ok(None);
        };
        if self.conditional_scope.is_none() {
            self.conditional_scope = Some(module_scope::ModuleBindings::build(self, root, cancel)?);
        }
        let Some(scope) = self.conditional_scope.take() else {
            return Ok(None);
        };
        let target = scope.visible_generic_origin(self, root, receiver, cancel);
        self.conditional_scope = Some(scope);
        let marker = target?.and_then(|start| {
            generic_origin_marker(*candidate, start, receiver.byte_range().len())
        });
        if marker.is_some() {
            candidate.syntax = "python.generic_origin";
            candidate.required = true;
        }
        Ok(marker)
    }

    pub(in crate::query_pack) fn written_class_call(
        &mut self,
        root: Node<'_>,
        attribute: Node<'_>,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<Option<QueryCandidate>, AdapterError> {
        if !self.complete
            || attribute.kind() != "attribute"
            || candidate.start != attribute.start_byte()
            || candidate.end != attribute.end_byte()
        {
            return Ok(None);
        }
        let Some(receiver) = attribute
            .child_by_field_name("object")
            .filter(|node| node.kind() == "identifier")
        else {
            return Ok(None);
        };
        let Some(member) = attribute.child_by_field_name("attribute") else {
            return Ok(None);
        };
        let Some(member_key) = self.key(member, cancel)? else {
            return Ok(None);
        };
        if self.conditional_scope.is_none() {
            self.conditional_scope = Some(module_scope::ModuleBindings::build(self, root, cancel)?);
        }
        let Some(scope) = self.conditional_scope.take() else {
            return Ok(None);
        };
        let binding = scope.callee_binding(self, receiver, false, cancel);
        self.conditional_scope = Some(scope);
        let Some(start) = binding? else {
            return Ok(None);
        };
        let Some(end) = start.checked_add(receiver.byte_range().len()) else {
            return Ok(None);
        };
        let Some(class_name) = root.descendant_for_byte_range(start, end).filter(|name| {
            name.kind() == "identifier" && name.start_byte() == start && name.end_byte() == end
        }) else {
            return Ok(None);
        };
        let Some(class) = class_name.parent().filter(|class| {
            class.kind() == "class_definition"
                && class.parent() == Some(root)
                && class.child_by_field_name("name") == Some(class_name)
                && class.child_by_field_name("superclasses").is_none()
                && class.child_by_field_name("type_parameters").is_none()
                && class.end_byte() <= attribute.start_byte()
        }) else {
            return Ok(None);
        };
        let Some(method) = self.written_class_method(class, member_key, cancel)? else {
            return Ok(None);
        };
        let stable = if let Some(&known) = self.plain_class_call_stability.get(&start) {
            known
        } else {
            let stable = self.written_class_does_not_escape(root, class_name, cancel)?;
            self.plain_class_call_stability
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            self.plain_class_call_stability.insert(start, stable);
            stable
        };
        if !stable {
            return Ok(None);
        }
        candidate.syntax = "python.written_class_method";
        candidate.required = true;
        Ok(Some(QueryCandidate {
            start: method,
            end: candidate.end,
            role: StructuralRole::Signature,
            syntax: "python.class_method_target",
            required: true,
            native_depth: candidate.native_depth,
        }))
    }

    fn written_class_method(
        &mut self,
        class: Node<'_>,
        member: super::NameKey,
        cancel: &Cancellation,
    ) -> Result<Option<usize>, AdapterError> {
        let Some(body) = class.child_by_field_name("body") else {
            return Ok(None);
        };
        let mut cursor = body.walk();
        let mut first = true;
        let mut found = None;
        for statement in body.named_children(&mut cursor) {
            if !self.step(cancel)? {
                return Ok(None);
            }
            if statement.kind() == "comment" {
                continue;
            }
            if first && class_docstring(statement) {
                first = false;
                continue;
            }
            first = false;
            if statement.kind() != "function_definition"
                || statement.child_by_field_name("type_parameters").is_some()
            {
                return Ok(None);
            }
            let Some(name) = statement.child_by_field_name("name") else {
                return Ok(None);
            };
            if self.key(name, cancel)? == Some(member) && found.replace(name.start_byte()).is_some()
            {
                return Ok(None);
            }
        }
        Ok(found)
    }

    fn written_class_does_not_escape(
        &mut self,
        root: Node<'_>,
        class_name: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        let source = self.source;
        let Some(name) = source.get(class_name.byte_range()) else {
            return Ok(false);
        };
        let mut cursor = root.walk();
        loop {
            if !self.step(cancel)? {
                return Ok(false);
            }
            let node = cursor.node();
            if node.kind() == "identifier" {
                let raw = source.get(node.byte_range());
                if matches!(
                    raw,
                    Some(b"__class__" | b"__dict__" | b"getattr" | b"setattr" | b"delattr")
                ) {
                    return Ok(false);
                }
                if raw == Some(name) && node != class_name && !direct_class_use(node) {
                    return Ok(false);
                }
            }
            if cursor.goto_first_child() {
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    return Ok(true);
                }
            }
        }
    }
}

pub(crate) fn generic_receiver(head: Node<'_>) -> Option<Node<'_>> {
    if head.kind() != "subscript" || head.has_error() {
        return None;
    }
    head.child_by_field_name("value")
        .filter(|receiver| receiver.kind() == "identifier")
}

pub(in crate::query_pack) fn generic_origin_marker(
    mut candidate: QueryCandidate,
    target: usize,
    name_bytes: usize,
) -> Option<QueryCandidate> {
    candidate.role = StructuralRole::Signature;
    candidate.required = true;
    let target_end = target.checked_add(name_bytes)?;
    if target_end <= candidate.start {
        candidate.syntax = "python.generic_origin_before";
        candidate.start = target;
    } else if target >= candidate.end {
        candidate.syntax = "python.generic_origin_after";
        candidate.end = target_end;
    } else {
        return None;
    }
    Some(candidate)
}

fn class_docstring(statement: Node<'_>) -> bool {
    statement.kind() == "expression_statement"
        && statement.named_child_count() == 1
        && statement.named_child(0).is_some_and(|string| {
            string.kind() == "string" && !string.has_error() && {
                let mut cursor = string.walk();
                let plain = !string
                    .named_children(&mut cursor)
                    .any(|part| part.kind() == "interpolation");
                plain
            }
        })
}

fn direct_class_use(name: Node<'_>) -> bool {
    let Some(parent) = name.parent() else {
        return false;
    };
    match parent.kind() {
        "call" => parent.child_by_field_name("function") == Some(name),
        "attribute" => {
            parent.child_by_field_name("attribute") == Some(name)
                || parent.child_by_field_name("object") == Some(name)
                    && parent.parent().is_some_and(|call| {
                        call.kind() == "call"
                            && call.child_by_field_name("function") == Some(parent)
                    })
        }
        "keyword_argument" => parent.child_by_field_name("name") == Some(name),
        _ => false,
    }
}
