//! Prove the written parts of calls through a unique Python module import.

use rootlight_adapter_sdk::{AdapterError, SinkError};
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::{
    CaptureCache,
    module_scope::{ModuleBindings, ModuleSlot},
};
use crate::query_pack::{QueryCandidate, StructuralRole};

pub(super) fn bare_member(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if node.kind() != "attribute" || node.has_error() {
        return None;
    }
    let receiver = node.child_by_field_name("object")?;
    let member = node.child_by_field_name("attribute")?;
    (receiver.kind() == "identifier" && member.kind() == "identifier").then_some((receiver, member))
}

impl CaptureCache<'_> {
    pub(in crate::query_pack) fn written_module_export(
        &mut self,
        root: Node<'_>,
        node: Node<'_>,
        candidate: QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<Option<QueryCandidate>, AdapterError> {
        if !self.complete
            || node.parent() != Some(root)
            || !matches!(node.kind(), "function_definition" | "class_definition")
            || node.child_by_field_name("superclasses").is_some()
        {
            return Ok(None);
        }
        let Some(name) = node.child_by_field_name("name") else {
            return Ok(None);
        };
        let Some(key) = self.key(name, cancel)? else {
            return Ok(None);
        };
        if self.conditional_scope.is_none() {
            self.conditional_scope = Some(ModuleBindings::build(self, root, cancel)?);
        }
        let known = self
            .conditional_scope
            .as_ref()
            .is_some_and(|scope| scope.written_export(key, name.start_byte()));
        Ok(known.then_some(QueryCandidate {
            role: StructuralRole::Signature,
            syntax: "python.written_module_export",
            required: true,
            ..candidate
        }))
    }

    pub(in crate::query_pack) fn written_module_member_call(
        &mut self,
        root: Node<'_>,
        node: Node<'_>,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<Option<QueryCandidate>, AdapterError> {
        if !self.complete
            || (candidate.start, candidate.end) != (node.start_byte(), node.end_byte())
        {
            return Ok(None);
        }
        let Some((receiver, member)) = bare_member(node) else {
            return Ok(None);
        };
        let (Some(receiver_key), Some(member_key)) =
            (self.key(receiver, cancel)?, self.key(member, cancel)?)
        else {
            return Ok(None);
        };
        if self.conditional_scope.is_none() {
            self.conditional_scope = Some(ModuleBindings::build(self, root, cancel)?);
        }
        let Some(scope) = self.conditional_scope.take() else {
            return Ok(None);
        };
        let binding = if scope.member_written(receiver_key, member_key) {
            Ok(None)
        } else {
            scope.visible_from_import(self, root, receiver, true, cancel)
        };
        self.conditional_scope = Some(scope);
        let Some(ModuleSlot::Written(start)) = binding? else {
            return Ok(None);
        };
        let safe = if let Some(&known) = self.module_import_stability.get(&start) {
            known
        } else {
            let safe = self.module_receiver_does_not_escape(root, receiver, cancel)?;
            self.module_import_stability
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            self.module_import_stability.insert(start, safe);
            safe
        };
        if !safe {
            return Ok(None);
        }
        candidate.syntax = "python.module_member_call";
        candidate.required = true;
        Ok(Some(QueryCandidate {
            start,
            role: StructuralRole::Signature,
            syntax: "python.module_member_import_target",
            ..*candidate
        }))
    }

    fn module_receiver_does_not_escape(
        &mut self,
        root: Node<'_>,
        receiver: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        let Some(spelling) = self.source.get(receiver.byte_range()) else {
            return Ok(false);
        };
        let mut cursor = root.walk();
        loop {
            if !self.step(cancel)? {
                return Ok(false);
            }
            let node = cursor.node();
            if node.kind() == "identifier"
                && self.source.get(node.byte_range()) == Some(spelling)
                && super::super::python_written_effects::written_identifier_load(node, cancel)?
                && !node
                    .parent()
                    .and_then(bare_member)
                    .is_some_and(|(object, member)| {
                        object == node && self.source.get(member.byte_range()) != Some(b"__dict__")
                    })
            {
                return Ok(false);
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
