//! Certify factories whose only successful return is a written nested function.

use std::ops::Range;

use rootlight_adapter_sdk::AdapterError;
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::{CaptureCache, module_scope::ModuleBindings};
use crate::query_pack::{QueryCandidate, StructuralRole};

pub(in crate::query_pack) fn returned_binding(
    cache: &mut CaptureCache<'_>,
    factory: Node<'_>,
    cancel: &Cancellation,
) -> Result<Option<Range<usize>>, AdapterError> {
    let Some(body) = factory.child_by_field_name("body").filter(|_| {
        factory.child(0).is_some_and(|token| token.kind() == "def") && !factory.has_error()
    }) else {
        return Ok(None);
    };
    let last = body.named_child_count().saturating_sub(1);
    let Some(mut final_statement) = u32::try_from(last)
        .ok()
        .and_then(|index| body.named_child(index))
    else {
        return Ok(None);
    };
    while final_statement.kind() == "comment" {
        let Some(previous) = final_statement.prev_named_sibling() else {
            return Ok(None);
        };
        if !cache.step(cancel)? {
            return Ok(None);
        }
        final_statement = previous;
    }
    let Some(name) = final_statement
        .named_child(0)
        .filter(|name| final_statement.kind() == "return_statement" && name.kind() == "identifier")
    else {
        return Ok(None);
    };
    let Some(key) = cache.key(name, cancel)? else {
        return Ok(None);
    };
    let mut statements = body.walk();
    let mut written = None;
    for statement in body.named_children(&mut statements) {
        if !cache.step(cancel)? {
            return Ok(None);
        }
        if statement.kind() == "function_definition"
            && let Some(binder) = statement.child_by_field_name("name")
            && cache.key(binder, cancel)? == Some(key)
        {
            written = Some(binder);
            break;
        }
    }
    let Some(written) = written else {
        return Ok(None);
    };
    let local = ModuleBindings::for_local_function(cache, factory, false, false, cancel)?;
    if local
        .written_local_callable(key)
        .map(|callable| callable.name_start)
        != Some(written.start_byte())
    {
        return Ok(None);
    }
    let mut cursor = body.walk();
    loop {
        if !cache.step(cancel)? {
            return Ok(None);
        }
        let node = cursor.node();
        if (matches!(node.kind(), "return_statement" | "yield")
            && node != final_statement
            && cache.local_owner(node, cancel)? == Some(factory))
            || (node.kind() == "nonlocal_statement" && {
                let mut names = node.walk();
                let mut competes = false;
                for other in node.named_children(&mut names) {
                    if !cache.step(cancel)? || cache.key(other, cancel)? == Some(key) {
                        competes = true;
                        break;
                    }
                }
                competes
            })
        {
            return Ok(None);
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return Ok(Some(written.byte_range()));
            }
        }
    }
}

pub(crate) fn factory_receiver(head: Node<'_>) -> Option<Node<'_>> {
    if head.kind() != "call" || head.has_error() {
        return None;
    }
    head.child_by_field_name("function")
        .filter(|receiver| receiver.kind() == "identifier")
}

pub(super) fn returned_function_marker(
    mut candidate: QueryCandidate,
    target: Range<usize>,
) -> Option<QueryCandidate> {
    candidate.role = StructuralRole::Signature;
    candidate.required = true;
    if target.end <= candidate.start {
        candidate.syntax = "python.returned_function_before";
        candidate.start = target.start;
    } else if target.start >= candidate.end {
        candidate.syntax = "python.returned_function_after";
        candidate.end = target.end;
    } else {
        return None;
    }
    Some(candidate)
}

impl CaptureCache<'_> {
    pub(in crate::query_pack) fn written_decorated_call(
        &mut self,
        root: Node<'_>,
        head: Node<'_>,
        candidate: &mut QueryCandidate,
        cancel: &Cancellation,
    ) -> Result<Option<[QueryCandidate; 2]>, AdapterError> {
        let Some(proof) = self.conditional_scope.take() else {
            return Ok(None);
        };
        let target = proof.decorated_wrapper(self, root, head, cancel);
        self.conditional_scope = Some(proof);
        let Some((binding, decorator)) = target?.filter(|(_, start)| *start < candidate.start)
        else {
            return Ok(None);
        };
        let Some(returned) = returned_function_marker(*candidate, binding) else {
            return Ok(None);
        };
        let factory = QueryCandidate {
            start: decorator,
            role: StructuralRole::Signature,
            syntax: "python.decorator_factory_target",
            required: true,
            ..*candidate
        };
        candidate.syntax = "python.decorated_returned_function";
        candidate.required = true;
        Ok(Some([returned, factory]))
    }

    pub(in crate::query_pack) fn written_returned_call(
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
        let Some(receiver) = factory_receiver(head) else {
            return Ok(None);
        };
        let Some(key) = self.key(receiver, cancel)? else {
            return Ok(None);
        };
        if self.conditional_scope.is_none() {
            self.conditional_scope = Some(ModuleBindings::build(self, root, cancel)?);
        }
        let Some(proof) = self.conditional_scope.take() else {
            return Ok(None);
        };
        let target = proof.returned_function(key);
        let visible = if target.is_some() {
            proof.visible_module_function(self, root, receiver, cancel)
        } else {
            Ok(None)
        };
        self.conditional_scope = Some(proof);
        if visible?.is_none() {
            return Ok(None);
        }
        let marker = target.and_then(|target| returned_function_marker(*candidate, target));
        if marker.is_some() {
            candidate.syntax = "python.returned_function";
            candidate.required = true;
        }
        Ok(marker)
    }
}
