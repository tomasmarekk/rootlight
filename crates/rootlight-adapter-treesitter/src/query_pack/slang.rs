//! Certify written Slang functions from one exact complete native source frame.
//! The selected Slang/GLSL backend never changes the declared language identity.

use std::collections::{HashMap, HashSet};

use rootlight_adapter_sdk::{AdapterError, SinkError};
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::{HARD_MAX_QUERY_CAPTURES, QueryCandidate, StructuralRole};
use crate::runtime::slang_source::{self, Frame};

struct Written {
    name: usize,
}

/// Tree/source-bound proof; capture exhaustion withholds the entire context.
pub(super) struct Context<'source> {
    source: &'source [u8],
    root: usize,
    frame: Option<Frame>,
    depths: HashMap<usize, usize>,
    functions: HashMap<usize, Written>,
    definitions: HashSet<usize>,
}

fn plain_name(raw: &[u8]) -> bool {
    let Some((first, rest)) = raw.split_first() else {
        return false;
    };
    raw.len() <= 256
        && (first.is_ascii_alphabetic() || *first == b'_')
        && rest
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

fn function_name<'tree>(
    node: Node<'tree>,
    root: Node<'tree>,
    source: &[u8],
) -> Option<Node<'tree>> {
    if node.kind() != "function_definition"
        || node.parent() != Some(root)
        || node.child_by_field_name("body")?.kind() != "compound_statement"
    {
        return None;
    }
    let declarator = node.child_by_field_name("declarator")?;
    if declarator.kind() != "function_declarator"
        || declarator.child_by_field_name("parameters")?.kind() != "parameter_list"
    {
        return None;
    }
    let name = declarator.child_by_field_name("declarator")?;
    (name.kind() == "identifier" && plain_name(source.get(name.byte_range())?)).then_some(name)
}

impl<'source> Context<'source> {
    pub(super) fn new(
        root: Node<'_>,
        source: &'source [u8],
        complete: bool,
        maximum: usize,
        cancel: &Cancellation,
    ) -> Result<Option<Self>, AdapterError> {
        cancel.check()?;
        let mut remaining = maximum.min(HARD_MAX_QUERY_CAPTURES);
        let mut result = Self {
            source,
            root: root.id(),
            frame: slang_source::certify(root, source, complete),
            depths: HashMap::new(),
            functions: HashMap::new(),
            definitions: HashSet::new(),
        };
        let mut names = HashSet::new();
        let mut depth = 0usize;
        let mut cursor = root.walk();
        loop {
            cancel.check()?;
            let Some(next) = remaining.checked_sub(1) else {
                return Ok(None);
            };
            remaining = next;
            let node = cursor.node();
            result
                .depths
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            result.depths.insert(node.id(), depth);
            if result.frame.is_none() {
                return Ok(Some(result));
            }
            if node.is_error() || node.is_missing() {
                result.frame = None;
                return Ok(Some(result));
            }
            if let Some(name) = function_name(node, root, source) {
                let raw = source
                    .get(name.byte_range())
                    .ok_or(SinkError::AccountingOverflow)?;
                names
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                if !names.insert(raw) {
                    // No signature/overload solver is available to disambiguate names.
                    result.frame = None;
                    return Ok(Some(result));
                }
                result
                    .functions
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                result
                    .definitions
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                result
                    .functions
                    .insert(node.id(), Written { name: name.id() });
                result.definitions.insert(name.id());
            }
            if cursor.goto_first_child() {
                depth = depth.checked_add(1).ok_or(SinkError::AccountingOverflow)?;
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    return Ok(Some(result));
                }
                depth = depth.checked_sub(1).ok_or(SinkError::AccountingOverflow)?;
            }
        }
    }

    pub(super) fn candidate(
        &self,
        node: Node<'_>,
        role: StructuralRole,
        source: &[u8],
        cancel: &Cancellation,
    ) -> Result<Option<QueryCandidate>, AdapterError> {
        cancel.check()?;
        if source.as_ptr() != self.source.as_ptr() || source.len() != self.source.len() {
            return Ok(None);
        }
        let Some(depth) = self.depths.get(&node.id()).copied() else {
            return Ok(None);
        };
        let at_root = node.id() == self.root;
        let mut start = node.start_byte();
        let mut end = node.end_byte();
        let syntax = if at_root {
            match (role, self.frame.as_ref()) {
                (StructuralRole::Root, _) => {
                    start = 0;
                    end = source.len();
                    "slang.file"
                }
                (StructuralRole::Module | StructuralRole::Scope, Some(frame)) => {
                    start = 0;
                    end = source.len();
                    frame.module_label()
                }
                (StructuralRole::Signature, Some(frame)) => {
                    start = frame.native.start;
                    end = frame.native.end;
                    frame.root_context_label()
                }
                (StructuralRole::Signature, None) => {
                    start = 0;
                    end = source.len();
                    "slang.native_context_unavailable"
                }
                (StructuralRole::Expression, Some(_)) => {
                    start = 0;
                    end = source.len();
                    "slang.environment_unavailable"
                }
                (StructuralRole::Expression, None) => {
                    start = 0;
                    end = source.len();
                    "slang.native_context_unavailable"
                }
                _ => return Ok(None),
            }
        } else {
            let Some(frame) = self.frame.as_ref() else {
                return Ok(None);
            };
            match role {
                StructuralRole::Declaration if self.functions.contains_key(&node.id()) => {
                    "slang.function"
                }
                StructuralRole::Definition if self.definitions.contains(&node.id()) => {
                    let owned = node
                        .parent()
                        .and_then(|declarator| declarator.parent())
                        .and_then(|function| self.functions.get(&function.id()))
                        .is_some_and(|written| written.name == node.id());
                    if !owned {
                        return Ok(None);
                    }
                    "slang.name"
                }
                StructuralRole::Signature if self.functions.contains_key(&node.id()) => {
                    frame.function_context_label()
                }
                StructuralRole::Expression if node.kind() == "function_definition" => {
                    "slang.body_unavailable"
                }
                StructuralRole::Comment if node.kind() == "comment" => "slang.comment",
                _ => return Ok(None),
            }
        };
        Ok(Some(QueryCandidate {
            start,
            end,
            role,
            syntax,
            required: role.belongs_to_identity_closure(),
            native_depth: depth,
        }))
    }
}

#[cfg(test)]
#[path = "slang_tests.rs"]
mod tests;
