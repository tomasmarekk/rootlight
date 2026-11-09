//! Certify direct LLVM function owners from one complete current native module.
//! SSA operands, debug metadata and embedded languages never donate identities.

use std::collections::{HashMap, HashSet};

use rootlight_adapter_sdk::{AdapterError, SinkError};
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::{HARD_MAX_QUERY_CAPTURES, QueryCandidate, StructuralRole};

pub(super) const FRONTEND_POLICY: &str = "llvm-ir-native-written/1";

/// One source- and tree-bound identity certificate, discarded on incomplete work.
pub(super) struct Context<'source> {
    source: &'source [u8],
    root: usize,
    admitted: bool,
    depths: HashMap<usize, usize>,
    declarations: HashMap<usize, &'static str>,
    definitions: HashMap<usize, &'static str>,
    headers: HashSet<usize>,
}

impl<'source> Context<'source> {
    /// Certifies a complete module; `None` means the entire proof budget expired.
    pub(super) fn new(
        root: Node<'_>,
        source: &'source [u8],
        complete: bool,
        maximum: usize,
        cancel: &Cancellation,
    ) -> Result<Option<Self>, AdapterError> {
        let mut remaining = maximum.min(HARD_MAX_QUERY_CAPTURES);
        let mut result = Self {
            source,
            root: root.id(),
            admitted: complete
                && root.kind() == "module"
                && !root.has_error()
                && !root.is_missing()
                && (root.start_byte() == 0
                    || (root.start_byte() == 3 && source.starts_with(b"\xef\xbb\xbf")))
                && root.end_byte() == source.len(),
            depths: HashMap::new(),
            declarations: HashMap::new(),
            definitions: HashMap::new(),
            headers: HashSet::new(),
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
            if !result.admitted {
                return Ok(Some(result));
            }
            if node.is_error() || node.is_missing() {
                result.admitted = false;
            }
            if node.kind() == "function_header"
                && let Some(owner) = node.parent().filter(|owner| {
                    matches!(owner.kind(), "fn_define" | "declare") && owner.parent() == Some(root)
                })
            {
                let Some(name) = node
                    .child_by_field_name("name")
                    .filter(|name| name.kind() == "global_var")
                else {
                    result.admitted = false;
                    return Ok(Some(result));
                };
                result
                    .declarations
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                result
                    .definitions
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                result
                    .headers
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                let (owner_syntax, name_syntax) = if owner.kind() == "fn_define" {
                    ("llvm.function", "llvm.name")
                } else {
                    ("llvm.external_function", "llvm.declared_name")
                };
                result.declarations.insert(owner.id(), owner_syntax);
                result.definitions.insert(name.id(), name_syntax);
                result.headers.insert(node.id());
            }
            if node.kind() == "global_var"
                && let Some(parent) = node.parent()
            {
                let function_name = parent.kind() == "function_header"
                    && result.headers.contains(&parent.id())
                    && parent.child_by_field_name("name") == Some(node);
                let global_name = matches!(parent.kind(), "global_global" | "alias" | "ifunc")
                    && parent.parent() == Some(root)
                    && parent.named_child(0) == Some(node);
                if function_name || global_name {
                    let Some(raw) = source.get(node.byte_range()) else {
                        result.admitted = false;
                        return Ok(Some(result));
                    };
                    names
                        .try_reserve(1)
                        .map_err(|_| SinkError::AllocationFailed)?;
                    if !names.insert(raw) {
                        result.admitted = false;
                        return Ok(Some(result));
                    }
                }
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

    /// Returns only captures present in this exact source/tree certificate.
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
        let syntax = if at_root {
            match role {
                StructuralRole::Root => "llvm.file",
                StructuralRole::Module if self.admitted => "llvm.file",
                StructuralRole::Expression if self.admitted => "llvm.context_unavailable",
                StructuralRole::Expression => "llvm.native_context_unavailable",
                _ => return Ok(None),
            }
        } else if !self.admitted {
            return Ok(None);
        } else {
            match role {
                StructuralRole::Declaration => match self.declarations.get(&node.id()) {
                    Some(syntax) => *syntax,
                    None => return Ok(None),
                },
                StructuralRole::Definition => match self.definitions.get(&node.id()) {
                    Some(syntax) => *syntax,
                    None => return Ok(None),
                },
                StructuralRole::Signature if self.headers.contains(&node.id()) => "llvm.header",
                StructuralRole::Comment if node.kind() == "comment" => "llvm.comment",
                _ => return Ok(None),
            }
        };
        Ok(Some(QueryCandidate {
            start: if at_root { 0 } else { node.start_byte() },
            end: if at_root {
                source.len()
            } else {
                node.end_byte()
            },
            role,
            syntax,
            required: role.belongs_to_identity_closure(),
            native_depth: depth,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(source: &[u8]) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_llvm::LANGUAGE.into())
            .unwrap();
        parser.parse(source, None).unwrap()
    }

    #[test]
    fn native_function_and_external_headers_have_separate_certificates() {
        let source = b"declare i32 @external(ptr)\ndefine i32 @entry(ptr %p) {\n %r = call i32 @external(ptr %p)\n ret i32 %r\n}\n";
        let tree = tree(source);
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let context = Context::new(tree.root_node(), source, true, 16_384, &Cancellation::new())
            .unwrap()
            .unwrap();
        assert!(context.admitted);
        assert_eq!(context.declarations.len(), 2);
        assert_eq!(context.definitions.len(), 2);
        assert_eq!(context.headers.len(), 2);
        assert!(
            context
                .definitions
                .values()
                .any(|label| *label == "llvm.declared_name")
        );
    }

    #[test]
    fn duplicate_global_names_and_incomplete_modules_cannot_publish_function_identity() {
        for source in [
            b"declare i32 @same()\ndefine i32 @same() { ret i32 0 }\n".as_slice(),
            b"define i32 @broken( {\n ret i32 0\n".as_slice(),
        ] {
            let tree = tree(source);
            let context =
                Context::new(tree.root_node(), source, true, 16_384, &Cancellation::new())
                    .unwrap()
                    .unwrap();
            assert!(!context.admitted);
        }
        let source = b"define i32 @entry() { ret i32 0 }\n";
        let tree = tree(source);
        let context = Context::new(
            tree.root_node(),
            source,
            false,
            16_384,
            &Cancellation::new(),
        )
        .unwrap()
        .unwrap();
        assert!(!context.admitted);
        assert!(
            Context::new(tree.root_node(), source, true, 0, &Cancellation::new())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn malformed_native_root_retains_the_mandatory_file_coverage_marker() {
        let source = b"define i32 @broken( {\n ret i32 0\n";
        let tree = tree(source);
        let root = tree.root_node();
        assert!(root.has_error(), "{}", root.to_sexp());
        assert_eq!(root.kind(), "ERROR", "{}", root.to_sexp());
        let pack = super::super::QueryPack::compile(
            crate::GrammarFamily::Llvm,
            include_str!("../../queries/llvm.scm"),
        )
        .unwrap();
        let facts = pack
            .extract_identity(
                crate::GrammarFamily::Llvm,
                &tree,
                source,
                16_384,
                &Cancellation::new(),
            )
            .unwrap();
        assert_eq!(
            facts.len(),
            1,
            "only the mandatory root may survive refusal"
        );
        let root = facts[0];
        assert_eq!(root.role, StructuralRole::Root);
        assert_eq!(root.syntax, "llvm.file");
        assert_eq!(root.start, 0);
        assert_eq!(root.end, source.len());
        assert_eq!(root.native_depth, 0);
        assert!(root.required);
    }

    #[test]
    fn checked_query_pack_rejects_budget_exhaustion_with_its_actual_operation() {
        let source = b"define i32 @entry() { ret i32 0 }\n";
        let tree = tree(source);
        let pack = super::super::QueryPack::compile(
            crate::GrammarFamily::Llvm,
            include_str!("../../queries/llvm.scm"),
        )
        .unwrap();
        let facts = pack
            .extract_identity(
                crate::GrammarFamily::Llvm,
                &tree,
                source,
                16_384,
                &Cancellation::new(),
            )
            .unwrap();
        assert!(
            facts
                .iter()
                .any(|fact| fact.role == StructuralRole::Definition && fact.syntax == "llvm.name")
        );
        let error = pack
            .extract_identity(
                crate::GrammarFamily::Llvm,
                &tree,
                source,
                1,
                &Cancellation::new(),
            )
            .unwrap_err();
        assert!(
            matches!(error, AdapterError::ProviderFailed { code } if code.as_str() == "query-identity-llvm-captures-limit")
        );
    }

    #[test]
    fn another_source_allocation_and_cancelled_proof_cannot_donate_identity() {
        let source = b"define i32 @entry() { ret i32 0 }\n";
        let tree = tree(source);
        let context = Context::new(tree.root_node(), source, true, 16_384, &Cancellation::new())
            .unwrap()
            .unwrap();
        let other = source.to_vec();
        assert!(
            context
                .candidate(
                    tree.root_node(),
                    StructuralRole::Module,
                    &other,
                    &Cancellation::new()
                )
                .unwrap()
                .is_none()
        );
        let cancel = Cancellation::new();
        assert!(cancel.cancel(rootlight_cancel::CancellationReason::ClientRequest));
        assert!(Context::new(tree.root_node(), source, true, 16_384, &cancel).is_err());
    }
}
