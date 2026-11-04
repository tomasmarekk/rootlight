//! Admit complete native ActionScript owners and exact written declaration names.
//! The upstream grammar permits shapes whose lexical owner needs a separate proof.

use rootlight_adapter_sdk::AdapterError;
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::{HARD_MAX_QUERY_CAPTURES, QueryCandidate, StructuralRole, native_depth};

pub(super) struct CaptureCache<'source> {
    source: &'source [u8],
    complete: bool,
    remaining: usize,
    exhausted: bool,
}

impl<'source> CaptureCache<'source> {
    pub(super) fn new(source: &'source [u8], maximum: usize, complete: bool) -> Self {
        Self {
            source,
            complete,
            remaining: maximum.min(HARD_MAX_QUERY_CAPTURES).saturating_mul(32),
            exhausted: false,
        }
    }

    pub(super) const fn exhausted(&self) -> bool {
        self.exhausted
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

    fn name(
        &mut self,
        node: Node<'_>,
        package: bool,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        let Some(raw) = self
            .source
            .get(node.byte_range())
            .filter(|raw| raw.len() <= 256)
        else {
            return Ok(false);
        };
        for _ in raw.chunks(64) {
            if !self.step(cancel)? {
                return Ok(false);
            }
        }
        let Ok(text) = std::str::from_utf8(raw) else {
            return Ok(false);
        };
        Ok(!node.is_error()
            && !node.is_missing()
            && if package {
                !text.is_empty()
                    && text.split('.').all(|part| {
                        rootlight_adapter_sdk::structural_captured_name_for_language(
                            "actionscript",
                            part,
                            256,
                        )
                        .is_some_and(|name| name.as_ref() == part)
                    })
            } else {
                matches!(node.kind(), "identifier" | "get" | "set")
                    && rootlight_adapter_sdk::structural_captured_name_for_language(
                        "actionscript",
                        text,
                        256,
                    )
                    .is_some_and(|name| name.as_ref() == text)
            })
    }

    fn named(&mut self, node: Node<'_>, cancel: &Cancellation) -> Result<bool, AdapterError> {
        let Some(name) = node.child_by_field_name("name") else {
            return Ok(false);
        };
        self.name(name, node.kind() == "package_declaration", cancel)
    }

    fn body(node: Node<'_>) -> Option<Node<'_>> {
        node.child_by_field_name("body")
            .filter(|body| body.kind() == "statement_block")
    }

    fn enclosing_body(node: Node<'_>) -> Option<Node<'_>> {
        let body = node
            .parent()
            .filter(|parent| parent.kind() == "statement_block")?;
        let owner = body.parent()?;
        (Self::body(owner) == Some(body)).then_some(owner)
    }

    fn owner_chain(
        &mut self,
        mut node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        loop {
            if !self.step(cancel)? {
                return Ok(false);
            }
            match node.kind() {
                "program" => return Ok(node.parent().is_none()),
                "package_declaration" => {
                    if Self::body(node).is_none()
                        || (node.child_by_field_name("name").is_some()
                            && !self.named(node, cancel)?)
                    {
                        return Ok(false);
                    }
                    let Some(parent) = node.parent().filter(|parent| parent.kind() == "program")
                    else {
                        return Ok(false);
                    };
                    node = parent;
                }
                "class_declaration" | "interface_declaration" => {
                    if !self.named(node, cancel)?
                        || (node.kind() == "class_declaration" && Self::body(node).is_none())
                    {
                        return Ok(false);
                    }
                    node = if let Some(parent) =
                        node.parent().filter(|parent| parent.kind() == "program")
                    {
                        parent
                    } else if let Some(owner) = Self::enclosing_body(node)
                        .filter(|owner| owner.kind() == "package_declaration")
                    {
                        owner
                    } else {
                        return Ok(false);
                    };
                }
                "function_declaration" => {
                    if !self.named(node, cancel)? || Self::body(node).is_none() {
                        return Ok(false);
                    }
                    node = if let Some(parent) =
                        node.parent().filter(|parent| parent.kind() == "program")
                    {
                        parent
                    } else if let Some(owner) = Self::enclosing_body(node).filter(|owner| {
                        matches!(
                            owner.kind(),
                            "package_declaration" | "class_declaration" | "function_declaration"
                        )
                    }) {
                        owner
                    } else {
                        return Ok(false);
                    };
                }
                "method_declaration" => {
                    if !self.named(node, cancel)? || node.child_by_field_name("body").is_some() {
                        return Ok(false);
                    }
                    let Some(owner) = node
                        .parent()
                        .filter(|owner| owner.kind() == "interface_declaration")
                    else {
                        return Ok(false);
                    };
                    node = owner;
                }
                _ => return Ok(false),
            }
        }
    }

    fn class_function(
        &mut self,
        node: Node<'_>,
        class: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<&'static str>, AdapterError> {
        let (Some(name), Some(owner_name)) = (
            node.child_by_field_name("name"),
            class.child_by_field_name("name"),
        ) else {
            return Ok(None);
        };
        if self.source.get(name.byte_range()) != self.source.get(owner_name.byte_range()) {
            return Ok(Some("actionscript.method"));
        }
        let mut public = false;
        let mut accessor = false;
        let mut ordinary = true;
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if !self.step(cancel)? {
                return Ok(None);
            }
            if child.start_byte() >= name.start_byte() {
                break;
            }
            match child.kind() {
                "annotation" | "line_comment" | "block_comment" | "function" => {}
                "accessor" => accessor = true,
                "property_attribut"
                    if !public && self.source.get(child.byte_range()) == Some(b"public") =>
                {
                    public = true;
                }
                _ => ordinary = false,
            }
        }
        // A same-named getter/setter remains an accessor, not a constructor.
        // Constructors permit only optional public visibility and no return type.
        Ok(if accessor {
            Some("actionscript.method")
        } else if ordinary && node.child_by_field_name("return_type").is_none() {
            Some("actionscript.constructor")
        } else {
            None
        })
    }

    fn declaration(
        &mut self,
        node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<&'static str>, AdapterError> {
        if !self.owner_chain(node, cancel)? {
            return Ok(None);
        }
        Ok(Some(match node.kind() {
            "package_declaration" if self.named(node, cancel)? => "actionscript.namespace",
            "class_declaration" => "actionscript.class",
            "interface_declaration" => "actionscript.interface",
            "method_declaration" => "actionscript.method",
            "function_declaration"
                if Self::enclosing_body(node)
                    .is_some_and(|owner| owner.kind() == "class_declaration") =>
            {
                let Some(owner) = Self::enclosing_body(node) else {
                    return Ok(None);
                };
                return self.class_function(node, owner, cancel);
            }
            "function_declaration" => "actionscript.function",
            _ => return Ok(None),
        }))
    }

    pub(super) fn candidate(
        &mut self,
        node: Node<'_>,
        role: StructuralRole,
        root: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<QueryCandidate>, AdapterError> {
        if !self.step(cancel)? {
            return Ok(None);
        }
        let valid = self.complete
            && root.kind() == "program"
            && root.parent().is_none()
            && (root.start_byte() == 0
                || (root.start_byte() == 3 && self.source.starts_with(b"\xef\xbb\xbf")))
            && root.end_byte() == self.source.len()
            && !root.has_error()
            && !root.is_error()
            && !root.is_missing();
        let syntax = match (role, node.kind()) {
            (StructuralRole::Root, "program") => "actionscript.file",
            (StructuralRole::Signature, "program") if !valid => "actionscript.invalid_file",
            (StructuralRole::Module, "program") if valid => "actionscript.file",
            _ if !valid => return Ok(None),
            (StructuralRole::Scope | StructuralRole::Declaration, _) => {
                let Some(syntax) = self.declaration(node, cancel)? else {
                    return Ok(None);
                };
                syntax
            }
            (StructuralRole::Definition, _) => {
                let Some(owner) = node.parent() else {
                    return Ok(None);
                };
                if owner.child_by_field_name("name") != Some(node)
                    || self.declaration(owner, cancel)?.is_none()
                    || !self.name(node, owner.kind() == "package_declaration", cancel)?
                {
                    return Ok(None);
                }
                if owner.kind() == "package_declaration" {
                    "actionscript.package_name"
                } else {
                    "actionscript.name"
                }
            }
            (StructuralRole::Signature, "program") => return Ok(None),
            (StructuralRole::Signature, "package_declaration")
                if self.owner_chain(node, cancel)? =>
            {
                "actionscript.package_contract"
            }
            (StructuralRole::Signature, "class_declaration" | "interface_declaration")
                if self.declaration(node, cancel)?.is_some() =>
            {
                "actionscript.type_contract"
            }
            (StructuralRole::Signature, "function_declaration" | "method_declaration")
                if self.declaration(node, cancel)?.is_some() =>
            {
                "actionscript.function_contract"
            }
            (StructuralRole::Signature, "import_statement") => "actionscript.import",
            (StructuralRole::Signature, "annotation") => "actionscript.annotation",
            (
                StructuralRole::Signature,
                "function_parameters"
                | "variable_declaration"
                | "constant_declaration"
                | "namespace_declaration",
            ) => "actionscript.unmodeled_binding",
            (
                StructuralRole::Signature,
                "expression_statement"
                | "return_statement"
                | "throw_statement"
                | "if_statement"
                | "switch_statement"
                | "for_statement"
                | "for_in_statement"
                | "for_each_in_statement"
                | "while_statement"
                | "do_statement"
                | "try_statement"
                | "with_statement",
            ) => "actionscript.body_semantics",
            (StructuralRole::Signature, _) => "actionscript.unmodeled_structure",
            (StructuralRole::Comment, "line_comment" | "block_comment") => "actionscript.comment",
            _ => return Ok(None),
        };
        let file = node == root;
        Ok(Some(QueryCandidate {
            start: if file { 0 } else { node.start_byte() },
            end: if file {
                self.source.len()
            } else {
                node.end_byte()
            },
            role,
            syntax,
            required: role != StructuralRole::Comment,
            native_depth: native_depth(node, cancel)?,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(source: &[u8]) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_actionscript::LANGUAGE.into())
            .unwrap();
        parser.parse(source, None).unwrap()
    }

    fn declaration<'tree>(root: Node<'tree>, kind: &str) -> Node<'tree> {
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            if node.kind() == kind {
                return node;
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        panic!("missing {kind}")
    }

    #[test]
    fn native_interface_method_keeps_exact_owner_and_requires_complete_input() {
        let source = include_bytes!(
            "../../../../third_party/tree-sitter-actionscript-0.1.0/tests/fixtures/actionscript/IHook.as"
        );
        let tree = parsed(source);
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let method = declaration(root, "method_declaration");
        let cancel = Cancellation::new();
        let mut complete = CaptureCache::new(source, 512, true);
        let candidate = complete
            .candidate(method, StructuralRole::Declaration, root, &cancel)
            .unwrap()
            .unwrap();
        assert_eq!(candidate.syntax, "actionscript.method");
        let name = method.child_by_field_name("name").unwrap();
        assert_eq!(name.byte_range(), 682..686);
        let mut partial = CaptureCache::new(source, 512, false);
        assert!(
            partial
                .candidate(method, StructuralRole::Declaration, root, &cancel)
                .unwrap()
                .is_none()
        );
        let invalid = partial
            .candidate(root, StructuralRole::Signature, root, &cancel)
            .unwrap()
            .unwrap();
        assert_eq!(invalid.syntax, "actionscript.invalid_file");
    }

    #[test]
    fn native_owner_work_is_bounded_and_cancellable() {
        let source = b"package api { public interface IHook { function hook():void; } }";
        let tree = parsed(source);
        let root = tree.root_node();
        let method = declaration(root, "method_declaration");
        let mut bounded = CaptureCache::new(source, 0, true);
        assert!(
            bounded
                .candidate(
                    method,
                    StructuralRole::Declaration,
                    root,
                    &Cancellation::new()
                )
                .unwrap()
                .is_none()
        );
        assert!(bounded.exhausted());
        let cancel = Cancellation::new();
        cancel.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        let mut cache = CaptureCache::new(source, 512, true);
        assert!(matches!(
            cache.candidate(method, StructuralRole::Declaration, root, &cancel),
            Err(AdapterError::Cancelled { .. })
        ));
    }

    #[test]
    fn permissive_native_class_shapes_do_not_prove_language_owned_declarations() {
        for source in [
            "class Written;",
            "class Written.other {}",
            "package api { class Outer { class Nested {} } }",
        ] {
            let tree = parsed(source.as_bytes());
            let root = tree.root_node();
            let node = if source.contains("Nested") {
                let outer = declaration(root, "class_declaration");
                declaration(CaptureCache::body(outer).unwrap(), "class_declaration")
            } else {
                declaration(root, "class_declaration")
            };
            let mut cache = CaptureCache::new(source.as_bytes(), 512, true);
            assert!(
                cache
                    .candidate(
                        node,
                        StructuralRole::Declaration,
                        root,
                        &Cancellation::new()
                    )
                    .unwrap()
                    .is_none(),
                "{source}"
            );
        }
    }
}
