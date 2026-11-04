//! Hack written declarations require complete native syntax and lexical owners.
//! Semicolon namespaces extend only through their reviewed sibling source frame.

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
        let Some(remaining) = self.remaining.checked_sub(1) else {
            self.exhausted = true;
            return Ok(false);
        };
        self.remaining = remaining;
        Ok(true)
    }

    fn name(
        &mut self,
        node: Node<'_>,
        namespace: bool,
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
        let valid_kind = if namespace {
            node.kind() == "qualified_identifier"
                && !text.starts_with('\\')
                && text.split('\\').all(|part| {
                    let mut bytes = part.bytes();
                    bytes
                        .next()
                        .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
                        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                })
        } else {
            matches!(
                node.kind(),
                "identifier" | "xhp_identifier" | "xhp_class_identifier"
            ) && !text.contains('\\')
        };
        Ok(valid_kind
            && !node.is_error()
            && !node.is_missing()
            && (namespace
                || rootlight_adapter_sdk::structural_captured_name_for_language("hack", text, 256)
                    .is_some_and(|name| name.as_ref() == text)))
    }

    fn named(&mut self, node: Node<'_>, cancel: &Cancellation) -> Result<bool, AdapterError> {
        let Some(name) = node.child_by_field_name("name") else {
            return Ok(false);
        };
        self.name(name, node.kind() == "namespace_declaration", cancel)
    }

    fn body(node: Node<'_>) -> Option<Node<'_>> {
        node.child_by_field_name("body").filter(|body| {
            if matches!(node.kind(), "class_declaration" | "interface_declaration") {
                body.kind() == "member_declarations"
            } else {
                body.kind() == "compound_statement"
            }
        })
    }

    fn modifier(
        &mut self,
        node: Node<'_>,
        kind: &str,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if !self.step(cancel)? {
                return Ok(false);
            }
            if child.kind() == kind {
                return Ok(true);
            }
            if node.child_by_field_name("body") == Some(child) {
                break;
            }
        }
        Ok(false)
    }

    fn namespace(&mut self, node: Node<'_>, cancel: &Cancellation) -> Result<bool, AdapterError> {
        if !node
            .parent()
            .is_some_and(|parent| parent.kind() == "script")
        {
            return Ok(false);
        }
        if node.child_by_field_name("name").is_some() && !self.named(node, cancel)? {
            return Ok(false);
        }
        Ok(Self::body(node).is_some()
            || (node.child_by_field_name("name").is_some()
                && self
                    .source
                    .get(node.byte_range())
                    .is_some_and(|raw| raw.ends_with(b";"))))
    }

    fn top_owner(&mut self, node: Node<'_>, cancel: &Cancellation) -> Result<bool, AdapterError> {
        let Some(parent) = node.parent() else {
            return Ok(false);
        };
        if parent.kind() == "script" {
            return Ok(parent.parent().is_none());
        }
        let Some(namespace) = parent
            .parent()
            .filter(|owner| owner.kind() == "namespace_declaration")
        else {
            return Ok(false);
        };
        Ok(Self::body(namespace) == Some(parent) && self.namespace(namespace, cancel)?)
    }

    fn declaration(
        &mut self,
        node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<Option<&'static str>, AdapterError> {
        if !self.step(cancel)? || !self.named(node, cancel)? {
            return Ok(None);
        }
        let syntax = match node.kind() {
            "namespace_declaration" if self.namespace(node, cancel)? => "hack.namespace",
            "class_declaration"
                if Self::body(node).is_some() && self.top_owner(node, cancel)? =>
            {
                "hack.class"
            }
            "interface_declaration"
                if Self::body(node).is_some() && self.top_owner(node, cancel)? =>
            {
                "hack.interface"
            }
            "function_declaration"
                if Self::body(node).is_some() && self.top_owner(node, cancel)? =>
            {
                "hack.function"
            }
            "method_declaration" => {
                let Some(body) = node
                    .parent()
                    .filter(|parent| parent.kind() == "member_declarations")
                else {
                    return Ok(None);
                };
                let Some(owner) = body.parent().filter(|owner| {
                    matches!(owner.kind(), "class_declaration" | "interface_declaration")
                }) else {
                    return Ok(None);
                };
                if Self::body(owner) != Some(body) || self.declaration(owner, cancel)?.is_none() {
                    return Ok(None);
                }
                let has_body = Self::body(node).is_some();
                let abstract_method = self.modifier(node, "abstract_modifier", cancel)?;
                if owner.kind() == "interface_declaration" {
                    if has_body {
                        return Ok(None);
                    }
                } else if (!has_body
                    && !(abstract_method && self.modifier(owner, "abstract_modifier", cancel)?))
                    || (has_body && abstract_method)
                {
                    return Ok(None);
                }
                let Some(name) = node.child_by_field_name("name") else {
                    return Ok(None);
                };
                if self.source.get(name.byte_range()) == Some(b"__construct") {
                    if owner.kind() != "class_declaration"
                        || !has_body
                        || node.child_by_field_name("return_type").is_some()
                        || self.modifier(node, "static_modifier", cancel)?
                    {
                        return Ok(None);
                    }
                    "hack.constructor"
                } else {
                    "hack.method"
                }
            }
            _ => return Ok(None),
        };
        Ok(Some(syntax))
    }

    fn namespace_end(
        &mut self,
        node: Node<'_>,
        cancel: &Cancellation,
    ) -> Result<usize, AdapterError> {
        if Self::body(node).is_some() {
            return Ok(node.end_byte());
        }
        let Some(root) = node.parent() else {
            return Ok(node.end_byte());
        };
        let mut cursor = root.walk();
        for sibling in root.named_children(&mut cursor) {
            if !self.step(cancel)? {
                return Ok(node.end_byte());
            }
            if sibling.start_byte() > node.start_byte() && sibling.kind() == "namespace_declaration"
            {
                return Ok(sibling.start_byte());
            }
        }
        Ok(root.end_byte())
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
            && root.kind() == "script"
            && root.parent().is_none()
            && (root.start_byte() == 0
                || (root.start_byte() == 3 && self.source.starts_with(b"\xef\xbb\xbf")))
            && root.end_byte() == self.source.len()
            && !root.has_error()
            && !root.is_error()
            && !root.is_missing();
        let syntax = match (role, node.kind()) {
            (StructuralRole::Root, "script") => "hack.file",
            (StructuralRole::Signature, "script") if !valid => "hack.invalid_file",
            (StructuralRole::Module, "script") if valid => "hack.file",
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
                {
                    return Ok(None);
                }
                if owner.kind() == "namespace_declaration" {
                    "hack.namespace_name"
                } else {
                    "hack.name"
                }
            }
            (StructuralRole::Signature, "script") => return Ok(None),
            (StructuralRole::Signature, "namespace_declaration")
                if self.namespace(node, cancel)? =>
            {
                "hack.namespace_contract"
            }
            (StructuralRole::Signature, "class_declaration" | "interface_declaration")
                if self.declaration(node, cancel)?.is_some() =>
            {
                "hack.type_contract"
            }
            (StructuralRole::Signature, "function_declaration" | "method_declaration")
                if self.declaration(node, cancel)?.is_some() =>
            {
                "hack.function_contract"
            }
            (
                StructuralRole::Signature,
                "parameters"
                | "type_parameters"
                | "property_declaration"
                | "const_declaration"
                | "type_const_declaration"
                | "context_const_declaration"
                | "xhp_attribute_declaration",
            ) => "hack.unmodeled_binding",
            (StructuralRole::Signature, "use_statement" | "trait_use_clause") => "hack.import",
            (StructuralRole::Signature, "attribute_modifier") => "hack.attribute",
            (
                StructuralRole::Signature,
                "expression_statement"
                | "return_statement"
                | "throw_statement"
                | "if_statement"
                | "switch_statement"
                | "for_statement"
                | "foreach_statement"
                | "while_statement"
                | "do_statement"
                | "try_statement"
                | "using_statement"
                | "concurrent_statement",
            ) => "hack.body_semantics",
            (StructuralRole::Signature, _) => "hack.unmodeled_structure",
            (StructuralRole::Comment, "comment" | "xhp_comment") => "hack.comment",
            _ => return Ok(None),
        };
        let file = node == root;
        let end = if file {
            self.source.len()
        } else if node.kind() == "namespace_declaration"
            && matches!(role, StructuralRole::Scope | StructuralRole::Declaration)
        {
            self.namespace_end(node, cancel)?
        } else {
            node.end_byte()
        };
        Ok(Some(QueryCandidate {
            start: if file { 0 } else { node.start_byte() },
            end,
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
            .set_language(&tree_sitter_hack::LANGUAGE.into())
            .unwrap();
        parser.parse(source, None).unwrap()
    }

    fn nodes<'tree>(root: Node<'tree>, kind: &str) -> Vec<Node<'tree>> {
        let mut pending = vec![root];
        let mut found = Vec::new();
        while let Some(node) = pending.pop() {
            if node.kind() == kind {
                found.push(node);
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        found.sort_by_key(Node::start_byte);
        found
    }

    #[test]
    fn original_xhp_class_and_method_require_their_exact_native_owners() {
        let source = include_bytes!(
            "../../../../third_party/tree-sitter-hack-0.0.4/tests/fixtures/hack/Node.hack"
        );
        let tree = parsed(source);
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let method = nodes(root, "method_declaration")
            .into_iter()
            .find(|node| node.child_by_field_name("name").unwrap().byte_range() == (3250..3261))
            .unwrap();
        let mut cache = CaptureCache::new(source, 2048, true);
        let candidate = cache
            .candidate(
                method,
                StructuralRole::Declaration,
                root,
                &Cancellation::new(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(candidate.syntax, "hack.method");
        let mut partial = CaptureCache::new(source, 2048, false);
        assert!(
            partial
                .candidate(
                    method,
                    StructuralRole::Declaration,
                    root,
                    &Cancellation::new()
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(
            partial
                .candidate(root, StructuralRole::Signature, root, &Cancellation::new())
                .unwrap()
                .unwrap()
                .syntax,
            "hack.invalid_file"
        );
    }

    #[test]
    fn class_bodyless_methods_and_nested_declarations_do_not_gain_written_authority() {
        for source in [
            "class Written { public function missing(): void; }",
            "function outer(): void { class Nested {} }",
            "foreach (vec[1] as $value) { function nested(): void {} }",
        ] {
            let tree = parsed(source.as_bytes());
            let root = tree.root_node();
            let kind = if source.contains("missing") {
                "method_declaration"
            } else if source.contains("Nested") {
                "class_declaration"
            } else {
                "function_declaration"
            };
            let mut cache = CaptureCache::new(source.as_bytes(), 512, true);
            for node in nodes(root, kind) {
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

    #[test]
    fn semicolon_namespace_scopes_stop_before_the_next_namespace() {
        let source = b"namespace First; class One {} namespace Second; class Two {}";
        let tree = parsed(source);
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let namespaces = nodes(root, "namespace_declaration");
        assert_eq!(namespaces.len(), 2);
        let mut cache = CaptureCache::new(source, 512, true);
        let first = cache
            .candidate(
                namespaces[0],
                StructuralRole::Scope,
                root,
                &Cancellation::new(),
            )
            .unwrap()
            .unwrap();
        let second = cache
            .candidate(
                namespaces[1],
                StructuralRole::Scope,
                root,
                &Cancellation::new(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(first.end, namespaces[1].start_byte());
        assert_eq!(second.end, source.len());
    }

    #[test]
    fn qualified_namespace_components_and_uppercase_declarations_keep_native_name_context() {
        let source = b"namespace UPPER\\class; class OWNER { public function READ(): void {} }";
        let tree = parsed(source);
        let root = tree.root_node();
        assert!(!root.has_error(), "{}", root.to_sexp());
        let mut cache = CaptureCache::new(source, 512, true);
        for (kind, expected) in [
            ("namespace_declaration", "hack.namespace"),
            ("class_declaration", "hack.class"),
            ("method_declaration", "hack.method"),
        ] {
            let node = nodes(root, kind)[0];
            assert_eq!(
                cache
                    .candidate(
                        node,
                        StructuralRole::Declaration,
                        root,
                        &Cancellation::new()
                    )
                    .unwrap()
                    .unwrap()
                    .syntax,
                expected
            );
        }
        for source in [
            "class class {}",
            "class Written { public function function(): void {} }",
        ] {
            let tree = parsed(source.as_bytes());
            let root = tree.root_node();
            let kind = if source.starts_with("class class") {
                "class_declaration"
            } else {
                "method_declaration"
            };
            let mut cache = CaptureCache::new(source.as_bytes(), 512, true);
            for node in nodes(root, kind) {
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

    #[test]
    fn native_owner_work_is_bounded_and_cancellable() {
        let source = b"class Written { public function run(): void {} }";
        let tree = parsed(source);
        let root = tree.root_node();
        let node = nodes(root, "class_declaration")[0];
        let mut bounded = CaptureCache::new(source, 0, true);
        assert!(
            bounded
                .candidate(
                    node,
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
            cache.candidate(node, StructuralRole::Declaration, root, &cancel),
            Err(AdapterError::Cancelled { .. })
        ));
    }
}
