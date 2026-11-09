//! Retain written TypeSpec owners and exact names from the native CST.
//! File-scoped namespaces require a source interval beyond their semicolon node.

use super::{QueryCandidate, StructuralRole, native_depth, query_failure};
use rootlight_adapter_sdk::AdapterError;
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

fn bare_path(node: Node<'_>, source: &[u8]) -> bool {
    let Some(text) = source.get(node.byte_range()) else {
        return false;
    };
    !text.is_empty()
        && text.split(|byte| *byte == b'.').all(|part| {
            part.first()
                .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
                && part
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
        })
}

fn supported(node: Node<'_>, source: &[u8]) -> bool {
    if node.has_error()
        || node.is_missing()
        || node.is_error()
        || !node
            .child_by_field_name("name")
            .is_some_and(|name| bare_path(name, source))
    {
        return false;
    }
    match node.kind() {
        "namespace_statement"
        | "model_statement"
        | "interface_statement"
        | "operation_statement" => node
            .parent()
            .is_some_and(|parent| matches!(parent.kind(), "source_file" | "namespace_body")),
        "interface_member" => node
            .parent()
            .is_some_and(|parent| parent.kind() == "interface_body"),
        "model_property" => node.parent().is_some_and(|parent| {
            parent.kind() == "model_body"
                && parent.parent().is_some_and(|body| {
                    body.kind() == "model_expression"
                        && body
                            .parent()
                            .is_some_and(|owner| owner.kind() == "model_statement")
                })
        }),
        _ => false,
    }
}

fn admitted(
    mut node: Node<'_>,
    source: &[u8],
    cancel: &Cancellation,
) -> Result<bool, AdapterError> {
    loop {
        cancel.check()?;
        if matches!(
            node.kind(),
            "namespace_statement"
                | "model_statement"
                | "interface_statement"
                | "operation_statement"
                | "interface_member"
                | "model_property"
        ) && !supported(node, source)
        {
            return Ok(false);
        }
        if node.is_error() || node.is_missing() {
            return Ok(false);
        }
        let Some(parent) = node
            .parent()
            .filter(|parent| parent.kind() != "source_file")
        else {
            return Ok(true);
        };
        node = parent;
    }
}

fn has_body(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .any(|child| child.kind() == "namespace_body")
}

/// Namespace proof belongs to one current native tree and complete source view.
pub(super) struct Context {
    file_namespace: Option<(usize, usize)>,
    admitted: bool,
}

impl Context {
    pub(super) fn new(
        root: Node<'_>,
        source: &[u8],
        cancel: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let mut result = Self {
            file_namespace: None,
            admitted: root.kind() == "source_file",
        };
        let mut preceding_declaration = false;
        let mut remaining = super::HARD_MAX_QUERY_CAPTURES;
        let mut cursor = root.walk();
        loop {
            cancel.check()?;
            let Some(next) = remaining.checked_sub(1) else {
                result.admitted = false;
                return Ok(result);
            };
            remaining = next;
            let node = cursor.node();
            let at_file = node.parent() == Some(root);
            if node.kind() == "namespace_statement" && !has_body(node) {
                // A file has one blockless namespace after its imports/using directives.
                // Native ancestry alone does not own the declarations after its semicolon.
                // https://typespec.io/docs/language-basics/namespaces/#file-level-namespaces
                if !at_file
                    || preceding_declaration
                    || result.file_namespace.is_some()
                    || !supported(node, source)
                    || root.has_error()
                    || !(root.start_byte() == 0
                        || (root.start_byte() == 3 && source.starts_with(b"\xef\xbb\xbf")))
                    || root.end_byte() != source.len()
                {
                    result.admitted = false;
                }
                result.file_namespace = Some((node.start_byte(), root.end_byte()));
            } else if at_file
                && !matches!(
                    node.kind(),
                    "import_statement"
                        | "using_statement"
                        | "single_line_comment"
                        | "multi_line_comment"
                )
            {
                preceding_declaration = true;
            }
            if cursor.goto_first_child() {
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    return Ok(result);
                }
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
        let owner = if role == StructuralRole::Definition {
            node.parent()
        } else {
            Some(node)
        };
        if matches!(
            role,
            StructuralRole::Declaration | StructuralRole::Definition
        ) {
            let Some(owner) = owner.filter(|owner| self.admitted && supported(*owner, source))
            else {
                return Ok(None);
            };
            if !admitted(owner, source, cancel)? {
                return Ok(None);
            }
        }
        if role == StructuralRole::Expression && node.kind() == "source_file" && self.admitted {
            return Ok(None);
        }
        let syntax = match role {
            StructuralRole::Root | StructuralRole::Module => "typespec.file",
            StructuralRole::Declaration => match node.kind() {
                "namespace_statement" => "typespec.namespace",
                "model_statement" => "typespec.model",
                "model_property" => "typespec.property",
                "interface_statement" => "typespec.interface",
                "operation_statement" => "typespec.operation",
                "interface_member" => "typespec.method",
                _ => return Err(query_failure("query-typespec-declaration")),
            },
            StructuralRole::Definition => "typespec.name",
            StructuralRole::Expression if node.kind() == "source_file" => {
                "typespec.namespace_context_unavailable"
            }
            StructuralRole::Expression => "typespec.context_unavailable",
            StructuralRole::Comment => "typespec.comment",
            _ => return Err(query_failure("query-typespec-role")),
        };
        Ok(Some(QueryCandidate {
            start: node.start_byte(),
            end: if role == StructuralRole::Declaration
                && self.file_namespace.is_some_and(|(start, _)| {
                    start == node.start_byte()
                        && node.kind() == "namespace_statement"
                        && !has_body(node)
                }) {
                self.file_namespace.map_or(node.end_byte(), |(_, end)| end)
            } else {
                node.end_byte()
            },
            role,
            syntax,
            required: role.belongs_to_identity_closure(),
            native_depth: native_depth(node, cancel)?,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GrammarFamily, query_pack::QueryPack};

    const SOURCE: &[u8] =
        b"namespace Sample.Models;\r\nmodel First { value: string; }\r\nop read(): First;\r\n";

    fn parser() -> tree_sitter::Parser {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_typespec::LANGUAGE.into())
            .unwrap();
        parser
    }

    #[test]
    fn typespec_initial_bom_preserves_complete_namespace_and_written_names() {
        let pack = QueryPack::compile(
            GrammarFamily::TypeSpec,
            include_str!("../../queries/typespec.scm"),
        )
        .unwrap();
        for prefix in [b"".as_slice(), b"\xef\xbb\xbf".as_slice()] {
            let source = [prefix, SOURCE].concat();
            let tree = parser().parse(&source, None).unwrap();
            let root = tree.root_node();
            assert_eq!(root.kind(), "source_file");
            assert_eq!(root.byte_range(), prefix.len()..source.len());
            assert!(!root.has_error(), "{}", root.to_sexp());
            let facts = pack
                .extract_identity(
                    GrammarFamily::TypeSpec,
                    &tree,
                    &source,
                    4096,
                    &Cancellation::new(),
                )
                .unwrap();
            for role in [StructuralRole::Root, StructuralRole::Module] {
                let files: Vec<_> = facts
                    .iter()
                    .filter(|fact| fact.role == role && fact.syntax == "typespec.file")
                    .collect();
                assert_eq!(files.len(), 1);
                let file = files[0];
                assert_eq!((file.start, file.end), (0, source.len()));
                assert!(file.required);
                let physical = &source[file.start..file.end];
                assert_eq!(physical, source);
                assert_eq!(
                    rootlight_ids::content_hash(physical),
                    rootlight_ids::content_hash(&source)
                );
            }
            let definitions: Vec<_> = facts
                .iter()
                .filter(|fact| fact.role == StructuralRole::Definition)
                .collect();
            assert_eq!(definitions.len(), 4);
            for (start, end, written) in [
                (10, 23, b"Sample.Models".as_slice()),
                (32, 37, b"First".as_slice()),
                (40, 45, b"value".as_slice()),
                (61, 65, b"read".as_slice()),
            ] {
                let matches: Vec<_> = definitions
                    .iter()
                    .filter(|fact| {
                        fact.start == prefix.len() + start && fact.end == prefix.len() + end
                    })
                    .collect();
                assert_eq!(matches.len(), 1);
                let definition = matches[0];
                assert_eq!(definition.syntax, "typespec.name");
                assert!(definition.required);
                assert_eq!(&source[definition.start..definition.end], written);
            }
            let namespace = facts
                .iter()
                .find(|fact| {
                    fact.role == StructuralRole::Declaration && fact.syntax == "typespec.namespace"
                })
                .unwrap();
            assert_eq!(
                (namespace.start, namespace.end),
                (prefix.len(), source.len())
            );
            assert!(
                !facts
                    .iter()
                    .any(|fact| fact.syntax == "typespec.namespace_context_unavailable")
            );
            if !prefix.is_empty() {
                assert_ne!(
                    rootlight_ids::content_hash(&source),
                    rootlight_ids::content_hash(SOURCE)
                );
            }
        }
    }

    fn assert_namespace_refused(root: Node<'_>, source: &[u8]) {
        let cancel = Cancellation::new();
        let context = Context::new(root, source, &cancel).unwrap();
        assert!(!context.admitted);
        let mut cursor = root.walk();
        for declaration in root.named_children(&mut cursor) {
            let name = declaration.child_by_field_name("name").unwrap();
            assert!(
                context
                    .candidate(declaration, StructuralRole::Declaration, source, &cancel)
                    .unwrap()
                    .is_none()
            );
            assert!(
                context
                    .candidate(name, StructuralRole::Definition, source, &cancel)
                    .unwrap()
                    .is_none()
            );
        }
        let gap = context
            .candidate(root, StructuralRole::Expression, source, &cancel)
            .unwrap()
            .unwrap();
        assert_eq!(gap.syntax, "typespec.namespace_context_unavailable");
    }

    #[test]
    fn typespec_bom_admission_refuses_cropped_sources_and_foreign_prefixes() {
        let source = [b"\xef\xbb\xbf".as_slice(), SOURCE].concat();
        let tree = parser().parse(&source, None).unwrap();
        assert_eq!(tree.root_node().start_byte(), 3);
        assert_namespace_refused(tree.root_node(), &source[3..]);
        assert_namespace_refused(tree.root_node(), &source[..source.len() - 1]);
        for prefix in [b"xxx".as_slice(), b"\xef\xbb\xbfxxx".as_slice()] {
            let source = [prefix, SOURCE].concat();
            let mut parser = parser();
            parser
                .set_included_ranges(&[tree_sitter::Range {
                    start_byte: prefix.len(),
                    end_byte: source.len(),
                    start_point: tree_sitter::Point::new(0, prefix.len()),
                    end_point: tree_sitter::Point::new(3, 0),
                }])
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            let root = tree.root_node();
            assert!(!root.has_error(), "{}", root.to_sexp());
            assert_eq!(root.kind(), "source_file");
            assert_eq!(root.byte_range(), prefix.len()..source.len());
            assert_namespace_refused(root, &source);
        }
    }
}
