//! Native Svelte markup names are written roles, never component targets.
//! Recovered hosts cannot donate declarations; raw bodies remain required context.

use rootlight_adapter_sdk::AdapterError;
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::{QueryCandidate, StructuralRole, native_depth};

pub(super) fn candidate(
    node: Node<'_>,
    role: StructuralRole,
    root: Node<'_>,
    source: &[u8],
    complete_file_input: bool,
    cancellation: &Cancellation,
) -> Result<Option<QueryCandidate>, AdapterError> {
    cancellation.check()?;
    let mut start = node.start_byte();
    let mut end = node.end_byte();
    let clean = !root.has_error() && !root.is_missing();
    let syntax = match (role, node.kind()) {
        (StructuralRole::Root | StructuralRole::Module, "document") => "svelte.file",
        (StructuralRole::Signature, "document") => {
            if clean {
                "svelte.host_context"
            } else {
                "svelte.invalid_host"
            }
        }
        (StructuralRole::Declaration, "element" | "script_element" | "style_element")
            if clean && !node.has_error() =>
        {
            "svelte.element"
        }
        (StructuralRole::Declaration, "attribute") if clean && static_attribute(node, source) => {
            "svelte.attribute"
        }
        (StructuralRole::Definition, "tag_name") if clean => "svelte.tag_name",
        (StructuralRole::Definition, "attribute_name")
            if clean
                && node
                    .parent()
                    .is_some_and(|parent| static_attribute(parent, source)) =>
        {
            "svelte.attribute_name"
        }
        (StructuralRole::Signature, "raw_text") => "svelte.embedded_text",
        (StructuralRole::Signature, "svelte_raw_text" | "expression") => {
            "svelte.template_expression"
        }
        (StructuralRole::Signature, "erroneous_end_tag") => "svelte.unmatched_end_tag",
        (StructuralRole::StringLiteral, "attribute_value" | "text" | "entity") => "svelte.text",
        (StructuralRole::Comment | StructuralRole::Documentation, "comment") => "svelte.comment",
        _ => return Ok(None),
    };
    if node.id() == root.id()
        && complete_file_input
        && root.end_byte() == source.len()
        && (root.start_byte() == 0
            || (root.start_byte() == 3 && source.starts_with(b"\xef\xbb\xbf")))
    {
        start = 0;
        end = source.len();
    }
    Ok(Some(QueryCandidate {
        start,
        end,
        role,
        syntax,
        required: !matches!(
            role,
            StructuralRole::StringLiteral | StructuralRole::Comment | StructuralRole::Documentation
        ),
        native_depth: native_depth(node, cancellation)?,
    }))
}

fn static_attribute(node: Node<'_>, source: &[u8]) -> bool {
    node.kind() == "attribute"
        && !node.has_error()
        && node.named_child(0).is_some_and(|name| {
            name.kind() == "attribute_name"
                && name.named_child_count() == 0
                && source.get(name.byte_range()).is_some_and(|text| {
                    !text.is_empty()
                        && text
                            .iter()
                            .all(|c| c.is_ascii_alphanumeric() || b"_-:.|".contains(c))
                })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GrammarFamily, registry::language_for};

    fn tree(source: &[u8]) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::Svelte))
            .unwrap();
        parser.parse(source, None).unwrap()
    }

    #[test]
    fn shorthand_and_spread_attributes_do_not_become_literal_markup_names() {
        let source = b"<Panel {title} {...props} on:click={handle} />";
        let tree = tree(source);
        assert!(!tree.root_node().has_error());
        let mut cursor = tree.walk();
        let mut accepted = Vec::new();
        loop {
            let node = cursor.node();
            if node.kind() == "attribute_name"
                && candidate(
                    node,
                    StructuralRole::Definition,
                    tree.root_node(),
                    source,
                    true,
                    &Cancellation::new(),
                )
                .unwrap()
                .is_some()
            {
                accepted.push(&source[node.byte_range()]);
            }
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    assert_eq!(accepted, vec![b"on:click".as_slice()]);
                    return;
                }
            }
        }
    }

    #[test]
    fn recovered_host_retains_context_without_markup_binding_authority() {
        let source = b"<div class=>";
        let tree = tree(source);
        assert!(
            tree.root_node().has_error(),
            "negative must exercise native recovery"
        );
        let root = tree.root_node();
        let context = candidate(
            root,
            StructuralRole::Signature,
            root,
            source,
            true,
            &Cancellation::new(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(context.syntax, "svelte.invalid_host");
        let mut cursor = root.walk();
        loop {
            let node = cursor.node();
            for role in [StructuralRole::Declaration, StructuralRole::Definition] {
                assert!(
                    candidate(node, role, root, source, true, &Cancellation::new())
                        .unwrap()
                        .is_none()
                );
            }
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return;
                }
            }
        }
    }
}
