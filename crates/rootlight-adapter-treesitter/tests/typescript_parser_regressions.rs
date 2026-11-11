//! Raw native syntax regressions for two unchanged original Vue source files.
//! These controls require regenerated grammar artifacts and establish no IR bindings.

use std::ops::ControlFlow;

use tree_sitter::{InputEdit, Language, Node, ParseOptions, Parser, Point, Tree};

fn languages() -> [Language; 2] {
    [
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        tree_sitter_typescript::LANGUAGE_TSX.into(),
    ]
}

fn parser(language: &Language) -> Parser {
    let mut parser = Parser::new();
    parser.set_language(language).unwrap();
    parser
}

fn clean(tree: &Tree, source: &[u8]) {
    let root = tree.root_node();
    assert_eq!(root.kind(), "program");
    assert_eq!((root.start_byte(), root.end_byte()), (0, source.len()));
    assert!(!root.has_error(), "{}", root.to_sexp());
}

fn nodes(tree: &Tree, mut visit: impl FnMut(Node<'_>)) {
    let mut stack = vec![tree.root_node()];
    let mut count = 0_usize;
    while let Some(node) = stack.pop() {
        count += 1;
        assert!(count <= 100_000);
        visit(node);
        stack.extend(
            (0..node.child_count())
                .rev()
                .map(|i| node.child(u32::try_from(i).unwrap()).unwrap()),
        );
    }
}

fn properties(tree: &Tree, source: &[u8]) -> Vec<(String, usize, usize)> {
    let mut result = Vec::new();
    nodes(tree, |node| {
        if node.kind() == "property_signature" {
            let name = node.child_by_field_name("name").unwrap();
            result.push((
                name.utf8_text(source).unwrap().to_owned(),
                name.start_byte(),
                name.end_byte(),
            ));
        }
    });
    result
}

#[test]
fn original_vue_typescript_sources_have_complete_clean_native_trees() {
    for source in [
        include_bytes!("fixtures/vue_typescript_parser/options.ts").as_slice(),
        include_bytes!("fixtures/vue_typescript_parser/jsx.d.ts").as_slice(),
    ] {
        for language in languages() {
            let tree = parser(&language).parse(source, None).unwrap();
            clean(&tree, source);
        }
    }
}

#[test]
fn asi_distinguishes_in_prefixed_property_names_and_real_binary_operators() {
    for language in languages() {
        for name in [
            "in",
            "instanceof",
            "in2",
            "in_",
            "in$",
            "instanceof2",
            "instanceof_",
            "instanceof$",
        ] {
            let source = format!("interface View {{\n  before: number\n  {name}?: string\n}}\n");
            let tree = parser(&language).parse(source.as_bytes(), None).unwrap();
            clean(&tree, source.as_bytes());
            assert_eq!(
                properties(&tree, source.as_bytes())
                    .into_iter()
                    .map(|(name, _, _)| name)
                    .collect::<Vec<_>>(),
                ["before", name],
            );
        }
        let source =
            b"const first = item\nin collection;\nconst second = item\ninstanceof ClassName;\n";
        let tree = parser(&language).parse(source, None).unwrap();
        clean(&tree, source);
        let mut operators = Vec::new();
        nodes(&tree, |node| {
            if node.kind() == "binary_expression" {
                let operator = node.child_by_field_name("operator").unwrap();
                operators.push(operator.utf8_text(source).unwrap().to_owned());
            }
        });
        assert_eq!(operators, ["in", "instanceof"]);
        for (source, expected_kind) in [
            (
                "type Mapping<T> = { [K\nin T]: T[K] };\n",
                "mapped_type_clause",
            ),
            (
                "const result = condition\n? first : second;\n",
                "ternary_expression",
            ),
            ("const result = callable\n(argument);\n", "call_expression"),
            ("const result = values\n[index];\n", "subscript_expression"),
            ("for (const key\nin collection) {}\n", "for_in_statement"),
        ] {
            let tree = parser(&language).parse(source, None).unwrap();
            clean(&tree, source.as_bytes());
            let mut joined = 0;
            nodes(&tree, |node| {
                if node.kind() == expected_kind
                    && node.utf8_text(source.as_bytes()).unwrap().contains('\n')
                {
                    joined += 1;
                }
            });
            assert_eq!(joined, 1, "{source}: {expected_kind}");
        }
    }
}

#[test]
fn abstract_property_name_does_not_replace_abstract_class_or_method_syntax() {
    let source = b"type Options = { abstract?: any; readonly abstract?: boolean };\nabstract class Base { abstract method(): void; }\n";
    for language in languages() {
        let tree = parser(&language).parse(source, None).unwrap();
        clean(&tree, source);
        let names = properties(&tree, source);
        assert_eq!(names.len(), 2);
        assert!(names.iter().all(|(name, _, _)| name == "abstract"));
        let mut class = 0;
        let mut method = 0;
        nodes(&tree, |node| match node.kind() {
            "abstract_class_declaration" => class += 1,
            "abstract_method_signature" => method += 1,
            _ => {}
        });
        assert_eq!((class, method), (1, 1));
    }
}

#[test]
fn malformed_property_and_binary_operator_inputs_retain_native_errors() {
    for source in [
        "type Broken = { abstract?: };\n",
        "interface Broken { before: number\nin2?: }\n",
        "const value = item\nin;\n",
    ] {
        for language in languages() {
            let tree = parser(&language).parse(source, None).unwrap();
            assert!(tree.root_node().has_error(), "{source}");
        }
    }
}

fn point(source: &[u8], offset: usize) -> Point {
    let prefix = &source[..offset];
    Point::new(
        prefix.iter().filter(|&&byte| byte == b'\n').count(),
        prefix
            .iter()
            .rposition(|&byte| byte == b'\n')
            .map_or(offset, |i| offset - i - 1),
    )
}

#[test]
fn incremental_asi_property_edits_match_fresh_physical_cst_ranges() {
    let before = b"interface View {\r\n  before?: number\r\n  in2?: string\r\n}\r\n";
    let after = b"interface View {\r\n  before?: number\r\n  instanceof_?: string\r\n}\r\n";
    let start = before.windows(3).position(|bytes| bytes == b"in2").unwrap();
    for language in languages() {
        let mut parser = parser(&language);
        let mut old = parser.parse(before, None).unwrap();
        clean(&old, before);
        old.edit(&InputEdit {
            start_byte: start,
            old_end_byte: start + 3,
            new_end_byte: start + "instanceof_".len(),
            start_position: point(before, start),
            old_end_position: point(before, start + 3),
            new_end_position: point(after, start + "instanceof_".len()),
        });
        let updated = parser.parse(after, Some(&old)).unwrap();
        let fresh = parser.parse(after, None).unwrap();
        clean(&updated, after);
        clean(&fresh, after);
        assert_eq!(updated.root_node().to_sexp(), fresh.root_node().to_sexp());
        assert_eq!(properties(&updated, after), properties(&fresh, after));
    }
}

#[test]
fn interrupted_native_parse_does_not_contaminate_next_clean_tree() {
    let source = "interface View { in2?: number; abstract?: string }\n".repeat(10_000);
    for language in languages() {
        let mut parser = parser(&language);
        let mut callbacks = 0;
        let mut stop = |_state: &tree_sitter::ParseState| {
            callbacks += 1;
            ControlFlow::Break(())
        };
        let tree = parser.parse_with_options(
            &mut |offset, _| &source.as_bytes()[offset..],
            None,
            Some(ParseOptions::new().progress_callback(&mut stop)),
        );
        assert!(tree.is_none());
        assert!(callbacks > 0);
        parser.reset();
        let next = b"interface View { abstract?: number; in2?: string }\n";
        clean(&parser.parse(next, None).unwrap(), next);
    }
}
