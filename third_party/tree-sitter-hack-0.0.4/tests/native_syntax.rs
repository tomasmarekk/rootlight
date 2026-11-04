//! Independent Hack source controls exercise the retained parser and scanner.
//! These syntax checks do not establish import, type, value or call semantics.

use tree_sitter::{InputEdit, Node, Parser, Point, Tree};

const ORIGINAL: &[u8] = include_bytes!("fixtures/hack/Node.hack");

fn parsed(source: &[u8]) -> Tree {
    let mut parser = Parser::new();
    let language: tree_sitter::Language = tree_sitter_hack::LANGUAGE.into();
    assert_eq!(language.abi_version(), 13);
    parser.set_language(&language).unwrap();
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
fn original_xhp_class_and_method_preserve_physical_crlf_names_and_native_owners() {
    let tree = parsed(ORIGINAL);
    let root = tree.root_node();
    assert_eq!(root.kind(), "script");
    assert!(!root.has_error(), "{}", root.to_sexp());
    let class = nodes(root, "class_declaration")
        .into_iter()
        .find(|node| {
            node.child_by_field_name("name")
                .is_some_and(|name| name.byte_range() == (595..599))
        })
        .unwrap();
    assert_eq!(
        &ORIGINAL[class.child_by_field_name("name").unwrap().byte_range()],
        b"node"
    );
    let method = nodes(class, "method_declaration")
        .into_iter()
        .find(|node| {
            node.child_by_field_name("name")
                .is_some_and(|name| name.byte_range() == (3250..3261))
        })
        .unwrap();
    assert_eq!(
        method.parent().unwrap(),
        class.child_by_field_name("body").unwrap()
    );
    let parameter = nodes(method, "parameter")
        .into_iter()
        .find(|node| {
            node.child_by_field_name("name")
                .is_some_and(|name| name.byte_range() == (3268..3274))
        })
        .unwrap();
    assert_eq!(
        &ORIGINAL[parameter.child_by_field_name("name").unwrap().byte_range()],
        b"$child"
    );
}

#[test]
fn fresh_written_declarations_and_foreach_bodies_have_distinct_native_owners() {
    let source = br"namespace Written;
interface Contract { public function read(int $value): void; }
abstract class Owner implements Contract {
  abstract public function read(int $value): void;
  public function __construct() {}
  public function run(): void {
    foreach (vec[1, 2] as $value) { $this->run(); }
  }
}
function utility(): void {}
";
    let tree = parsed(source);
    let root = tree.root_node();
    assert!(!root.has_error(), "{}", root.to_sexp());
    assert_eq!(nodes(root, "class_declaration").len(), 1);
    assert_eq!(nodes(root, "interface_declaration").len(), 1);
    assert_eq!(nodes(root, "function_declaration").len(), 1);
    assert_eq!(nodes(root, "method_declaration").len(), 4);
    let foreach = nodes(root, "foreach_statement").into_iter().next().unwrap();
    assert!(nodes(foreach, "method_declaration").is_empty());
}

#[test]
fn declaration_text_in_comments_and_strings_is_not_a_native_declaration() {
    let source = br#"// class Counterfeit { function pretend(): void {} }
function written(): string {
  return 'class Hidden { public function imaginary(): void {} }';
}
"#;
    let tree = parsed(source);
    let root = tree.root_node();
    assert!(!root.has_error(), "{}", root.to_sexp());
    assert!(nodes(root, "class_declaration").is_empty());
    assert!(nodes(root, "method_declaration").is_empty());
    assert_eq!(nodes(root, "function_declaration").len(), 1);
}

#[test]
fn paired_external_scanner_keeps_heredoc_and_nowdoc_as_string_syntax() {
    let source = b"function text(): string {\n  $a = <<<BODY\nhello $name\nBODY;\n  return <<<'END'\nclass Hidden {}\nEND;\n}\n";
    let tree = parsed(source);
    assert!(
        !tree.root_node().has_error(),
        "{}",
        tree.root_node().to_sexp()
    );
    assert!(nodes(tree.root_node(), "class_declaration").is_empty());
}

#[test]
fn original_method_rename_and_restoration_match_clean_reparse() {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_hack::LANGUAGE.into())
        .unwrap();
    let mut previous = parser.parse(ORIGINAL, None).unwrap();
    let mut source = ORIGINAL.to_vec();
    for replacement in [b"appendNodes".as_slice(), b"appendChild".as_slice()] {
        previous.edit(&InputEdit {
            start_byte: 3250,
            old_end_byte: 3261,
            new_end_byte: 3261,
            start_position: Point::new(102, 24),
            old_end_position: Point::new(102, 35),
            new_end_position: Point::new(102, 35),
        });
        source.splice(3250..3261, replacement.iter().copied());
        let incremental = parser.parse(&source, Some(&previous)).unwrap();
        let clean = parsed(&source);
        assert!(!incremental.root_node().has_error());
        assert_eq!(
            incremental.root_node().to_sexp(),
            clean.root_node().to_sexp()
        );
        previous = incremental;
    }
    assert_eq!(source, ORIGINAL);
}
