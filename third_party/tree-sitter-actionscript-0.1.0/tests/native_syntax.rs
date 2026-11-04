//! Native ActionScript syntax controls retain original physical source spans.
//! These tests exercise the parser factory without claiming product indexing.

use tree_sitter::{InputEdit, Node, Parser, Point, Tree};

const ORIGINAL: &[u8] = include_bytes!("fixtures/actionscript/IHook.as");

fn parser() -> Parser {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_actionscript::LANGUAGE.into())
        .unwrap();
    parser
}

fn parse(source: &[u8]) -> Tree {
    parser().parse(source, None).unwrap()
}

fn nodes<'tree>(root: Node<'tree>, kind: &str) -> Vec<Node<'tree>> {
    let mut output = Vec::new();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if node.kind() == kind {
            output.push(node);
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    output.sort_by_key(Node::start_byte);
    output
}

fn point(source: &[u8], offset: usize) -> Point {
    let prefix = &source[..offset];
    Point::new(
        prefix.iter().filter(|byte| **byte == b'\n').count(),
        prefix
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(prefix.len(), |last| prefix.len() - last - 1),
    )
}

#[test]
fn retained_factory_loads_the_expected_language_table() {
    let language: tree_sitter::Language = tree_sitter_actionscript::LANGUAGE.into();
    assert_eq!(language.abi_version(), 15);
    assert_eq!(language.name(), Some("actionscript"));
    assert!(tree_sitter_actionscript::NODE_TYPES.contains("method_declaration"));
    assert!(tree_sitter_actionscript::NODE_TYPES.contains("interface_declaration"));
    parser();
}

#[test]
fn original_crlf_interface_and_bodyless_method_keep_exact_native_owners() {
    assert_eq!(ORIGINAL.len(), 703);
    assert_eq!(
        ORIGINAL.windows(2).filter(|pair| *pair == b"\r\n").count(),
        21
    );
    let tree = parse(ORIGINAL);
    let root = tree.root_node();
    assert!(!root.has_error(), "{}", root.to_sexp());
    let packages = nodes(root, "package_declaration");
    assert_eq!(packages.len(), 1);
    let package = packages[0];
    let name = package.child_by_field_name("name").unwrap();
    assert_eq!(name.byte_range(), 412..442);
    assert_eq!(
        &ORIGINAL[name.byte_range()],
        b"robotlegs.bender.framework.api"
    );
    let body = package.child_by_field_name("body").unwrap();
    let interfaces = nodes(body, "interface_declaration");
    assert_eq!(interfaces.len(), 1);
    let interface = interfaces[0];
    assert_eq!(interface.parent(), Some(body));
    let name = interface.child_by_field_name("name").unwrap();
    assert_eq!(name.byte_range(), 660..665);
    assert_eq!(&ORIGINAL[name.byte_range()], b"IHook");
    let methods = nodes(interface, "method_declaration");
    assert_eq!(methods.len(), 1);
    let method = methods[0];
    assert_eq!(method.parent(), Some(interface));
    assert!(method.child_by_field_name("body").is_none());
    let name = method.child_by_field_name("name").unwrap();
    assert_eq!(name.byte_range(), 682..686);
    assert_eq!(&ORIGINAL[name.byte_range()], b"hook");
    assert_eq!(ORIGINAL[method.end_byte() - 1], b';');
    assert_eq!(nodes(root, "function_declaration").len(), 0);
}

#[test]
fn comments_strings_and_calls_do_not_manufacture_native_interfaces() {
    let source = b"// public interface Hidden { function ghost():void; }\n\
        package api { public class Owner { public function run():void {\n\
        var text:String = \"public interface Fake { function hook():void; }\";\n\
        /* interface Other { function another():void; } */ target();\n\
        } } }\n";
    let tree = parse(source);
    let root = tree.root_node();
    assert!(!root.has_error(), "{}", root.to_sexp());
    assert_eq!(nodes(root, "class_declaration").len(), 1);
    assert_eq!(nodes(root, "function_declaration").len(), 1);
    assert!(nodes(root, "interface_declaration").is_empty());
    assert!(nodes(root, "method_declaration").is_empty());
    assert_eq!(nodes(root, "call_expression").len(), 1);
}

#[test]
fn typed_interface_accessors_remain_bodyless_methods() {
    let source = b"package api { public interface IValue {\n\
        function get value():String; function set value(value:String):void;\n\
        } }\n";
    let tree = parse(source);
    let root = tree.root_node();
    assert!(!root.has_error(), "{}", root.to_sexp());
    let methods = nodes(root, "method_declaration");
    assert_eq!(methods.len(), 2);
    for (method, expected) in methods.into_iter().zip([b"get".as_slice(), b"set"]) {
        let name = method.child_by_field_name("name").unwrap();
        assert_eq!(&source[name.byte_range()], b"value");
        assert!(method.child_by_field_name("body").is_none());
        assert!(method.child_by_field_name("return_type").is_some());
        let accessor = nodes(method, "accessor");
        assert_eq!(accessor.len(), 1);
        assert_eq!(&source[accessor[0].byte_range()], expected);
    }
}

#[test]
fn malformed_or_misplaced_bodyless_methods_remain_native_errors() {
    for source in [
        b"package api { public interface IHook { function hook():void; }".as_slice(),
        b"package api { public interface IHook { function ():void; } }",
        b"package api { public interface IHook { function hook():; } }",
        b"package api { public interface IHook { function hook():void } }",
        b"package api { public interface IHook { function hook():void {} } }",
        b"package api { public interface IHook { hook(); } }",
        b"function hook():void;",
    ] {
        let tree = parse(source);
        assert!(
            tree.root_node().has_error(),
            "unexpected clean tree for {}: {}",
            String::from_utf8_lossy(source),
            tree.root_node().to_sexp()
        );
    }
}

#[test]
fn incremental_rename_and_restore_keep_physical_method_coordinates() {
    let mut parser = parser();
    let mut original_tree = parser.parse(ORIGINAL, None).unwrap();
    let mut changed = ORIGINAL.to_vec();
    changed.splice(682..686, b"invoke".iter().copied());
    original_tree.edit(&InputEdit {
        start_byte: 682,
        old_end_byte: 686,
        new_end_byte: 688,
        start_position: point(ORIGINAL, 682),
        old_end_position: point(ORIGINAL, 686),
        new_end_position: point(&changed, 688),
    });
    let mut changed_tree = parser.parse(&changed, Some(&original_tree)).unwrap();
    assert!(!changed_tree.root_node().has_error());
    let methods = nodes(changed_tree.root_node(), "method_declaration");
    assert_eq!(methods.len(), 1);
    let name = methods[0].child_by_field_name("name").unwrap();
    assert_eq!(name.byte_range(), 682..688);
    assert_eq!(&changed[name.byte_range()], b"invoke");
    changed_tree.edit(&InputEdit {
        start_byte: 682,
        old_end_byte: 688,
        new_end_byte: 686,
        start_position: point(&changed, 682),
        old_end_position: point(&changed, 688),
        new_end_position: point(ORIGINAL, 686),
    });
    let restored = parser.parse(ORIGINAL, Some(&changed_tree)).unwrap();
    assert!(!restored.root_node().has_error());
    let methods = nodes(restored.root_node(), "method_declaration");
    assert_eq!(methods.len(), 1);
    let name = methods[0].child_by_field_name("name").unwrap();
    assert_eq!(name.byte_range(), 682..686);
    assert_eq!(&ORIGINAL[name.byte_range()], b"hook");
}
