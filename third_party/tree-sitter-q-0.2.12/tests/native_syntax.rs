//! Native Q witnesses preserve physical bytes and distinguish callable fields.
//! These parser-shape checks do not qualify Rootlight entities or resolved Reads.

use std::collections::BTreeSet;

use tree_sitter::{Node, Parser, Tree};

const ORIGINAL: &[u8] = include_bytes!("fixtures/torq/symcount.q");

fn parse(source: &[u8]) -> Tree {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_q::LANGUAGE.into())
        .unwrap();
    parser.parse(source, None).unwrap()
}

fn nodes<'tree>(root: Node<'tree>, kind: &str) -> Vec<Node<'tree>> {
    let mut pending = vec![root];
    let mut found = Vec::new();
    let mut visited = 0;
    while let Some(node) = pending.pop() {
        visited += 1;
        assert!(visited <= 20_000, "small witness node limit exceeded");
        if node.kind() == kind {
            found.push(node);
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    found.sort_by_key(Node::start_byte);
    found
}

fn unique_field<'tree>(node: Node<'tree>, field: &str) -> Option<Node<'tree>> {
    let mut cursor = node.walk();
    let mut children = node.children_by_field_name(field, &mut cursor);
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

fn simple_name<'source>(node: Node<'_>, source: &'source [u8]) -> Option<&'source [u8]> {
    if node.kind() != "variable" || node.has_error() || node.is_missing() {
        return None;
    }
    let element = unique_field(node, "element")?;
    let mut cursor = node.walk();
    if node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra())
        .count()
        != 1
        || element.kind() != "identifier"
        || element.byte_range() != node.byte_range()
    {
        return None;
    }
    let name = source.get(element.byte_range())?;
    let (first, rest) = name.split_first()?;
    (first.is_ascii_alphabetic()
        && rest
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_'))
    .then_some(name)
}

fn named_assignment<'tree>(node: Node<'tree>, source: &[u8]) -> Option<(Node<'tree>, Node<'tree>)> {
    if node.kind() != "func_app" || node.has_error() || node.is_missing() {
        return None;
    }
    let parent = node.parent()?;
    if parent.kind() != "progn" || parent.parent()?.kind() != "program" {
        return None;
    }
    let operator = unique_field(node, "function")?;
    let name = unique_field(node, "parameter1")?;
    let callable = unique_field(node, "parameter2")?;
    let mut cursor = node.walk();
    let semantic_children = node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra())
        .count();
    if operator.kind() != "assignment_func"
        || source.get(operator.byte_range())? != b":"
        || simple_name(name, source).is_none()
        || callable.kind() != "func_definition"
        || unique_field(node, "parameters").is_some()
        || semantic_children != 3
    {
        return None;
    }
    Some((name, callable))
}

fn formal_names<'tree>(callable: Node<'tree>, source: &[u8]) -> Option<Vec<Node<'tree>>> {
    if callable.kind() != "func_definition" || callable.has_error() || callable.is_missing() {
        return None;
    }
    let header = unique_field(callable, "parameters")?;
    if header.kind() != "parameter_pass" || header.parent() != Some(callable) {
        return None;
    }
    let mut cursor = header.walk();
    let children: Vec<_> = header
        .children(&mut cursor)
        .filter(|child| !child.is_extra())
        .collect();
    let (opening, tail) = children.split_first()?;
    let (closing, body) = tail.split_last()?;
    if source.get(opening.byte_range())? != b"[" || source.get(closing.byte_range())? != b"]" {
        return None;
    }
    if !body.is_empty() && body.len().is_multiple_of(2) {
        return None;
    }
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();
    for (index, child) in body.iter().copied().enumerate() {
        if index.is_multiple_of(2) {
            if !seen.insert(simple_name(child, source)?) {
                return None;
            }
            names.push(child);
        } else if child.kind() != "semicolon" || source.get(child.byte_range())? != b";" {
            return None;
        }
    }
    Some(names)
}

fn nearest_callable(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(parent) = node.parent() {
        if parent.kind() == "func_definition" {
            return Some(parent);
        }
        node = parent;
    }
    None
}

fn clean_tree(source: &[u8]) -> Tree {
    let tree = parse(source);
    assert!(
        !tree.root_node().has_error(),
        "{}",
        tree.root_node().to_sexp()
    );
    tree
}

#[test]
fn retained_factory_loads_the_expected_q_abi_and_fields() {
    let language: tree_sitter::Language = tree_sitter_q::LANGUAGE.into();
    assert_eq!(language.abi_version(), 15);
    assert_eq!(language.name(), Some("q"));
    assert!(tree_sitter_q::NODE_TYPES.contains("func_definition"));
    assert!(tree_sitter_q::NODE_TYPES.contains("parameter_pass"));
    assert_eq!(
        clean_tree(b"pick:{[rows;field] (string field)}\n")
            .root_node()
            .kind(),
        "program"
    );
}

#[test]
fn original_crlf_source_keeps_assignment_formals_and_outer_value_spans() {
    assert_eq!(ORIGINAL.len(), 329);
    assert_eq!(
        ORIGINAL.windows(2).filter(|pair| *pair == b"\r\n").count(),
        7
    );
    assert_eq!(ORIGINAL.get(112..120), Some(b"symcount".as_slice()));
    let tree = clean_tree(ORIGINAL);
    let root = tree.root_node();
    assert_eq!(root.byte_range(), 0..ORIGINAL.len());
    let assignments: Vec<_> = nodes(root, "func_app")
        .into_iter()
        .filter_map(|node| named_assignment(node, ORIGINAL))
        .collect();
    assert_eq!(assignments.len(), 1);
    let (name, callable) = assignments[0];
    assert_eq!(name.byte_range(), 112..120);
    assert_eq!(simple_name(name, ORIGINAL), Some(b"symcount".as_slice()));
    let formals = formal_names(callable, ORIGINAL).unwrap();
    assert_eq!(formals.len(), 2);
    assert_eq!(formals[0].byte_range(), 123..126);
    assert_eq!(formals[1].byte_range(), 127..130);
    assert_eq!(simple_name(formals[0], ORIGINAL), Some(b"tab".as_slice()));
    assert_eq!(simple_name(formals[1], ORIGINAL), Some(b"col".as_slice()));
    let body = unique_field(callable, "body").unwrap();
    assert_eq!(body.kind(), "func_body");
    let value = nodes(body, "variable")
        .into_iter()
        .find(|node| node.byte_range() == (207..210))
        .unwrap();
    let application = value.parent().unwrap();
    assert_eq!(application.kind(), "func_app");
    assert_eq!(unique_field(application, "parameter1"), Some(value));
    assert!(unique_field(application, "parameter2").is_none());
    assert!(unique_field(application, "parameters").is_none());
    assert_eq!(
        ORIGINAL.get(unique_field(application, "function").unwrap().byte_range()),
        Some(b"string".as_slice())
    );
    assert_eq!(nearest_callable(value), Some(callable));
    assert_eq!(
        simple_name(value, ORIGINAL),
        simple_name(formals[1], ORIGINAL)
    );
    assert_eq!(application.parent().unwrap().kind(), "parenthesis_exp");
    assert_eq!(nodes(root, "func_definition").len(), 2);
}

#[test]
fn original_symbol_and_context_are_not_identifier_definitions() {
    let tree = clean_tree(ORIGINAL);
    let root = tree.root_node();
    let symbol = nodes(root, "symbol")
        .into_iter()
        .find(|node| node.start_byte() <= 142 && node.end_byte() >= 150)
        .unwrap();
    assert_eq!(
        ORIGINAL.get(symbol.byte_range()),
        Some(b"`symcount".as_slice())
    );
    assert!(nodes(root, "identifier")
        .iter()
        .all(|node| node.byte_range() != (142..150)));
    let commands = nodes(root, "system_command");
    assert_eq!(commands.len(), 1);
    assert_eq!(
        ORIGINAL.get(commands[0].byte_range()),
        Some(b"\\d .dqe".as_slice())
    );
    assert!(nodes(commands[0], "func_definition").is_empty());
    assert!(nodes(commands[0], "variable")
        .iter()
        .all(|node| simple_name(*node, ORIGINAL).is_none()));
}

#[test]
fn renamed_context_and_comment_holdouts_keep_written_callable_owners() {
    for (source, function, first, second) in [
        (
            b"choose:{[records;field] (string field); {x!x}enlist records}\n".as_slice(),
            b"choose".as_slice(),
            b"records".as_slice(),
            b"field".as_slice(),
        ),
        (
            b"\\d .other\r\n/ pick a column\r\nfetch : { [ rows ; key ] (string key); {x!x}enlist rows }\r\n".as_slice(),
            b"fetch".as_slice(),
            b"rows".as_slice(),
            b"key".as_slice(),
        ),
    ] {
        let tree = clean_tree(source);
        let root = tree.root_node();
        let assignments: Vec<_> = nodes(root, "func_app")
            .into_iter()
            .filter_map(|node| named_assignment(node, source))
            .collect();
        assert_eq!(assignments.len(), 1);
        let (name, callable) = assignments[0];
        assert_eq!(simple_name(name, source), Some(function));
        let formals = formal_names(callable, source).unwrap();
        assert_eq!(formals.len(), 2);
        assert_eq!(simple_name(formals[0], source), Some(first));
        assert_eq!(simple_name(formals[1], source), Some(second));
        let values: Vec<_> = nodes(callable, "variable")
            .into_iter()
            .filter(|node| {
                simple_name(*node, source) == Some(second)
                    && nearest_callable(*node) == Some(callable)
            })
            .collect();
        assert_eq!(values.len(), 2);
        let nested = nodes(callable, "func_definition")
            .into_iter()
            .find(|node| *node != callable)
            .unwrap();
        assert!(formal_names(nested, source).is_none());
        assert!(nodes(nested, "variable")
            .iter()
            .all(|node| nearest_callable(*node) == Some(nested)));
    }
}

#[test]
fn bracket_applications_do_not_acquire_formal_parameter_ownership() {
    let source = b"pick:{[rows;field] rows[field]}; pick[table;column]\n";
    let tree = clean_tree(source);
    let headers = nodes(tree.root_node(), "parameter_pass");
    assert_eq!(headers.len(), 3);
    let mut formal_headers = 0;
    let mut applications = 0;
    for header in headers {
        let owner = header.parent().unwrap();
        assert_eq!(unique_field(owner, "parameters"), Some(header));
        if owner.kind() == "func_definition" {
            formal_headers += 1;
            assert_eq!(formal_names(owner, source).unwrap().len(), 2);
        } else {
            assert_eq!(owner.kind(), "func_app");
            applications += 1;
            assert!(formal_names(owner, source).is_none());
        }
    }
    assert_eq!((formal_headers, applications), (1, 2));
    for source in [
        b"scope.pick:{[value]value}\n".as_slice(),
        b"pick[0]:{[value]value}\n".as_slice(),
        b"pick::{[value]value}\n".as_slice(),
    ] {
        let tree = parse(source);
        assert_eq!(nodes(tree.root_node(), "func_definition").len(), 1);
        assert!(nodes(tree.root_node(), "func_app")
            .into_iter()
            .all(|node| named_assignment(node, source).is_none()));
    }
}

#[test]
fn duplicate_projected_and_nonsimple_headers_supply_no_simple_formal_set() {
    // These are ownership refusals, not invented native-syntax error expectations.
    for source in [
        b"pick:{[arg;arg] arg}\n".as_slice(),
        b"pick:{[;arg] arg}\n".as_slice(),
        b"pick:{[arg;] arg}\n".as_slice(),
        b"pick:{[1;arg] arg}\n".as_slice(),
    ] {
        let tree = parse(source);
        let callables = nodes(tree.root_node(), "func_definition");
        assert_eq!(callables.len(), 1, "{}", tree.root_node().to_sexp());
        assert!(formal_names(callables[0], source).is_none());
    }
    let tree = clean_tree(b"constant:{[] 1}; implicit:{x}\n");
    let callables = nodes(tree.root_node(), "func_definition");
    assert_eq!(callables.len(), 2);
    assert_eq!(
        formal_names(callables[0], b"constant:{[] 1}; implicit:{x}\n"),
        Some(Vec::new())
    );
    assert!(formal_names(callables[1], b"constant:{[] 1}; implicit:{x}\n").is_none());
}

#[test]
fn symbols_strings_and_comments_cannot_supply_hidden_callable_names() {
    let source =
        b"/ hidden:{[ghost]ghost}\nactual:{[value] (`ghost;\"hidden:{[ghost]ghost}\";value)}\n";
    let tree = clean_tree(source);
    let root = tree.root_node();
    assert_eq!(nodes(root, "func_definition").len(), 1);
    assert!(!nodes(root, "comment").is_empty());
    assert_eq!(nodes(root, "string").len(), 1);
    assert_eq!(nodes(root, "symbol").len(), 1);
    for variable in nodes(root, "variable") {
        let name = simple_name(variable, source).unwrap();
        assert!(name == b"actual" || name == b"value");
    }
}

#[test]
fn every_original_native_span_remains_inside_the_physical_source() {
    let tree = clean_tree(ORIGINAL);
    let mut pending = vec![tree.root_node()];
    let mut visited = 0;
    while let Some(node) = pending.pop() {
        visited += 1;
        assert!(visited <= 20_000);
        assert!(node.start_byte() <= node.end_byte());
        assert!(ORIGINAL.get(node.byte_range()).is_some());
        assert!(!node.is_error() && !node.is_missing());
        if let Some(parent) = node.parent() {
            assert!(parent.start_byte() <= node.start_byte());
            assert!(parent.end_byte() >= node.end_byte());
        }
        let mut cursor = node.walk();
        pending.extend(node.children(&mut cursor));
    }
    assert!(visited > 50);
}
