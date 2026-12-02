//! Source proof for a call through a private, shallow copy of a callback queue.

use super::*;

/// Authored declaration and use ranges selecting one queued callable.
#[derive(Clone, Debug)]
pub struct TypeScriptQueuedCall {
    /// The private empty array's binding.
    pub queue: SourceSpan,
    /// The private snapshot's local binding.
    pub snapshot: SourceSpan,
    /// Every read of the queue that the source proof admits.
    pub queue_uses: Vec<SourceSpan>,
    /// Both reads of the snapshot in the counted loop.
    pub snapshot_uses: [SourceSpan; 2],
    /// The sole function value appended to the queue.
    pub callable: SourceSpan,
}

struct CountedCall<'tree> {
    block: Node<'tree>,
    for_loop: Node<'tree>,
    receiver: Node<'tree>,
    length_receiver: Node<'tree>,
}

fn text<'source>(node: Node<'_>, source: &'source [u8]) -> Option<&'source [u8]> {
    source.get(node.byte_range())
}

fn value(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("value")
}

fn single_named_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    let mut children = node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

fn declaration<'tree>(node: Node<'tree>, keyword: &str) -> Option<(Node<'tree>, Node<'tree>)> {
    if node.kind() != "lexical_declaration" || node.child_by_field_name("kind")?.kind() != keyword {
        return None;
    }
    let declarator = single_named_child(node)?;
    let name = declarator.child_by_field_name("name")?;
    (declarator.kind() == "variable_declarator" && name.kind() == "identifier")
        .then_some((name, value(declarator)?))
}

fn member_property<'tree>(node: Node<'tree>, source: &[u8], name: &[u8]) -> Option<Node<'tree>> {
    (node.kind() == "member_expression"
        && node.child_by_field_name("optional_chain").is_none()
        && text(node.child_by_field_name("property")?, source)? == name)
        .then_some(node.child_by_field_name("object")?)
}

fn counted_call<'tree>(callee: Node<'tree>, source: &[u8]) -> Option<CountedCall<'tree>> {
    let receiver = callee.child_by_field_name("object")?;
    let index = callee.child_by_field_name("index")?;
    if callee.kind() != "subscript_expression"
        || callee.child_by_field_name("optional_chain").is_some()
        || receiver.kind() != "identifier"
        || index.kind() != "identifier"
    {
        return None;
    }
    let invocation = callee.parent()?;
    let statement = invocation.parent()?;
    let body = statement.parent()?;
    let for_loop = body.parent()?;
    let block = for_loop.parent()?;
    if invocation.kind() != "call_expression"
        || invocation.child_by_field_name("function") != Some(callee)
        || has_token(invocation, "?.")
        || invocation
            .child_by_field_name("arguments")
            .is_none_or(|arguments| {
                let mut cursor = arguments.walk();
                arguments
                    .named_children(&mut cursor)
                    .any(|child| !child.is_extra())
            })
        || statement.kind() != "expression_statement"
        || body.kind() != "statement_block"
        || single_named_child(body) != Some(statement)
        || for_loop.kind() != "for_statement"
        || for_loop.child_by_field_name("body") != Some(body)
        || block.kind() != "statement_block"
    {
        return None;
    }
    let (binder, initial) = declaration(for_loop.child_by_field_name("initializer")?, "let")?;
    let bound = for_loop.child_by_field_name("condition")?;
    let limit = member_property(bound.child_by_field_name("right")?, source, b"length")?;
    let increment = for_loop.child_by_field_name("increment")?;
    let index_text = text(index, source)?;
    (text(binder, source)? == index_text
        && text(initial, source)? == b"0"
        && bound.kind() == "binary_expression"
        && bound.child_by_field_name("operator")?.kind() == "<"
        && text(bound.child_by_field_name("left")?, source)? == index_text
        && increment.kind() == "update_expression"
        && increment.child_by_field_name("operator")?.kind() == "++"
        && text(increment.child_by_field_name("argument")?, source)? == index_text
        && text(limit, source)? == text(receiver, source)?)
    .then_some(CountedCall {
        block,
        for_loop,
        receiver,
        length_receiver: limit,
    })
}

fn local_copy<'tree>(
    counted: &CountedCall<'tree>,
    source: &[u8],
) -> Option<(Node<'tree>, Node<'tree>)> {
    let name = text(counted.receiver, source)?;
    let mut sibling = counted.for_loop.prev_named_sibling();
    while let Some(node) = sibling {
        if let Some((binder, initializer)) = declaration(node, "const")
            && text(binder, source)? == name
        {
            if initializer.kind() != "call_expression"
                || has_token(initializer, "?.")
                || text(
                    single_named_child(initializer.child_by_field_name("arguments")?)?,
                    source,
                )? != b"0"
            {
                return None;
            }
            let receiver = member_property(
                initializer.child_by_field_name("function")?,
                source,
                b"slice",
            )?;
            return (receiver.kind() == "identifier").then_some((binder, receiver));
        }
        sibling = node.prev_named_sibling();
    }
    None
}

fn private_queue<'tree>(module: Node<'tree>, name: &[u8], source: &[u8]) -> Option<Node<'tree>> {
    let mut cursor = module.walk();
    let mut matches = module
        .named_children(&mut cursor)
        .filter_map(|node| declaration(node, "const"))
        .filter(|(binder, _)| text(*binder, source) == Some(name));
    let (binder, initial) = matches.next()?;
    (matches.next().is_none()
        && initial.kind() == "array"
        && single_named_child(initial).is_none()
        && !has_token(initial, ","))
    .then_some(binder)
}

fn queue_payload<'tree>(identifier: Node<'tree>, source: &[u8]) -> Option<Node<'tree>> {
    let member = identifier.parent()?;
    let call = member.parent()?;
    if member_property(member, source, b"push") != Some(identifier)
        || call.kind() != "call_expression"
        || call.child_by_field_name("function") != Some(member)
        || has_token(call, "?.")
    {
        return None;
    }
    let argument = single_named_child(call.child_by_field_name("arguments")?)?;
    (matches!(argument.kind(), "arrow_function" | "function_expression")
        && argument.child_by_field_name("body").is_some())
    .then_some(argument)
}

fn clears_queue(identifier: Node<'_>, source: &[u8]) -> bool {
    identifier.parent().is_some_and(|member| {
        member_property(member, source, b"length") == Some(identifier)
            && member.parent().is_some_and(|assignment| {
                assignment.kind() == "assignment_expression"
                    && assignment.child_by_field_name("left") == Some(member)
                    && assignment
                        .child_by_field_name("right")
                        .and_then(|value| text(value, source))
                        == Some(b"0")
            })
    })
}

impl TypeScriptValueSyntax {
    /// Proves one written callable value for an indexed invocation of a private array copy.
    ///
    /// # Errors
    /// Returns cancellation when the source walk is interrupted.
    pub fn queued_argument_call(
        &self,
        callee: SourceSpan,
        source: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptQueuedCall>, AdapterError> {
        cancellation.check()?;
        let Some(counted) = self
            .node(callee)
            .and_then(|node| counted_call(node, source))
        else {
            return Ok(None);
        };
        let Some((snapshot, queue_read)) = local_copy(&counted, source) else {
            return Ok(None);
        };
        let Some((queue_name, snapshot_name)) =
            text(queue_read, source).zip(text(snapshot, source))
        else {
            return Ok(None);
        };
        let root = self.tree.root_node();
        let mut top = root.walk();
        if !root
            .named_children(&mut top)
            .any(|entry| matches!(entry.kind(), "import_statement" | "export_statement"))
        {
            return Ok(None);
        }
        let Some(queue) = private_queue(root, queue_name, source) else {
            return Ok(None);
        };
        if queue_name == snapshot_name || counted.block.start_byte() <= queue.end_byte() {
            return Ok(None);
        }
        let mut cursor = root.walk();
        let mut payload = None;
        let mut cleared = None;
        loop {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            let node = cursor.node();
            if node.kind() == "with_statement"
                || (node.kind() == "property_identifier"
                    && text(node, source)
                        .is_some_and(|name| matches!(name, b"prototype" | b"__proto__")))
            {
                return Ok(None);
            }
            if matches!(
                node.kind(),
                "identifier"
                    | "shorthand_property_identifier"
                    | "shorthand_property_identifier_pattern"
            ) && let Some(name) = text(node, source)
            {
                if name.contains(&b'\\') || name == b"eval" {
                    return Ok(None);
                }
                if name == queue_name && node != queue && node != queue_read {
                    if payload.is_none()
                        && let Some(argument) = queue_payload(node, source)
                    {
                        payload = Some((node, argument));
                    } else if cleared.is_none() && clears_queue(node, source) {
                        cleared = Some(node);
                    } else {
                        return Ok(None);
                    }
                }
                if name == snapshot_name
                    && node != snapshot
                    && node != counted.receiver
                    && node != counted.length_receiver
                {
                    return Ok(None);
                }
            }
            if cursor.goto_first_child() {
                continue;
            }
            while cursor.node() != root && !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return Ok(None);
                }
            }
            if cursor.node() == root {
                break;
            }
        }
        Ok((|| {
            let (push, callable) = payload?;
            let mut queue_uses = vec![self.span(queue_read)?, self.span(push)?];
            if let Some(clear) = cleared {
                queue_uses.push(self.span(clear)?);
            }
            Some(TypeScriptQueuedCall {
                queue: self.span(queue)?,
                snapshot: self.span(snapshot)?,
                queue_uses,
                snapshot_uses: [
                    self.span(counted.receiver)?,
                    self.span(counted.length_receiver)?,
                ],
                callable: self.span(callable)?,
            })
        })())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = concat!(
        "const queue: Array<() => void> = [];\n",
        "export function flush() {\n",
        "  const snapshot = queue.slice(0);\n",
        "  queue.length = 0;\n",
        "  for (let index = 0; index < snapshot.length; index++) { snapshot[index](); }\n",
        "}\n",
        "export function add() { queue.push(() => tick()); }\n",
    );

    #[test]
    fn private_snapshot_calls_require_a_single_unescaped_written_payload() {
        let cases = [
            (VALID.to_owned(), true),
            (format!("{VALID}queue.push(() => alternate());"), false),
            (format!("{VALID}escape(queue);"), false),
            (format!("{VALID}export {{ queue }};"), false),
            (
                VALID.replace(
                    "const snapshot = queue.slice(0);",
                    "const snapshot = queue.slice(0); escape(snapshot);",
                ),
                false,
            ),
            (
                VALID.replace("snapshot[index]()", "snapshot[index](index = -1, 0)"),
                false,
            ),
            (VALID.replace("= [];", "= [,];"), false),
            (VALID.replace("export function", "function"), false),
            (
                VALID.replace(
                    "queue.push(() => tick())",
                    "queue.push(flag ? () => tick() : () => alternate())",
                ),
                false,
            ),
        ];
        for (contents, expected) in cases {
            let source = contents.as_bytes();
            let file = FileId::from_bytes([1; 20]);
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            assert!(!tree.root_node().has_error(), "{contents}");
            let syntax = TypeScriptValueSyntax { file, tree };
            let operand = "snapshot[index]";
            let start = u64::try_from(contents.find(operand).unwrap()).unwrap();
            let end = start + u64::try_from(operand.len()).unwrap();
            let cancellation = Cancellation::new();
            let mut work = 10_000;
            let resolved = syntax
                .queued_argument_call(
                    SourceSpan::new(file, start, end).unwrap(),
                    source,
                    &mut work,
                    &cancellation,
                )
                .unwrap();
            assert_eq!(resolved.is_some(), expected, "{contents}");
            if let Some(resolved) = resolved {
                let span = resolved.callable;
                let lo = usize::try_from(span.start_byte()).unwrap();
                let hi = usize::try_from(span.end_byte()).unwrap();
                assert_eq!(&contents[lo..hi], "() => tick()");
                assert_eq!(resolved.queue_uses.len(), 3);
            }
        }
    }
}
