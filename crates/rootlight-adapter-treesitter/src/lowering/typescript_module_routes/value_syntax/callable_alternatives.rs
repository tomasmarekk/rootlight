//! Recognizes distinct authored function writes in an exclusive conditional assignment.

use super::*;

fn first_operand(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    let mut values = node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    let first = values.next()?;
    values.next().is_none().then_some(first)
}

fn direct_write<'tree>(branch: Node<'tree>, name: &[u8], input: &[u8]) -> Option<Node<'tree>> {
    let mut cursor = branch.walk();
    let mut matches = branch
        .named_children(&mut cursor)
        .filter(|statement| statement.kind() == "expression_statement")
        .filter_map(first_operand)
        .filter(|write| write.kind() == "assignment_expression")
        .filter_map(|write| {
            let lhs = write.child_by_field_name("left")?;
            let rhs = write.child_by_field_name("right")?;
            (lhs.kind() == "identifier"
                && input.get(lhs.byte_range())? == name
                && matches!(rhs.kind(), "arrow_function" | "function_expression"))
            .then_some(lhs)
        });
    let candidate = matches.next()?;
    matches.next().is_none().then_some(candidate)
}

impl TypeScriptValueSyntax {
    /// Finds exact bare writes of alternate function values to one uninitialized binding.
    ///
    /// The caller verifies the lexical binding of each returned Write.
    ///
    /// # Errors
    /// Returns cancellation when the source walk is interrupted.
    pub fn conditional_callable_writes(
        &self,
        source: SourceSpan,
        input: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<(SourceSpan, Vec<SourceSpan>)>, AdapterError> {
        cancellation.check()?;
        let Some(node) = self.node(source) else {
            return Ok(None);
        };
        let Some((declaration, binding)) = (|| {
            let declarator = if node.kind() == "identifier" {
                node.parent()?
            } else {
                node
            };
            let name = declarator.child_by_field_name("name")?;
            let statement = declarator.parent()?;
            (declarator.kind() == "variable_declarator"
                && declarator.child_by_field_name("value").is_none()
                && name.kind() == "identifier"
                && statement.kind() == "lexical_declaration"
                && has_token(statement, "let")
                && first_operand(statement) == Some(declarator))
            .then_some((statement, name))
        })() else {
            return Ok(None);
        };
        let Some(name) = input.get(binding.byte_range()) else {
            return Ok(None);
        };
        let mut next = declaration.next_named_sibling();
        while next.is_some_and(|node| node.is_extra()) {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            next = next.and_then(|node| node.next_named_sibling());
        }
        let Some(mut selection) = next.filter(|node| node.kind() == "if_statement") else {
            return Ok(None);
        };
        let extent = selection;
        let mut writes = BTreeSet::new();
        loop {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            let Some((consequence, alternative)) =
                selection.child_by_field_name("consequence").zip(
                    selection
                        .child_by_field_name("alternative")
                        .and_then(first_operand),
                )
            else {
                return Ok(None);
            };
            let Some(write) = (consequence.kind() == "statement_block")
                .then(|| direct_write(consequence, name, input))
                .flatten()
            else {
                return Ok(None);
            };
            writes.insert(write.byte_range().start);
            if alternative.kind() == "if_statement" {
                selection = alternative;
                continue;
            }
            let Some(write) = (alternative.kind() == "statement_block")
                .then(|| direct_write(alternative, name, input))
                .flatten()
            else {
                return Ok(None);
            };
            writes.insert(write.byte_range().start);
            break;
        }
        let count = writes.len();
        let root = self.tree.root_node();
        let mut cursor = root.walk();
        let mut selected = Vec::new();
        loop {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            let node = cursor.node();
            if node.kind() == "with_statement" {
                return Ok(None);
            }
            if matches!(
                node.kind(),
                "identifier"
                    | "shorthand_property_identifier"
                    | "shorthand_property_identifier_pattern"
            ) && let Some(spelling) = input.get(node.byte_range())
            {
                if spelling.contains(&b'\\') || spelling == b"eval" {
                    return Ok(None);
                }
                if spelling == name && node != binding {
                    if writes.remove(&node.start_byte()) {
                        let Some(span) = self.span(node) else {
                            return Ok(None);
                        };
                        selected.push(span);
                    } else if !node.parent().is_some_and(|parent| {
                        parent.kind() == "call_expression"
                            && parent.child_by_field_name("function") == Some(node)
                    }) {
                        return Ok(None);
                    }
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
        if selected.len() != count || count < 2 || !writes.is_empty() {
            return Ok(None);
        }
        Ok(self.span(extent).map(|extent| (extent, selected)))
    }
}
