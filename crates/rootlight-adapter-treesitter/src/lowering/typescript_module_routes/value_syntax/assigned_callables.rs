//! Identifies the sole written function assignment to a lexical variable.

use super::*;

/// Physical sources for an unambiguous callable assignment.
pub struct TypeScriptAssignedCallable {
    /// An initial bare binding when the declaration supplies one.
    pub initializer: Option<SourceSpan>,
    /// The exact name written by the only accepted assignment.
    pub write: SourceSpan,
    /// The full source extent of the assigned function.
    pub body: SourceSpan,
}

impl TypeScriptValueSyntax {
    /// Verifies an unmodified simple parameter in its exact callable scope.
    ///
    /// # Errors
    /// Returns cancellation during the lexical scope scan.
    pub fn unchanged_parameter(
        &self,
        declaration: SourceSpan,
        source: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<bool, AdapterError> {
        self.unchanged_parameter_except(declaration, source, None, work, cancellation)
    }

    pub(super) fn unchanged_parameter_except(
        &self,
        declaration: SourceSpan,
        source: &[u8],
        permitted_write: Option<SourceSpan>,
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<bool, AdapterError> {
        let Some((name, scope)) = (|| {
            let written = self.node(declaration)?;
            let name = if written.kind() == "identifier" {
                written
            } else {
                written.child_by_field_name("pattern")?
            };
            let parent = name.parent()?;
            let scope = match parent.kind() {
                "required_parameter" | "optional_parameter"
                    if parent.child_by_field_name("pattern") == Some(name) =>
                {
                    let parameters = parent.parent()?;
                    if parameters.kind() != "formal_parameters" {
                        return None;
                    }
                    parameters.parent()?
                }
                "arrow_function" if parent.child_by_field_name("parameter") == Some(name) => parent,
                _ => return None,
            };
            (name.kind() == "identifier").then_some((name, scope))
        })() else {
            return Ok(false);
        };
        let Some(spelling) = source
            .get(name.byte_range())
            .filter(|name| !name.contains(&b'\\'))
        else {
            return Ok(false);
        };
        let mut cursor = scope.walk();
        loop {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(false);
            }
            let node = cursor.node();
            if node.kind() == "with_statement" {
                return Ok(false);
            }
            if matches!(
                node.kind(),
                "identifier"
                    | "shorthand_property_identifier"
                    | "shorthand_property_identifier_pattern"
            ) && let Some(text) = source.get(node.byte_range())
                && (text == b"eval"
                    || text.contains(&b'\\')
                    || (text == spelling
                        && node != name
                        && !permitted_write.is_some_and(|extent| self.span(node) == Some(extent))
                        && !read_access(node, work, cancellation)?))
            {
                return Ok(false);
            }
            if cursor.goto_first_child() {
                continue;
            }
            while cursor.node() != scope && !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return Ok(false);
                }
            }
            if cursor.node() == scope {
                return Ok(true);
            }
        }
    }

    /// Finds an unambiguous written callable assignment to one let binding in a module.
    ///
    /// The caller verifies the exact lexical Write and any initial value before
    /// interpreting the possible dispatch.
    ///
    /// # Errors
    /// Returns cancellation during the source scan.
    pub fn assigned_lexical_callable(
        &self,
        declaration: SourceSpan,
        source: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptAssignedCallable>, AdapterError> {
        Ok(self
            .sole_lexical_assignment(
                declaration,
                source,
                work,
                cancellation,
                written_function_assignment,
            )?
            .and_then(|(initial, write, body)| {
                Some(TypeScriptAssignedCallable {
                    initializer: initial.and_then(|node| self.span(node)),
                    write: self.span(write)?,
                    body: self.span(body)?,
                })
            }))
    }

    pub(super) fn sole_lexical_assignment<'tree>(
        &'tree self,
        declaration: SourceSpan,
        source: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
        written_assignment: impl Fn(Node<'tree>) -> Option<Node<'tree>>,
    ) -> Result<Option<(Option<Node<'tree>>, Node<'tree>, Node<'tree>)>, AdapterError> {
        let root = self.tree.root_node();
        let Some((name, initial, scope)) = (|| {
            let node = self.node(declaration)?;
            let declarator = if node.kind() == "identifier" {
                node.parent()?
            } else {
                node
            };
            let name = declarator.child_by_field_name("name")?;
            let statement = declarator.parent()?;
            let parent = statement.parent()?;
            let initial = declarator.child_by_field_name("value");
            let scope = match parent.kind() {
                "program" | "statement_block" => parent,
                "export_statement" if parent.parent() == Some(root) => root,
                _ => return None,
            };
            (declarator.kind() == "variable_declarator"
                && statement.kind() == "lexical_declaration"
                && has_token(statement, "let")
                && name.kind() == "identifier"
                && initial.is_none_or(|value| value.kind() == "identifier"))
            .then_some((name, initial, scope))
        })() else {
            return Ok(None);
        };
        let mut children = root.walk();
        if !root
            .named_children(&mut children)
            .any(|statement| matches!(statement.kind(), "import_statement" | "export_statement"))
        {
            return Ok(None);
        }
        let Some(name_bytes) = source
            .get(name.byte_range())
            .filter(|value| !value.contains(&b'\\'))
        else {
            return Ok(None);
        };
        let mut candidate = None;
        let mut cursor = scope.walk();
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
            ) && let Some(spelling) = source.get(node.byte_range())
            {
                if spelling == b"eval" || spelling.contains(&b'\\') {
                    return Ok(None);
                }
                let is_private_callable_name =
                    candidate.is_some_and(|(_, body): (Node<'_>, Node<'_>)| {
                        body.child_by_field_name("name") == Some(node)
                    });
                if spelling == name_bytes && node != name && !is_private_callable_name {
                    if let Some(value) = written_assignment(node) {
                        if candidate.replace((node, value)).is_some() {
                            return Ok(None);
                        }
                    } else if !read_access(node, work, cancellation)? {
                        return Ok(None);
                    }
                }
            }
            if cursor.goto_first_child() {
                continue;
            }
            while cursor.node() != scope && !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return Ok(None);
                }
            }
            if cursor.node() == scope {
                break;
            }
        }
        Ok(candidate.map(|(write, body)| (initial, write, body)))
    }
}

fn written_function_assignment(name: Node<'_>) -> Option<Node<'_>> {
    let assignment = name.parent()?;
    let statement = assignment.parent()?;
    let value = assignment.child_by_field_name("right")?;
    (name.kind() == "identifier"
        && assignment.kind() == "assignment_expression"
        && assignment.child_by_field_name("left") == Some(name)
        && statement.kind() == "expression_statement"
        && matches!(value.kind(), "arrow_function" | "function_expression")
        && value.child_by_field_name("body").is_some()
        && !value.has_error())
    .then_some(value)
}

fn read_access(
    mut name: Node<'_>,
    work: &mut usize,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    while let Some(parent) = name.parent() {
        cancellation.check()?;
        if !charge(work, 1) {
            return Ok(false);
        }
        if matches!(
            parent.kind(),
            "parenthesized_expression"
                | "as_expression"
                | "non_null_expression"
                | "satisfies_expression"
        ) {
            let mut cursor = parent.walk();
            if parent
                .named_children(&mut cursor)
                .find(|node| !node.is_extra())
                != Some(name)
            {
                return Ok(false);
            }
            name = parent;
            continue;
        }
        return Ok(match parent.kind() {
            "arguments"
            | "return_statement"
            | "throw_statement"
            | "ternary_expression"
            | "binary_expression"
            | "export_specifier"
            | "array"
            | "template_substitution" => true,
            "object" => name.kind() == "shorthand_property_identifier",
            "call_expression" => parent.child_by_field_name("function") == Some(name),
            "member_expression" => parent.child_by_field_name("object") == Some(name),
            "subscript_expression" => {
                parent.child_by_field_name("object") == Some(name)
                    || parent.child_by_field_name("index") == Some(name)
            }
            "if_statement" | "while_statement" | "do_statement" => {
                parent.child_by_field_name("condition") == Some(name)
            }
            "unary_expression" => !has_token(parent, "delete"),
            "variable_declarator" | "pair" | "required_parameter" | "optional_parameter" => {
                parent.child_by_field_name("value") == Some(name)
            }
            "assignment_expression" | "augmented_assignment_expression" => {
                parent.child_by_field_name("right") == Some(name)
            }
            _ => false,
        });
    }
    Ok(false)
}
