//! Finds an instance slot initialized directly by its class constructor.

use super::*;

impl TypeScriptValueSyntax {
    /// Returns the class extent, the initializing member name and its assignment.
    ///
    /// The member use must share the instance receiver of a plain class method.
    ///
    /// # Errors
    /// Returns cancellation during the source scan.
    pub fn class_instance_assignment(
        &self,
        member: SourceSpan,
        bytes: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<(SourceSpan, SourceSpan, SourceSpan)>, AdapterError> {
        cancellation.check()?;
        let Some(key) = self.node(member) else {
            return Ok(None);
        };
        let Some(access) = key.parent() else {
            return Ok(None);
        };
        if this_member(access) != Some(key) {
            return Ok(None);
        }
        let Some(name) = bytes.get(key.byte_range()) else {
            return Ok(None);
        };
        if name == b"__proto__" || name.contains(&b'\\') {
            return Ok(None);
        }
        let mut current = access;
        let method = loop {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            let Some(parent) = current.parent() else {
                return Ok(None);
            };
            match parent.kind() {
                "method_definition" if parent.child_by_field_name("body") == Some(current) => {
                    break parent;
                }
                "method_definition"
                | "function_expression"
                | "function_declaration"
                | "generator_function"
                | "generator_function_declaration"
                | "class_static_block"
                | "class"
                | "class_declaration" => return Ok(None),
                _ => current = parent,
            }
        };
        let Some((class, body)) = (|| {
            let body = method.parent()?;
            let class = body.parent()?;
            (body.kind() == "class_body"
                && class.kind() == "class_declaration"
                && !has_token(method, "static"))
            .then_some((class, body))
        })() else {
            return Ok(None);
        };
        let mut cursor = class.walk();
        if class
            .named_children(&mut cursor)
            .any(|child| matches!(child.kind(), "class_heritage" | "decorator"))
        {
            return Ok(None);
        }
        let Some(constructor) = written_constructor(body, name, bytes, work, cancellation)? else {
            return Ok(None);
        };
        let Some(statements) = constructor.child_by_field_name("body") else {
            return Ok(None);
        };
        let Some((assignment, definition)) =
            initial_assignment(statements, name, bytes, work, cancellation)?
        else {
            return Ok(None);
        };
        if method == constructor && key != definition && key.start_byte() < assignment.end_byte() {
            return Ok(None);
        }
        Ok((|| {
            Some((
                self.span(class)?,
                self.span(definition)?,
                self.span(assignment)?,
            ))
        })())
    }
}

fn this_member(access: Node<'_>) -> Option<Node<'_>> {
    let receiver = access.child_by_field_name("object")?;
    let key = access.child_by_field_name("property")?;
    (access.kind() == "member_expression"
        && receiver.kind() == "this"
        && key.kind() == "property_identifier"
        && !has_token(access, "?.")
        && !has_token(access, "optional_chain"))
    .then_some(key)
}

fn written_constructor<'tree>(
    body: Node<'tree>,
    spelling: &[u8],
    bytes: &[u8],
    work: &mut usize,
    cancellation: &Cancellation,
) -> Result<Option<Node<'tree>>, AdapterError> {
    let mut constructor = None;
    let mut cursor = body.walk();
    for child in body
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra())
    {
        cancellation.check()?;
        if !charge(work, 1) {
            return Ok(None);
        }
        if has_token(child, "static") {
            continue;
        }
        let Some(key) = child.child_by_field_name("name") else {
            return Ok(None);
        };
        let Some(raw) = bytes.get(key.byte_range()) else {
            return Ok(None);
        };
        if raw.contains(&b'\\') {
            return Ok(None);
        }
        let name = match (key.kind(), raw) {
            ("property_identifier" | "private_property_identifier", name) => name,
            ("string", [open, middle @ .., close]) if open == close => middle,
            _ => return Ok(None),
        };
        if name == spelling {
            return Ok(None);
        }
        if name == b"constructor"
            && (child.kind() != "method_definition" || constructor.replace(child).is_some())
        {
            return Ok(None);
        }
    }
    Ok(constructor)
}

fn initial_assignment<'tree>(
    body: Node<'tree>,
    spelling: &[u8],
    bytes: &[u8],
    work: &mut usize,
    cancellation: &Cancellation,
) -> Result<Option<(Node<'tree>, Node<'tree>)>, AdapterError> {
    let mut source = None;
    let mut cursor = body.walk();
    for statement in body
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra())
    {
        cancellation.check()?;
        if !charge(work, 1) {
            return Ok(None);
        }
        let write = (|| {
            let assignment = statement.named_child(0)?;
            let access = assignment.child_by_field_name("left")?;
            let key = this_member(access)?;
            (statement.kind() == "expression_statement"
                && assignment.kind() == "assignment_expression"
                && has_token(assignment, "=")
                && bytes.get(key.byte_range()) == Some(spelling))
            .then_some((assignment, key))
        })();
        if let Some(write) = write {
            if source.replace(write).is_some() {
                return Ok(None);
            }
        } else if source.is_none() {
            // A preceding operation can supply the same slot or leave the constructor early.
            return Ok(None);
        }
    }
    Ok(source)
}
