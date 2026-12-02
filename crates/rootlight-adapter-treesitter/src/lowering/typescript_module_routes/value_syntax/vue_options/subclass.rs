//! Locates a reviewed constructor's written option installation and subclass.

use super::*;

/// Written source participating in an option-based subclass factory.
pub struct TypeScriptSubclassOptionFactory {
    /// Assignment installing the factory on the constructor binding.
    pub installation: SourceSpan,
    /// Function that receives the written options.
    pub factory: SourceSpan,
    /// Assignment supplying those options to the returned constructor.
    pub options: SourceSpan,
    /// Returned subclass function.
    pub subclass: SourceSpan,
    /// Direct instance initialization inside the subclass.
    pub initializer: SourceSpan,
}

impl TypeScriptValueSyntax {
    /// Checks that a directly selected import forwards the exact source binding.
    ///
    /// The caller can supply a module binding token or the enclosing function.
    ///
    /// # Errors
    /// Returns cancellation before inspecting the written argument.
    pub fn forwards_vue_constructor(
        &self,
        call: SourceSpan,
        module_binding: Option<SourceSpan>,
        enclosing_function: Option<SourceSpan>,
        bytes: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<bool, AdapterError> {
        cancellation.check()?;
        let Some(binding) = (|| {
            let call = self.node(call)?;
            let argument = bare_call_argument(call)?;
            let statement = call.parent()?.parent()?;
            let supplied = match (module_binding, enclosing_function) {
                (Some(binding), None) if statement.kind() == "program" => {
                    let name = self.node(binding)?;
                    (name.kind() == "identifier" && name.parent()?.kind() == "import_clause")
                        .then_some(name)?
                }
                (None, Some(owner)) => {
                    let owner = self.written_function(owner)?;
                    (Some(statement) == owner.child_by_field_name("body"))
                        .then(|| first_parameter(owner))??
                }
                _ => return None,
            };
            (bytes.get(argument.byte_range())? == bytes.get(supplied.byte_range())?)
                .then(|| self.span(supplied))?
        })() else {
            return Ok(false);
        };
        if enclosing_function.is_some() {
            self.unchanged_parameter(binding, bytes, work, cancellation)
        } else {
            Ok(true)
        }
    }

    /// Finds the installed subclass factory and its authored options flow.
    ///
    /// # Errors
    /// Returns cancellation during the written body scans.
    pub fn installed_vue_option_factory(
        &self,
        declaration: SourceSpan,
        bytes: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptSubclassOptionFactory>, AdapterError> {
        let Some((function, parameter)) = self
            .written_function(declaration)
            .and_then(|function| Some((function, first_parameter(function)?)))
        else {
            return Ok(None);
        };
        let Some((receiver, parameter)) =
            bytes.get(parameter.byte_range()).zip(self.span(parameter))
        else {
            return Ok(None);
        };
        if !self.unchanged_parameter(parameter, bytes, work, cancellation)? {
            return Ok(None);
        }
        let Some(body) = function.child_by_field_name("body") else {
            return Ok(None);
        };
        let mut writer = None;
        let mut cursor = body.walk();
        for statement in body
            .named_children(&mut cursor)
            .filter(|child| !child.is_extra())
        {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            if let Some((site, value)) = member_assignment(statement, receiver, b"extend", bytes)
                && writer.replace((site, value)).is_some()
            {
                return Ok(None);
            }
        }
        let Some((installation, factory)) = writer else {
            return Ok(None);
        };
        if factory.kind() != "function_expression" || has_token(factory, "async") {
            return Ok(None);
        }
        let Some((function_body, parameter)) = factory
            .child_by_field_name("body")
            .zip(first_parameter(factory))
        else {
            return Ok(None);
        };
        let Some(supplied) = bytes.get(parameter.byte_range()) else {
            return Ok(None);
        };
        let Some(parameter) = self.span(parameter) else {
            return Ok(None);
        };
        let default =
            initial_empty_default(function_body, supplied, bytes).and_then(|node| self.span(node));
        if !self.unchanged_parameter_except(parameter, bytes, default, work, cancellation)? {
            return Ok(None);
        }
        let mut cursor = function_body.walk();
        let body = function_body
            .named_children(&mut cursor)
            .filter(|child| !child.is_extra())
            .collect::<Vec<_>>();
        if !charge(work, body.len()) {
            return Ok(None);
        }
        let Some(name) = body
            .last()
            .filter(|row| row.kind() == "return_statement")
            .and_then(|row| only_written_child(*row))
            .filter(|node| node.kind() == "identifier")
            .and_then(|node| bytes.get(node.byte_range()))
        else {
            return Ok(None);
        };
        let mut subclass = None;
        let mut options = None;
        for statement in body {
            cancellation.check()?;
            if let Some(value) = written_constant(statement, name, bytes)
                && subclass.replace(value).is_some()
            {
                return Ok(None);
            }
            if let Some((assignment, value)) = member_assignment(statement, name, b"options", bytes)
            {
                let Some(args) = value
                    .child_by_field_name("arguments")
                    .filter(|_| value.kind() == "call_expression")
                else {
                    return Ok(None);
                };
                let mut cursor = args.walk();
                let mut args = args
                    .named_children(&mut cursor)
                    .filter(|node| !node.is_extra());
                if !args
                    .next()
                    .is_some_and(|node| member_selector(node, b"options", bytes).is_some())
                    || !args.next().is_some_and(|node| {
                        node.kind() == "identifier"
                            && bytes.get(node.byte_range()) == Some(supplied)
                    })
                    || args.next().is_some()
                    || options.replace(assignment).is_some()
                {
                    return Ok(None);
                }
            }
        }
        let Some((subclass, options)) = subclass.zip(options) else {
            return Ok(None);
        };
        if subclass.end_byte() > options.start_byte() {
            return Ok(None);
        }
        Ok((|| {
            let initializer = subclass_initializer(subclass, bytes)?;
            Some(TypeScriptSubclassOptionFactory {
                installation: self.span(installation)?,
                factory: self.span(factory)?,
                options: self.span(options)?,
                subclass: self.span(subclass)?,
                initializer: self.span(initializer)?,
            })
        })())
    }

    fn written_function(&self, source: SourceSpan) -> Option<Node<'_>> {
        let mut node = self.node(source)?;
        if node.kind() == "export_statement" {
            node = node.child_by_field_name("declaration")?;
        }
        (node.kind() == "function_declaration" && !has_token(node, "async")).then_some(node)
    }
}

fn first_parameter(function: Node<'_>) -> Option<Node<'_>> {
    let parameters = function.child_by_field_name("parameters")?;
    let mut cursor = parameters.walk();
    for parameter in parameters
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra())
    {
        if parameter.kind() != "required_parameter"
            || parameter.child_by_field_name("value").is_some()
        {
            return None;
        }
        let pattern = parameter.child_by_field_name("pattern")?;
        if pattern.kind() != "this" {
            return (pattern.kind() == "identifier").then_some(pattern);
        }
    }
    None
}

fn bare_call_argument(call: Node<'_>) -> Option<Node<'_>> {
    if call.kind() != "call_expression"
        || call.child_by_field_name("function")?.kind() != "identifier"
        || has_token(call, "optional_chain")
        || has_token(call, "?.")
    {
        return None;
    }
    let statement = call.parent()?;
    let argument = only_written_child(call.child_by_field_name("arguments")?)?;
    (statement.kind() == "expression_statement"
        && only_written_child(statement) == Some(call)
        && argument.kind() == "identifier")
        .then_some(argument)
}

pub(super) fn member_selector<'a>(access: Node<'a>, name: &[u8], bytes: &[u8]) -> Option<Node<'a>> {
    if access.kind() != "member_expression"
        || has_token(access, "optional_chain")
        || has_token(access, "?.")
    {
        return None;
    }
    let receiver = access.child_by_field_name("object")?;
    let key = access.child_by_field_name("property")?;
    (key.kind() == "property_identifier" && bytes.get(key.byte_range())? == name)
        .then_some(receiver)
}

fn member_assignment<'a>(
    statement: Node<'a>,
    root: &[u8],
    key: &[u8],
    bytes: &[u8],
) -> Option<(Node<'a>, Node<'a>)> {
    let assignment = only_written_child(statement)?;
    if statement.kind() != "expression_statement"
        || assignment.kind() != "assignment_expression"
        || !has_token(assignment, "=")
    {
        return None;
    }
    let target = member_selector(assignment.child_by_field_name("left")?, key, bytes)?;
    let value = assignment.child_by_field_name("right")?;
    (target.kind() == "identifier" && bytes.get(target.byte_range())? == root)
        .then_some((assignment, value))
}

fn written_constant<'a>(statement: Node<'a>, name: &[u8], bytes: &[u8]) -> Option<Node<'a>> {
    if statement.kind() != "lexical_declaration" || !has_token(statement, "const") {
        return None;
    }
    let declarator = only_written_child(statement)?;
    let written = declarator.child_by_field_name("name")?;
    if written.kind() != "identifier" || bytes.get(written.byte_range())? != name {
        return None;
    }
    let mut value = declarator.child_by_field_name("value")?;
    while matches!(value.kind(), "as_expression" | "parenthesized_expression") {
        value = value.named_child(0)?;
    }
    (value.kind() == "function_expression" && !has_token(value, "async")).then_some(value)
}

fn initial_empty_default<'tree>(
    body: Node<'tree>,
    name: &[u8],
    bytes: &[u8],
) -> Option<Node<'tree>> {
    let mut cursor = body.walk();
    let statement = body
        .named_children(&mut cursor)
        .find(|node| !node.is_extra())?;
    let assignment = only_written_child(statement)?;
    let left = assignment.child_by_field_name("left")?;
    let right = assignment.child_by_field_name("right")?;
    let original = right.child_by_field_name("left")?;
    let empty = right.child_by_field_name("right")?;
    (statement.kind() == "expression_statement"
        && assignment.kind() == "assignment_expression"
        && has_token(assignment, "=")
        && left.kind() == "identifier"
        && bytes.get(left.byte_range())? == name
        && right.kind() == "binary_expression"
        && has_token(right, "||")
        && original.kind() == "identifier"
        && bytes.get(original.byte_range())? == name
        && empty.kind() == "object"
        && empty.named_child_count() == 0)
        .then_some(left)
}

fn subclass_initializer<'a>(subclass: Node<'a>, bytes: &[u8]) -> Option<Node<'a>> {
    let pass = first_parameter(subclass)?;
    let body = subclass.child_by_field_name("body")?;
    let stmt = only_written_child(body)?;
    let call = only_written_child(stmt)?;
    if stmt.kind() != "expression_statement"
        || call.kind() != "call_expression"
        || has_token(call, "optional_chain")
        || has_token(call, "?.")
    {
        return None;
    }
    let object = member_selector(call.child_by_field_name("function")?, b"_init", bytes)?;
    let argument = only_written_child(call.child_by_field_name("arguments")?)?;
    (object.kind() == "this"
        && argument.kind() == "identifier"
        && bytes.get(argument.byte_range())? == bytes.get(pass.byte_range())?)
    .then_some(call)
}
