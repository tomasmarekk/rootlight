//! Finds callable values passed to a written callback parameter and stored by a lexical assignment.

use super::*;

/// A lexical assignment reading a parameter of an authored inline callback.
pub struct TypeScriptCapturedCallbackAssignment {
    /// The complete assignment to the outer binding.
    pub assignment: SourceSpan,
    /// The exact parameter name read by the assignment.
    pub value: SourceSpan,
    /// The written declaration of that callback parameter.
    pub parameter: SourceSpan,
    /// The authored inline callback source.
    pub callback: SourceSpan,
    /// The written operation receiving the callback.
    pub factory_call: SourceSpan,
    /// The bare factory callee.
    pub factory_callee: SourceSpan,
    /// Position of the inline callback in the caller's written arguments.
    pub callback_index: usize,
    /// Position of the assigned value in the callback's written parameters.
    pub parameter_index: usize,
}

/// One authored callable supplied by a direct callback invocation.
pub struct TypeScriptSuppliedCallbackValue {
    /// The factory's written invocation of its parameter.
    pub invocation: SourceSpan,
    /// The written callable argument.
    pub callable: SourceSpan,
    /// The exact factory parameter read by the invocation.
    pub parameter_use: SourceSpan,
    /// The factory callback parameter declaration.
    pub parameter: SourceSpan,
}

impl TypeScriptValueSyntax {
    /// Finds the bare value read by a written non-null assertion in call position.
    #[must_use]
    pub fn asserted_call_binding(&self, operand: SourceSpan) -> Option<SourceSpan> {
        let written = self.node(operand)?;
        let invocation = written.parent()?;
        if written.kind() != "non_null_expression"
            || invocation.kind() != "call_expression"
            || invocation.child_by_field_name("function") != Some(written)
            || has_token(invocation, "optional_chain")
            || has_token(invocation, "?.")
        {
            return None;
        }
        let name = selected_child(written)?;
        (name.kind() == "identifier")
            .then(|| self.span(name))
            .flatten()
    }

    /// Finds the only assignment to an uninitialized lexical let binding.
    ///
    /// # Errors
    /// Returns cancellation during the lexical scope scan.
    pub fn captured_callback_write(
        &self,
        declaration: SourceSpan,
        bytes: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<SourceSpan>, AdapterError> {
        Ok(self
            .sole_lexical_assignment(declaration, bytes, work, cancellation, |write| {
                let assignment = write.parent()?;
                let value = assignment.child_by_field_name("right")?;
                (assignment.kind() == "assignment_expression"
                    && has_token(assignment, "=")
                    && assignment.child_by_field_name("left") == Some(write)
                    && assignment.parent()?.kind() == "expression_statement"
                    && value.kind() == "identifier")
                    .then_some(value)
            })?
            .and_then(|(initializer, write, _)| {
                initializer.is_none().then(|| self.span(write)).flatten()
            }))
    }

    /// Finds the inline callback and the exact positions of a captured assignment.
    ///
    /// The caller checks both sides against their original lexical bindings.
    ///
    /// # Errors
    /// Returns cancellation during the source and argument scans.
    pub fn captured_callback_assignment(
        &self,
        write: SourceSpan,
        bytes: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptCapturedCallbackAssignment>, AdapterError> {
        let Some((assignment, value, spelling)) = (|| {
            let name = self.node(write)?;
            let assignment = name.parent()?;
            let value = assignment.child_by_field_name("right")?;
            if name.kind() != "identifier"
                || assignment.kind() != "assignment_expression"
                || !has_token(assignment, "=")
                || assignment.child_by_field_name("left") != Some(name)
                || value.kind() != "identifier"
            {
                return None;
            }
            Some((assignment, value, bytes.get(value.byte_range())?))
        })() else {
            return Ok(None);
        };
        let mut current = assignment;
        while let Some(parent) = current.parent() {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            if matches!(current.kind(), "arrow_function" | "function_expression")
                && parent.kind() == "arguments"
            {
                let Some(function) = parent
                    .parent()
                    .filter(|row| row.kind() == "call_expression")
                else {
                    return Ok(None);
                };
                if has_token(function, "optional_chain") || has_token(function, "?.") {
                    return Ok(None);
                }
                let Some(callee) = function
                    .child_by_field_name("function")
                    .filter(|row| row.kind() == "identifier")
                else {
                    return Ok(None);
                };
                let Some((parameter, parameter_index)) =
                    callback_parameter(current, spelling, bytes, work, cancellation)?
                else {
                    return Ok(None);
                };
                let Some(callback_index) = argument_position(parent, current, work, cancellation)?
                else {
                    return Ok(None);
                };
                return Ok((|| {
                    Some(TypeScriptCapturedCallbackAssignment {
                        assignment: self.span(assignment)?,
                        value: self.span(value)?,
                        parameter: self.span(parameter)?,
                        callback: self.span(current)?,
                        factory_call: self.span(function)?,
                        factory_callee: self.span(callee)?,
                        callback_index,
                        parameter_index,
                    })
                })());
            }
            current = parent;
        }
        Ok(None)
    }

    /// Finds a written callable passed to the factory's unmodified callback parameter.
    ///
    /// # Errors
    /// Returns cancellation while traversing the factory's written body.
    pub fn supplied_callback_value(
        &self,
        factory: SourceSpan,
        positions: (usize, usize),
        bytes: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptSuppliedCallbackValue>, AdapterError> {
        let Some(function) = self.node(factory).filter(|node| {
            matches!(
                node.kind(),
                "function_declaration" | "function_expression" | "arrow_function"
            ) && !node.has_error()
        }) else {
            return Ok(None);
        };
        let Some(parameter) = parameter_at(function, positions.0) else {
            return Ok(None);
        };
        let Some((source, name)) = self.span(parameter).zip(bytes.get(parameter.byte_range()))
        else {
            return Ok(None);
        };
        if !self.unchanged_parameter(source, bytes, work, cancellation)? {
            return Ok(None);
        }
        let Some(body) = function.child_by_field_name("body") else {
            return Ok(None);
        };
        let mut candidate = None;
        let mut cursor = body.walk();
        for statement in body
            .named_children(&mut cursor)
            .filter(|node| !node.is_extra())
        {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            let call = match statement.kind() {
                "expression_statement" | "return_statement" => selected_child(statement),
                "lexical_declaration" | "variable_declaration" => selected_child(statement)
                    .and_then(|declarator| declarator.child_by_field_name("value")),
                _ => None,
            };
            let Some(call) = call.filter(|node| node.kind() == "call_expression") else {
                continue;
            };
            let Some(operand) = call.child_by_field_name("function").filter(|node| {
                node.kind() == "identifier" && bytes.get(node.byte_range()) == Some(name)
            }) else {
                continue;
            };
            if has_token(call, "optional_chain") || has_token(call, "?.") || candidate.is_some() {
                return Ok(None);
            }
            let Some(arguments) = call.child_by_field_name("arguments") else {
                return Ok(None);
            };
            let Some(argument) = callable_argument(arguments, positions.1, work, cancellation)?
            else {
                return Ok(None);
            };
            candidate = (|| {
                Some(TypeScriptSuppliedCallbackValue {
                    invocation: self.span(call)?,
                    callable: self.span(argument)?,
                    parameter_use: self.span(operand)?,
                    parameter: source,
                })
            })();
        }
        Ok(candidate)
    }
}

fn selected_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    let mut children = node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

fn bare_parameter(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() == "identifier" {
        return Some(node);
    }
    if node.kind() != "required_parameter" || node.child_by_field_name("value").is_some() {
        return None;
    }
    node.child_by_field_name("pattern")
        .filter(|child| child.kind() == "identifier")
}

fn callback_parameter<'tree>(
    function: Node<'tree>,
    name: &[u8],
    bytes: &[u8],
    work: &mut usize,
    cancellation: &Cancellation,
) -> Result<Option<(Node<'tree>, usize)>, AdapterError> {
    if let Some(parameter) = function.child_by_field_name("parameter") {
        return Ok(bare_parameter(parameter)
            .filter(|value| bytes.get(value.byte_range()) == Some(name))
            .map(|value| (value, 0)));
    }
    let Some(parameters) = function.child_by_field_name("parameters") else {
        return Ok(None);
    };
    let mut selected = None;
    let mut cursor = parameters.walk();
    for (index, parameter) in parameters
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra())
        .enumerate()
    {
        cancellation.check()?;
        if !charge(work, 1) {
            return Ok(None);
        }
        let Some(parameter) = bare_parameter(parameter) else {
            return Ok(None);
        };
        if bytes.get(parameter.byte_range()) == Some(name)
            && selected.replace((parameter, index)).is_some()
        {
            return Ok(None);
        }
    }
    Ok(selected)
}

fn parameter_at(function: Node<'_>, index: usize) -> Option<Node<'_>> {
    if let Some(parameter) = function.child_by_field_name("parameter") {
        return (index == 0).then(|| bare_parameter(parameter)).flatten();
    }
    let parameters = function.child_by_field_name("parameters")?;
    let mut cursor = parameters.walk();
    for (position, parameter) in parameters
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra())
        .enumerate()
    {
        let parameter = bare_parameter(parameter)?;
        if position == index {
            return Some(parameter);
        }
    }
    None
}

fn argument_position<'tree>(
    arguments: Node<'tree>,
    value: Node<'tree>,
    work: &mut usize,
    cancellation: &Cancellation,
) -> Result<Option<usize>, AdapterError> {
    let mut cursor = arguments.walk();
    for (index, argument) in arguments
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra())
        .enumerate()
    {
        cancellation.check()?;
        if !charge(work, 1) || argument.kind() == "spread_element" {
            return Ok(None);
        }
        if argument == value {
            return Ok(Some(index));
        }
    }
    Ok(None)
}

fn callable_argument<'tree>(
    arguments: Node<'tree>,
    wanted: usize,
    work: &mut usize,
    cancellation: &Cancellation,
) -> Result<Option<Node<'tree>>, AdapterError> {
    let mut cursor = arguments.walk();
    for (index, argument) in arguments
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra())
        .enumerate()
    {
        cancellation.check()?;
        if !charge(work, 1) || argument.kind() == "spread_element" {
            return Ok(None);
        }
        if index == wanted {
            return Ok(
                (matches!(argument.kind(), "arrow_function" | "function_expression")
                    && !argument.has_error())
                .then_some(argument),
            );
        }
    }
    Ok(None)
}
