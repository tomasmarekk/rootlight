//! Finds literal callable elements and written accessor forwarding routes.

use super::{returned_objects::plain_key, *};

/// A fixed array index read through a named property of a lexical receiver.
pub struct TypeScriptIndexedProperty {
    /// The lexical receiver name.
    pub receiver: SourceSpan,
    /// The exact named member token.
    pub property: SourceSpan,
    /// The index written in the call operand.
    pub index: usize,
}

/// A named call passing one particular written lexical value.
pub struct TypeScriptForwardedArgument {
    /// The invocation's complete extent.
    pub call: SourceSpan,
    /// Its bare callee.
    pub callee: SourceSpan,
    /// The exact argument read.
    pub value: SourceSpan,
    /// Its position in the written argument list.
    pub position: usize,
}

/// The registration of a property on an object returned by a factory.
pub struct TypeScriptReturnedPropertyRegistration {
    /// The written helper invocation and value passed to it.
    pub argument: TypeScriptForwardedArgument,
    /// The local object declaration.
    pub object: SourceSpan,
    /// Its use as the registration's first argument.
    pub receiver: SourceSpan,
    /// Its use as the returned value of the enclosing factory.
    pub returned: SourceSpan,
    /// The written registration key.
    pub key: SourceSpan,
}

impl TypeScriptValueSyntax {
    /// Finds a non-optional property element operand at a decimal index.
    #[must_use]
    pub fn indexed_property_call(
        &self,
        operand: SourceSpan,
        bytes: &[u8],
    ) -> Option<TypeScriptIndexedProperty> {
        let written = self.node(operand)?;
        let invocation = written.parent()?;
        let member = written.child_by_field_name("object")?;
        let receiver = member.child_by_field_name("object")?;
        let property = member.child_by_field_name("property")?;
        let index = written.child_by_field_name("index")?;
        let digits = bytes.get(index.byte_range())?;
        if written.kind() != "subscript_expression"
            || member.kind() != "member_expression"
            || receiver.kind() != "identifier"
            || property.kind() != "property_identifier"
            || index.kind() != "number"
            || digits.is_empty()
            || !digits.iter().all(u8::is_ascii_digit)
            || invocation.kind() != "call_expression"
            || invocation.child_by_field_name("function") != Some(written)
            || [written, member, invocation]
                .iter()
                .any(|node| optional(*node))
        {
            return None;
        }
        Some(TypeScriptIndexedProperty {
            receiver: self.span(receiver)?,
            property: self.span(property)?,
            index: std::str::from_utf8(digits).ok()?.parse().ok()?,
        })
    }

    /// Finds the first lexical argument of a direct const factory initializer.
    #[must_use]
    pub fn array_factory_initializer(
        &self,
        declaration: SourceSpan,
    ) -> Option<TypeScriptForwardedArgument> {
        let call = self.const_initializer(declaration)?;
        let (callee, arguments) = bare_invocation(call)?;
        let mut cursor = arguments.walk();
        let value = arguments
            .named_children(&mut cursor)
            .find(|node| !node.is_extra())?;
        (value.kind() == "identifier").then_some(TypeScriptForwardedArgument {
            call: self.span(call)?,
            callee: self.span(callee)?,
            value: self.span(value)?,
            position: 0,
        })
    }

    /// Selects one written callable at the fixed position of a const array literal.
    ///
    /// # Errors
    /// Returns cancellation during the element scan.
    pub fn const_array_callable(
        &self,
        declaration: SourceSpan,
        index: usize,
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<SourceSpan>, AdapterError> {
        let Some(array) = self
            .const_initializer(declaration)
            .filter(|node| node.kind() == "array")
        else {
            return Ok(None);
        };
        let mut slot = 0;
        let mut cursor = array.walk();
        for element in array.children(&mut cursor).filter(|node| !node.is_extra()) {
            cancellation.check()?;
            if !charge(work, 1) || element.kind() == "spread_element" {
                return Ok(None);
            }
            if element.kind() == "," {
                if slot == index {
                    return Ok(None);
                }
                slot += 1;
            } else if element.is_named() && slot == index {
                return Ok(
                    (matches!(element.kind(), "arrow_function" | "function_expression")
                        && !element.has_error())
                    .then(|| self.span(element))
                    .flatten(),
                );
            }
        }
        Ok(None)
    }

    /// Returns the lexical name at a written function's parameter position.
    #[must_use]
    pub fn positional_parameter(
        &self,
        function: SourceSpan,
        position: usize,
    ) -> Option<SourceSpan> {
        self.span(positional_parameter(self.node(function)?, position)?)
    }

    /// Finds an unchanged parameter forwarded in a terminal factory call.
    ///
    /// # Errors
    /// Returns cancellation during the native body and argument scans.
    pub fn forwards_array_parameter(
        &self,
        function: SourceSpan,
        parameter: SourceSpan,
        bytes: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptForwardedArgument>, AdapterError> {
        let Some(call) =
            self.terminal_factory_value(function, &["call_expression"], work, cancellation)?
        else {
            return Ok(None);
        };
        let Some((callee, arguments)) = bare_invocation(call) else {
            return Ok(None);
        };
        let Some(name) = self.node(parameter) else {
            return Ok(None);
        };
        let mut cursor = arguments.walk();
        let mut result = None;
        for (position, argument) in arguments
            .named_children(&mut cursor)
            .filter(|node| !node.is_extra())
            .enumerate()
        {
            cancellation.check()?;
            if !charge(work, 1) || argument.kind() == "spread_element" {
                return Ok(None);
            }
            if same_name(argument, name, bytes) {
                if result.is_some() {
                    return Ok(None);
                }
                result = self.forwarded_argument(call, callee, argument, position);
            }
        }
        Ok(result)
    }

    fn forwarded_argument(
        &self,
        call: Node<'_>,
        callee: Node<'_>,
        argument: Node<'_>,
        position: usize,
    ) -> Option<TypeScriptForwardedArgument> {
        Some(TypeScriptForwardedArgument {
            call: self.span(call)?,
            callee: self.span(callee)?,
            value: self.span(argument)?,
            position,
        })
    }

    /// Finds a written accessor registration on an exact returned object.
    ///
    /// # Errors
    /// Returns cancellation while traversing the top-level factory statements.
    pub fn returned_property_registration(
        &self,
        function: SourceSpan,
        parameter: SourceSpan,
        property: &[u8],
        bytes: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptReturnedPropertyRegistration>, AdapterError> {
        let Some((body, returned, input)) = (|| {
            let body = self.node(function)?.child_by_field_name("body")?;
            let mut cursor = body.walk();
            let last = body
                .named_children(&mut cursor)
                .filter(|node| !node.is_extra())
                .last()?;
            let returned = only_child(last)?;
            (body.kind() == "statement_block"
                && last.kind() == "return_statement"
                && returned.kind() == "identifier")
                .then_some((body, returned, self.node(parameter)?))
        })() else {
            return Ok(None);
        };
        let mut cursor = body.walk();
        let mut declared = None;
        let mut matched = None;
        for statement in body
            .named_children(&mut cursor)
            .filter(|node| !node.is_extra())
        {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            if statement.kind() == "lexical_declaration"
                && has_token(statement, "const")
                && let Some(declaration) = only_child(statement)
                && let Some(name) = declaration.child_by_field_name("name")
                && same_name(name, returned, bytes)
                && declaration
                    .child_by_field_name("value")
                    .is_some_and(|value| {
                        value.kind() == "object"
                            && only_child(value).is_none()
                            && value.named_child_count() == 0
                    })
            {
                if declared.replace(declaration).is_some() {
                    return Ok(None);
                }
            }
            if statement.kind() != "expression_statement" || declared.is_none() {
                continue;
            }
            let Some(expression) = only_child(statement) else {
                continue;
            };
            let mut pending = vec![expression];
            while let Some(call) = pending.pop() {
                cancellation.check()?;
                if !charge(work, 1) {
                    return Ok(None);
                }
                let Some((callee, arguments)) = bare_invocation(call) else {
                    continue;
                };
                let mut arguments_cursor = arguments.walk();
                let mut args = arguments
                    .named_children(&mut arguments_cursor)
                    .filter(|node| !node.is_extra());
                if let (Some(receiver), Some(key), Some(value)) =
                    (args.next(), args.next(), args.next())
                    && same_name(receiver, returned, bytes)
                    && plain_key(key, bytes) == Some(property)
                    && same_name(value, input, bytes)
                {
                    if matched.is_some() {
                        return Ok(None);
                    }
                    matched =
                        self.forwarded_argument(call, callee, value, 2)
                            .and_then(|argument| {
                                Some(TypeScriptReturnedPropertyRegistration {
                                    argument,
                                    object: self.span(declared?)?,
                                    receiver: self.span(receiver)?,
                                    returned: self.span(returned)?,
                                    key: self.span(key)?,
                                })
                            });
                }
                let mut nested = arguments.walk();
                for argument in arguments
                    .named_children(&mut nested)
                    .filter(|node| !node.is_extra())
                {
                    if !charge(work, 1) {
                        return Ok(None);
                    }
                    if argument.kind() == "call_expression" {
                        pending.push(argument);
                    }
                }
            }
        }
        Ok(matched)
    }
}

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    let mut parts = node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    let first = parts.next()?;
    parts.next().is_none().then_some(first)
}

fn optional(node: Node<'_>) -> bool {
    has_token(node, "?.") || has_token(node, "optional_chain")
}

fn bare_invocation(call: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let callee = call.child_by_field_name("function")?;
    let args = call.child_by_field_name("arguments")?;
    (call.kind() == "call_expression" && callee.kind() == "identifier" && !optional(call))
        .then_some((callee, args))
}

fn same_name(left: Node<'_>, right: Node<'_>, bytes: &[u8]) -> bool {
    left.kind() == "identifier"
        && right.kind() == "identifier"
        && bytes.get(left.byte_range()) == bytes.get(right.byte_range())
}

/// An accessor whose written getter can return a specified parameter.
pub struct TypeScriptAccessorParameter {
    /// The exact property registration call.
    pub registration: SourceSpan,
    /// The source reference to the standard Object binding.
    pub builtin: SourceSpan,
    /// The written instance argument.
    pub receiver: SourceSpan,
    /// The written key argument.
    pub key: SourceSpan,
    /// The authored getter function.
    pub getter: SourceSpan,
    /// The relevant read of the value parameter.
    pub value: SourceSpan,
}

impl TypeScriptValueSyntax {
    /// Finds a written getter expansion from an exact parameter of an accessor installer.
    ///
    /// The caller checks the receiver, key, value and standard library bindings.
    ///
    /// # Errors
    /// Returns cancellation during the statement and getter scans.
    pub fn accessor_parameter(
        &self,
        function: SourceSpan,
        value_parameter: SourceSpan,
        bytes: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptAccessorParameter>, AdapterError> {
        let Some((function, value)) = self.node(function).zip(self.node(value_parameter)) else {
            return Ok(None);
        };
        let Some(receiver_parameter) = positional_parameter(function, 0) else {
            return Ok(None);
        };
        let Some(key_parameter) = positional_parameter(function, 1) else {
            return Ok(None);
        };
        let Some(body) = function
            .child_by_field_name("body")
            .filter(|node| node.kind() == "statement_block")
        else {
            return Ok(None);
        };
        let mut cursor = body.walk();
        let mut matches = None;
        for statement in body
            .named_children(&mut cursor)
            .filter(|node| !node.is_extra())
        {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            if statement.kind() != "expression_statement" {
                continue;
            }
            let Some((call, object, receiver, key, descriptor)) = (|| {
                let call = only_child(statement)?;
                let callee = call.child_by_field_name("function")?;
                let object = callee.child_by_field_name("object")?;
                let method = callee.child_by_field_name("property")?;
                let arguments = call.child_by_field_name("arguments")?;
                if call.kind() != "call_expression"
                    || callee.kind() != "member_expression"
                    || optional(call)
                    || optional(callee)
                    || object.kind() != "identifier"
                    || bytes.get(object.byte_range())? != b"Object"
                    || method.kind() != "property_identifier"
                    || bytes.get(method.byte_range())? != b"defineProperty"
                {
                    return None;
                }
                let mut args_cursor = arguments.walk();
                let mut args = arguments
                    .named_children(&mut args_cursor)
                    .filter(|node| !node.is_extra());
                let (receiver, key, descriptor) = (args.next()?, args.next()?, args.next()?);
                (args.next().is_none()
                    && same_name(receiver, receiver_parameter, bytes)
                    && same_name(key, key_parameter, bytes)
                    && descriptor.kind() == "object")
                    .then_some((call, object, receiver, key, descriptor))
            })() else {
                continue;
            };
            let Some(getter) = written_getter(descriptor, bytes, work, cancellation)? else {
                continue;
            };
            let Some(read) = getter_value(getter, value, bytes, work, cancellation)? else {
                continue;
            };
            if matches.is_some() {
                return Ok(None);
            }
            matches = (|| {
                Some(TypeScriptAccessorParameter {
                    registration: self.span(call)?,
                    builtin: self.span(object)?,
                    receiver: self.span(receiver)?,
                    key: self.span(key)?,
                    getter: self.span(getter)?,
                    value: self.span(read)?,
                })
            })();
        }
        Ok(matches)
    }
}

fn positional_parameter(function: Node<'_>, position: usize) -> Option<Node<'_>> {
    if let Some(parameter) = function.child_by_field_name("parameter") {
        return (position == 0 && parameter.kind() == "identifier").then_some(parameter);
    }
    let parameters = function.child_by_field_name("parameters")?;
    let mut cursor = parameters.walk();
    let mut parts = parameters
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra());
    for parameter in parts.by_ref().take(position) {
        if !matches!(
            parameter.kind(),
            "required_parameter" | "optional_parameter"
        ) || parameter.child_by_field_name("pattern")?.kind() == "rest_pattern"
        {
            return None;
        }
    }
    parts
        .next()?
        .child_by_field_name("pattern")
        .filter(|node| node.kind() == "identifier")
}

fn written_getter<'tree>(
    descriptor: Node<'tree>,
    bytes: &[u8],
    work: &mut usize,
    cancellation: &Cancellation,
) -> Result<Option<Node<'tree>>, AdapterError> {
    let mut cursor = descriptor.walk();
    let mut getter = None;
    for property in descriptor
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra())
    {
        cancellation.check()?;
        if !charge(work, 1) || property.kind() != "pair" {
            return Ok(None);
        }
        let Some(key) = property
            .child_by_field_name("key")
            .and_then(|key| plain_key(key, bytes))
        else {
            return Ok(None);
        };
        if key == b"get" {
            let Some(value) = property.child_by_field_name("value").filter(|value| {
                matches!(value.kind(), "arrow_function" | "function_expression")
                    && !has_token(*value, "async")
                    && !value.has_error()
            }) else {
                return Ok(None);
            };
            if getter.replace(value).is_some() {
                return Ok(None);
            }
        }
    }
    Ok(getter)
}

fn getter_value<'tree>(
    getter: Node<'tree>,
    parameter: Node<'tree>,
    bytes: &[u8],
    work: &mut usize,
    cancellation: &Cancellation,
) -> Result<Option<Node<'tree>>, AdapterError> {
    let Some(body) = getter.child_by_field_name("body") else {
        return Ok(None);
    };
    if body.kind() != "statement_block" {
        return Ok(named_alternative(body, parameter, bytes));
    }
    let mut cursor = body.walk();
    let Some(last) = body
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra())
        .last()
    else {
        return Ok(None);
    };
    let Some(value) = only_child(last).filter(|_| last.kind() == "return_statement") else {
        return Ok(None);
    };
    if let Some(read) = named_alternative(value, parameter, bytes) {
        return Ok(Some(read));
    }
    let mut cursor = body.walk();
    let mut read = None;
    for statement in body
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra())
    {
        cancellation.check()?;
        if !charge(work, 1) {
            return Ok(None);
        }
        if statement.kind() != "lexical_declaration" || !has_token(statement, "const") {
            continue;
        }
        let Some(binding) = only_child(statement) else {
            continue;
        };
        let Some(name) = binding.child_by_field_name("name") else {
            continue;
        };
        if named_alternative(value, name, bytes).is_none() {
            continue;
        }
        let Some(initializer) = binding.child_by_field_name("value") else {
            return Ok(None);
        };
        if read.is_some() {
            return Ok(None);
        }
        read = named_alternative(initializer, parameter, bytes);
    }
    Ok(read)
}

fn named_alternative<'tree>(
    expression: Node<'tree>,
    name: Node<'tree>,
    bytes: &[u8],
) -> Option<Node<'tree>> {
    if same_name(expression, name, bytes) {
        return Some(expression);
    }
    if expression.kind() != "ternary_expression" {
        return None;
    }
    let condition = expression.child_by_field_name("condition")?;
    if condition.kind() != "false"
        && let Some(consequence) = expression.child_by_field_name("consequence")
        && same_name(consequence, name, bytes)
    {
        return Some(consequence);
    }
    let alternative = expression.child_by_field_name("alternative")?;
    (condition.kind() != "true" && same_name(alternative, name, bytes)).then_some(alternative)
}
