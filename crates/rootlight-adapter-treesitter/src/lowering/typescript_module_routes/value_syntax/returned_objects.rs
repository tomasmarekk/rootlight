//! Selects a written callable through immediate destructuring of a factory return.

use super::*;

/// A property of a freshly returned object with a written callable value.
pub struct TypeScriptReturnedCallableMember {
    /// The physical property key in the returned object.
    pub property: SourceSpan,
    /// The written value of the selected property.
    pub value: TypeScriptMemberCallableValue,
}

/// A written object method, function value, or direct factory invocation.
pub enum TypeScriptMemberCallableValue {
    /// A written function body or method in the object-producing source.
    Body {
        /// Full source extent of the function or method.
        callable: SourceSpan,
        /// Name of the selected local function declaration, when applicable.
        definition: Option<SourceSpan>,
    },
    /// A bare call that supplies the property's function value.
    Invocation {
        /// The exact callee name in the factory invocation.
        callee: SourceSpan,
    },
}

impl TypeScriptValueSyntax {
    /// Returns the property selector and bare factory callee of one const binding element.
    #[must_use]
    pub fn destructured_factory(&self, binding: SourceSpan) -> Option<(SourceSpan, SourceSpan)> {
        let (key, call) = self.destructuring(binding)?;
        let callee = call.child_by_field_name("function")?;
        if call.kind() != "call_expression"
            || has_token(call, "?.")
            || callee.kind() != "identifier"
        {
            return None;
        }
        Some((self.span(key)?, self.span(callee)?))
    }

    /// Finds the base read in an object destructuring initializer with a direct receiver.
    ///
    /// The caller validates the lexical binding of the receiver.
    ///
    /// # Errors
    /// Returns cancellation during the receiver walk.
    pub fn destructured_input(
        &self,
        binding: SourceSpan,
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<SourceSpan>, AdapterError> {
        let Some((_, mut operand)) = self.destructuring(binding) else {
            return Ok(None);
        };
        while operand.kind() == "member_expression" {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            let Some(receiver) = operand.child_by_field_name("object") else {
                return Ok(None);
            };
            operand = receiver;
        }
        if operand.kind() == "call_expression" && !has_token(operand, "?.") {
            let Some(callee) = operand.child_by_field_name("function") else {
                return Ok(None);
            };
            operand = callee;
        }
        Ok((operand.kind() == "identifier")
            .then(|| self.span(operand))
            .flatten())
    }

    fn destructuring(&self, binding: SourceSpan) -> Option<(Node<'_>, Node<'_>)> {
        let written = self.node(binding)?;
        let key = match written.kind() {
            "shorthand_property_identifier_pattern" => written,
            "identifier" if written.parent()?.kind() == "pair_pattern" => {
                let pair = written.parent()?;
                if pair.child_by_field_name("value") != Some(written) {
                    return None;
                }
                pair.child_by_field_name("key")?
            }
            "pair_pattern" => {
                if written.child_by_field_name("value")?.kind() != "identifier" {
                    return None;
                }
                written.child_by_field_name("key")?
            }
            _ => return None,
        };
        let element = if matches!(written.parent()?.kind(), "pair_pattern") {
            written.parent()?
        } else {
            written
        };
        let pattern = element.parent()?;
        let declaration = pattern.parent()?;
        let statement = declaration.parent()?;
        if pattern.kind() != "object_pattern"
            || declaration.kind() != "variable_declarator"
            || declaration.child_by_field_name("name") != Some(pattern)
            || statement.kind() != "lexical_declaration"
            || !has_token(statement, "const")
        {
            return None;
        }
        Some((key, declaration.child_by_field_name("value")?))
    }

    /// Reads a plain selector from a supported object binding element.
    #[must_use]
    pub fn destructured_selector<'source>(
        &self,
        selector: SourceSpan,
        source: &'source [u8],
    ) -> Option<&'source str> {
        std::str::from_utf8(plain_key(self.node(selector)?, source)?).ok()
    }

    /// Checks that a top-level module function cannot be reassigned from its lexical scope.
    ///
    /// An authenticated initializer read may accompany the function declaration.
    ///
    /// # Errors
    /// Returns cancellation during the name and scope scan.
    pub fn immutable_module_factory(
        &self,
        declaration: SourceSpan,
        initializer: Option<SourceSpan>,
        source: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<bool, AdapterError> {
        let Some((root, name)) = (|| {
            let function = self.node(declaration)?;
            let name = function.child_by_field_name("name")?;
            let parent = function.parent()?;
            let root = self.tree.root_node();
            (function.kind() == "function_declaration"
                && (parent == root
                    || (parent.kind() == "export_statement" && parent.parent() == Some(root))))
            .then_some((root, name))
        })() else {
            return Ok(false);
        };
        let mut cursor = root.walk();
        let module = root
            .named_children(&mut cursor)
            .any(|statement| matches!(statement.kind(), "import_statement" | "export_statement"));
        if !module {
            return Ok(false);
        }
        let read = if let Some(initializer) = initializer {
            let Some(read) = self.node(initializer).filter(|read| {
                read.kind() == "identifier"
                    && read.parent().is_some_and(|parent| {
                        parent.kind() == "variable_declarator"
                            && parent.child_by_field_name("value") == Some(*read)
                    })
            }) else {
                return Ok(false);
            };
            Some(read)
        } else {
            None
        };
        immutable_binding(root, name, read, source, work, cancellation)
    }

    /// Finds the exact callee in a factory that returns another bare invocation.
    ///
    /// The caller verifies both lexical function bindings before consuming the
    /// forwarded object.
    ///
    /// # Errors
    /// Returns cancellation during the source scan.
    pub fn forwarded_object_factory(
        &self,
        factory: SourceSpan,
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<SourceSpan>, AdapterError> {
        let Some(call) =
            self.terminal_factory_value(factory, &["call_expression"], work, cancellation)?
        else {
            return Ok(None);
        };
        Ok(call
            .child_by_field_name("function")
            .filter(|callee| callee.kind() == "identifier" && !has_token(call, "?."))
            .and_then(|callee| self.span(callee)))
    }

    /// Selects one exact callable property from a declaration's terminal fresh object return.
    ///
    /// # Errors
    /// Returns cancellation during the source and ownership scans.
    pub fn returned_callable_member(
        &self,
        factory: SourceSpan,
        selector: &str,
        source: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptReturnedCallableMember>, AdapterError> {
        let Some(object) = self.terminal_factory_value(factory, &["object"], work, cancellation)?
        else {
            return Ok(None);
        };
        let Some(factory) = self.node(factory) else {
            return Ok(None);
        };
        let Some((property, value)) =
            select_property(object, selector.as_bytes(), source, work, cancellation)?
        else {
            return Ok(None);
        };
        let Some(key) = self.span(property) else {
            return Ok(None);
        };
        let selected = match value.kind() {
            "method_definition" => {
                self.span(value)
                    .map(|callable| TypeScriptMemberCallableValue::Body {
                        callable,
                        definition: None,
                    })
            }
            "call_expression" => value
                .child_by_field_name("function")
                .filter(|callee| callee.kind() == "identifier" && !has_token(value, "?."))
                .and_then(|callee| self.span(callee))
                .map(|callee| TypeScriptMemberCallableValue::Invocation { callee }),
            _ => self
                .written_callable_value(factory, value, source, work, cancellation)?
                .map(
                    |(callable, definition)| TypeScriptMemberCallableValue::Body {
                        callable,
                        definition,
                    },
                ),
        };
        Ok(selected.map(|value| TypeScriptReturnedCallableMember {
            property: key,
            value,
        }))
    }
}

/// A callable returned by a factory whose plain parameter selects between two bodies.
pub struct TypeScriptBooleanFactoryReturn {
    /// The runtime slot of the typed parameter.
    pub argument: usize,
    /// The parameter's written name and its use as the return selector.
    pub selector: [SourceSpan; 2],
    /// The exact false and true callable extents.
    pub alternatives: [SourceSpan; 2],
}

impl TypeScriptValueSyntax {
    /// Finds a unique returned callable literal or a proven local function declaration.
    ///
    /// # Errors
    /// Returns cancellation during the source and ownership scans.
    pub fn returned_callable(
        &self,
        factory: SourceSpan,
        source: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<(SourceSpan, Option<SourceSpan>)>, AdapterError> {
        let Some(value) = self.terminal_factory_value(
            factory,
            &["arrow_function", "function_expression", "identifier"],
            work,
            cancellation,
        )?
        else {
            return Ok(None);
        };
        let Some(factory) = self.node(factory) else {
            return Ok(None);
        };
        self.written_callable_value(factory, value, source, work, cancellation)
    }

    /// Finds two written function literals selected by an unchanged boolean parameter.
    ///
    /// A caller must separately establish the exact literal or omitted argument.
    ///
    /// # Errors
    /// Returns cancellation during the parameter and ownership scans.
    pub fn returned_boolean_callable(
        &self,
        factory: SourceSpan,
        source: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptBooleanFactoryReturn>, AdapterError> {
        let Some(ternary) =
            self.terminal_factory_value(factory, &["ternary_expression"], work, cancellation)?
        else {
            return Ok(None);
        };
        let Some(factory) = self.node(factory) else {
            return Ok(None);
        };
        let Some((condition, parameters, yes, no)) = (|| {
            let condition = ternary.child_by_field_name("condition")?;
            let parameters = factory.child_by_field_name("parameters")?;
            let yes = ternary.child_by_field_name("consequence")?;
            let no = ternary.child_by_field_name("alternative")?;
            (condition.kind() == "identifier" && callable_literal(yes) && callable_literal(no))
                .then_some((condition, parameters, yes, no))
        })() else {
            return Ok(None);
        };
        let Some(spelling) = source.get(condition.byte_range()) else {
            return Ok(None);
        };
        let mut selected = None;
        let mut cursor = parameters.walk();
        for (index, parameter) in parameters
            .named_children(&mut cursor)
            .filter(|child| !child.is_extra())
            .enumerate()
        {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            let Some(name) = parameter.child_by_field_name("pattern") else {
                return Ok(None);
            };
            if name.kind() != "identifier" || source.get(name.byte_range()) == Some(b"this") {
                return Ok(None);
            }
            if source.get(name.byte_range()) == Some(spelling)
                && (parameter.child_by_field_name("value").is_some()
                    || selected.replace((index, name)).is_some())
            {
                return Ok(None);
            }
        }
        let Some((argument, name)) = selected else {
            return Ok(None);
        };
        if !immutable_binding(factory, name, Some(condition), source, work, cancellation)? {
            return Ok(None);
        }
        Ok((|| {
            Some(TypeScriptBooleanFactoryReturn {
                argument,
                selector: [self.span(name)?, self.span(condition)?],
                alternatives: [self.span(no)?, self.span(yes)?],
            })
        })())
    }

    /// Reads one boolean literal argument or the omission of that runtime slot.
    ///
    /// # Errors
    /// Returns cancellation while scanning the written argument list.
    pub fn boolean_factory_argument(
        &self,
        callee: SourceSpan,
        argument: usize,
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<(bool, SourceSpan)>, AdapterError> {
        let Some((call, arguments)) = (|| {
            let name = self.node(callee)?;
            let call = name.parent()?;
            let arguments = call.child_by_field_name("arguments")?;
            (call.kind() == "call_expression"
                && call.child_by_field_name("function") == Some(name)
                && !has_token(call, "?."))
            .then_some((call, arguments))
        })() else {
            return Ok(None);
        };
        let mut cursor = arguments.walk();
        for (index, value) in arguments
            .named_children(&mut cursor)
            .filter(|child| !child.is_extra())
            .enumerate()
        {
            cancellation.check()?;
            if !charge(work, 1) || value.kind() == "spread_element" {
                return Ok(None);
            }
            if index == argument {
                return Ok(match value.kind() {
                    "true" => self.span(value).map(|source| (true, source)),
                    "false" => self.span(value).map(|source| (false, source)),
                    _ => None,
                });
            }
        }
        Ok(self.span(call).map(|source| (false, source)))
    }

    fn written_callable_value(
        &self,
        factory: Node<'_>,
        value: Node<'_>,
        source: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<(SourceSpan, Option<SourceSpan>)>, AdapterError> {
        if callable_literal(value) {
            return Ok(self.span(value).map(|callable| (callable, None)));
        }
        Ok(local_function(factory, value, source, work, cancellation)?
            .and_then(|(callable, name)| Some((self.span(callable)?, Some(self.span(name)?)))))
    }
}

fn callable_literal(value: Node<'_>) -> bool {
    matches!(value.kind(), "arrow_function" | "function_expression")
        && value.child_by_field_name("body").is_some()
}

pub(super) fn plain_key<'a>(node: Node<'_>, source: &'a [u8]) -> Option<&'a [u8]> {
    let bytes = source.get(node.byte_range())?;
    if bytes.contains(&b'\\') {
        return None;
    }
    let raw = match node.kind() {
        "property_identifier"
        | "shorthand_property_identifier"
        | "shorthand_property_identifier_pattern" => bytes,
        "string" => {
            let [opening, text @ .., closing] = bytes else {
                return None;
            };
            if opening != closing || !matches!(opening, b'\'' | b'"') {
                return None;
            }
            text
        }
        _ => return None,
    };
    (raw != b"__proto__").then_some(raw)
}

fn select_property<'tree>(
    object: Node<'tree>,
    selector: &[u8],
    source: &[u8],
    work: &mut usize,
    cancellation: &Cancellation,
) -> Result<Option<(Node<'tree>, Node<'tree>)>, AdapterError> {
    let mut keys = BTreeSet::new();
    let mut selected = None;
    let mut cursor = object.walk();
    for field in object
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra())
    {
        cancellation.check()?;
        if !charge(work, 1) {
            return Ok(None);
        }
        let (key, value) = match field.kind() {
            "shorthand_property_identifier" => (field, field),
            "method_definition"
                if field.child_by_field_name("body").is_some()
                    && !has_token(field, "get")
                    && !has_token(field, "set") =>
            {
                let Some(name) = field.child_by_field_name("name") else {
                    return Ok(None);
                };
                (name, field)
            }
            "pair" => {
                let Some(key) = field.child_by_field_name("key") else {
                    return Ok(None);
                };
                let Some(value) = field.child_by_field_name("value") else {
                    return Ok(None);
                };
                (key, value)
            }
            _ => return Ok(None),
        };
        let Some(spelling) = plain_key(key, source) else {
            return Ok(None);
        };
        if !keys.insert(spelling) {
            return Ok(None);
        }
        if spelling == selector {
            selected = Some((key, value));
        }
    }
    Ok(selected)
}

fn local_function<'tree>(
    factory: Node<'tree>,
    choice: Node<'tree>,
    source: &[u8],
    work: &mut usize,
    cancellation: &Cancellation,
) -> Result<Option<(Node<'tree>, Node<'tree>)>, AdapterError> {
    if !matches!(
        choice.kind(),
        "identifier" | "shorthand_property_identifier"
    ) {
        return Ok(None);
    }
    let Some(spelling) = source.get(choice.byte_range()) else {
        return Ok(None);
    };
    if spelling.contains(&b'\\') {
        return Ok(None);
    }
    let Some(body) = factory.child_by_field_name("body") else {
        return Ok(None);
    };
    let mut candidate = None;
    let mut cursor = body.walk();
    for statement in body.named_children(&mut cursor) {
        cancellation.check()?;
        if !charge(work, 1) {
            return Ok(None);
        }
        if statement.kind() == "function_declaration"
            && let Some(name) = statement.child_by_field_name("name")
            && source.get(name.byte_range()) == Some(spelling)
            && (statement.child_by_field_name("body").is_none()
                || candidate.replace((statement, name)).is_some())
        {
            return Ok(None);
        }
    }
    let Some((function, name)) = candidate else {
        return Ok(None);
    };

    Ok(
        immutable_binding(factory, name, Some(choice), source, work, cancellation)?
            .then_some((function, name)),
    )
}

fn binding_identifier(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "identifier" | "shorthand_property_identifier" | "shorthand_property_identifier_pattern"
    )
}

fn declarative_shadow(
    node: Node<'_>,
    spelling: &[u8],
    source: &[u8],
    work: &mut usize,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let parameter_named = |parameter: Node<'_>| {
        let identifier = parameter
            .child_by_field_name("pattern")
            .unwrap_or(parameter);
        identifier.kind() == "identifier" && source.get(identifier.byte_range()) == Some(spelling)
    };
    if node
        .child_by_field_name("parameter")
        .is_some_and(parameter_named)
    {
        return Ok(true);
    }
    let Some(parameters) = node.child_by_field_name("parameters") else {
        return Ok(false);
    };
    let mut cursor = parameters.walk();
    for parameter in parameters.named_children(&mut cursor) {
        cancellation.check()?;
        if !charge(work, 1) {
            return Ok(false);
        }
        if parameter_named(parameter) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn immutable_binding(
    scope: Node<'_>,
    name: Node<'_>,
    returned: Option<Node<'_>>,
    source: &[u8],
    work: &mut usize,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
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
        if binding_identifier(node)
            && let Some(text) = source.get(node.byte_range())
        {
            if text == b"eval" || text.contains(&b'\\') {
                return Ok(false);
            }
            if text == spelling
                && node != name
                && Some(node) != returned
                && !node.parent().is_some_and(|parent| {
                    (parent.kind() == "call_expression"
                        && parent.child_by_field_name("function") == Some(node))
                        || matches!(parent.kind(), "arguments" | "export_specifier")
                        || (parent.kind() == "import_specifier"
                            && parent.child_by_field_name("name") == Some(node)
                            && parent.child_by_field_name("alias").is_some())
                })
            {
                return Ok(false);
            }
        }
        // A bare parameter shadows the outer binding inside the nested callable.
        // Never skip the declaration name, computed key, or outer scope's parameters.
        let skip = node != scope
            && matches!(
                node.kind(),
                "arrow_function"
                    | "function_expression"
                    | "function_declaration"
                    | "generator_function"
                    | "generator_function_declaration"
            )
            && !node.child_by_field_name("name").is_some_and(|name| {
                source
                    .get(name.byte_range())
                    .is_some_and(|name| name == spelling || name.contains(&b'\\'))
            })
            && declarative_shadow(node, spelling, source, work, cancellation)?;
        if !skip && cursor.goto_first_child() {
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
