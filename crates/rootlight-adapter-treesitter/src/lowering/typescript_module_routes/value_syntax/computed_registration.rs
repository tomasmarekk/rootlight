//! Finds computed property installations and copies controlled by written array keys.

use std::collections::BTreeSet;

use super::*;

/// A computed invocation under an array's written iteration callback.
pub struct TypeScriptComputedIteration {
    /// The lexical receiver use.
    pub receiver: SourceSpan,
    /// The exact key operand.
    pub key: SourceSpan,
    /// The iteration parameter read by the key operand.
    pub parameter: SourceSpan,
    /// The written array binding use.
    pub iterable: SourceSpan,
}

/// The indexed property assignment in an iteration callback.
pub struct TypeScriptComputedRegistration {
    /// The receiver passed to the registration function, or returned by the subclass factory.
    pub receiver: SourceSpan,
    /// The object supplying the property in a forwarding assignment.
    pub base: Option<SourceSpan>,
    /// The written value or forwarded property.
    pub value: SourceSpan,
    /// The written array used by the registration.
    pub iterable: SourceSpan,
    /// The exact callback parameter declaration.
    pub parameter: SourceSpan,
    /// The assignment's complete extent.
    pub assignment: SourceSpan,
}

impl TypeScriptValueSyntax {
    /// Finds a lexical computed call within a direct iteration callback.
    ///
    /// # Errors
    /// Returns cancellation during the written ancestry scan.
    pub fn computed_iteration_call(
        &self,
        operand: SourceSpan,
        bytes: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptComputedIteration>, AdapterError> {
        let Some((mut current, receiver, key)) = (|| {
            let at = self.node(operand)?;
            let call = at.parent()?;
            (call.kind() == "call_expression"
                && !optional(call)
                && call.child_by_field_name("function") == Some(at))
            .then_some((call, computed_parts(at)?))
            .map(|(call, (receiver, key))| (call, receiver, key))
        })() else {
            return Ok(None);
        };
        while let Some(parent) = current.parent() {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            if matches!(parent.kind(), "function_expression" | "arrow_function") {
                let Some((iterable, callback, parameter)) = parent
                    .parent()
                    .and_then(|arguments| arguments.parent())
                    .and_then(|call| iteration(call, bytes))
                else {
                    return Ok(None);
                };
                if callback != parent || !same_name(key, parameter, bytes) {
                    return Ok(None);
                }
                let Some(declaration) = self.span(parameter) else {
                    return Ok(None);
                };
                if !self.unchanged_parameter(declaration, bytes, work, cancellation)? {
                    return Ok(None);
                }
                return Ok((|| {
                    Some(TypeScriptComputedIteration {
                        receiver: self.span(receiver)?,
                        key: self.span(key)?,
                        parameter: self.span(parameter)?,
                        iterable: self.span(iterable)?,
                    })
                })());
            }
            if matches!(
                parent.kind(),
                "function_declaration" | "method_definition" | "class" | "class_declaration"
            ) {
                return Ok(None);
            }
            current = parent;
        }
        Ok(None)
    }

    /// Returns the direct imported root and exact call of a const subclass binding.
    #[must_use]
    pub fn const_subclass_factory(
        &self,
        declaration: SourceSpan,
        bytes: &[u8],
    ) -> Option<(SourceSpan, SourceSpan)> {
        let call = self.const_initializer(declaration)?;
        let member = call.child_by_field_name("function")?;
        let root = member.child_by_field_name("object")?;
        let key = member.child_by_field_name("property")?;
        (call.kind() == "call_expression"
            && !optional(call)
            && member.kind() == "member_expression"
            && !optional(member)
            && root.kind() == "identifier"
            && bytes.get(key.byte_range())? == b"extend")
            .then_some((self.span(call)?, self.span(root)?))
    }

    /// Checks the physical declaration of a directly exported const binding.
    #[must_use]
    pub fn directly_exported_const(&self, declaration: SourceSpan) -> bool {
        self.const_initializer(declaration).is_some()
            && self
                .node(declaration)
                .and_then(|row| row.parent())
                .and_then(|row| row.parent())
                .is_some_and(|export| {
                    export.kind() == "export_statement"
                        && export.parent() == Some(self.tree.root_node())
                })
    }

    /// Reads all written string elements of a const array with no insertion or elision.
    ///
    /// # Errors
    /// Returns cancellation during traversal of the array elements.
    pub fn const_iteration_keys(
        &self,
        declaration: SourceSpan,
        bytes: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<BTreeSet<String>>, AdapterError> {
        let Some(mut array) = self.const_initializer(declaration) else {
            return Ok(None);
        };
        while let Some(value) = crate::query_pack::ecmascript::transparent_value(array) {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            array = value;
        }
        if array.kind() != "array" {
            return Ok(None);
        }
        let mut keys = BTreeSet::new();
        let mut slot_has_value = false;
        let mut cursor = array.walk();
        for row in array
            .children(&mut cursor)
            .filter(|child| !child.is_extra())
        {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            match row.kind() {
                "[" | "]" => (),
                "," if slot_has_value => slot_has_value = false,
                "string" if !slot_has_value => {
                    let Some(key) = super::returned_objects::plain_key(row, bytes)
                        .and_then(|name| std::str::from_utf8(name).ok())
                    else {
                        return Ok(None);
                    };
                    if !keys.insert(key.to_owned()) {
                        return Ok(None);
                    }
                    slot_has_value = true;
                }
                _ => return Ok(None),
            }
        }
        Ok((!keys.is_empty()).then_some(keys))
    }

    /// Finds an authored callable installed for each key of one iteration.
    ///
    /// # Errors
    /// Returns cancellation during the written scope scan.
    pub fn computed_callable_installation(
        &self,
        function: SourceSpan,
        bytes: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptComputedRegistration>, AdapterError> {
        let Some(node) = self
            .node(function)
            .and_then(|node| {
                if node.kind() == "export_statement" {
                    node.child_by_field_name("declaration")
                } else {
                    Some(node)
                }
            })
            .filter(|node| node.kind() == "function_declaration")
        else {
            return Ok(None);
        };
        let Some(parameter) = self
            .span(node)
            .and_then(|span| self.positional_parameter(span, 0))
            .and_then(|span| self.node(span))
        else {
            return Ok(None);
        };
        self.computed_registration(node, parameter, None, bytes, work, cancellation)
    }

    /// Finds the base's computed properties copied onto the written returned subclass.
    ///
    /// # Errors
    /// Returns cancellation during the written scope scan.
    pub fn computed_subclass_copy(
        &self,
        function: SourceSpan,
        bytes: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptComputedRegistration>, AdapterError> {
        let Some((function, body)) = self
            .node(function)
            .and_then(|function| Some((function, function.child_by_field_name("body")?)))
        else {
            return Ok(None);
        };
        let mut cursor = body.walk();
        let Some(last) = body
            .named_children(&mut cursor)
            .filter(|node| !node.is_extra())
            .last()
        else {
            return Ok(None);
        };
        let Some(ret) = only_child(last)
            .filter(|node| last.kind() == "return_statement" && node.kind() == "identifier")
        else {
            return Ok(None);
        };
        let mut base = None;
        let mut cursor = body.walk();
        for statement in body
            .named_children(&mut cursor)
            .filter(|node| !node.is_extra())
        {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            let Some(name) = (|| {
                let binding = only_child(statement)?;
                let name = binding.child_by_field_name("name")?;
                let init = binding.child_by_field_name("value")?;
                (statement.kind() == "lexical_declaration"
                    && has_token(statement, "const")
                    && name.kind() == "identifier"
                    && init.kind() == "this")
                    .then_some(name)
            })() else {
                continue;
            };
            if base.replace(name).is_some() {
                return Ok(None);
            }
        }
        let Some(base) = base else { return Ok(None) };
        self.computed_registration(function, ret, Some(base), bytes, work, cancellation)
    }

    fn computed_registration(
        &self,
        function: Node<'_>,
        receiver: Node<'_>,
        base: Option<Node<'_>>,
        bytes: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptComputedRegistration>, AdapterError> {
        let Some(body) = function
            .child_by_field_name("body")
            .filter(|node| node.kind() == "statement_block")
        else {
            return Ok(None);
        };
        let mut cursor = body.walk();
        let mut found = None;
        for statement in body
            .named_children(&mut cursor)
            .filter(|node| !node.is_extra())
        {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            let Some((iterable, parameter, assignment, target, value)) = (|| {
                let call = only_child(statement)?;
                let (iterable, callback, parameter) = iteration(call, bytes)?;
                let inner = callback.child_by_field_name("body")?;
                let assignment = only_child(only_child(inner)?)?;
                let left = assignment.child_by_field_name("left")?;
                let value = assignment.child_by_field_name("right")?;
                let (target, index) = computed_parts(left)?;
                (statement.kind() == "expression_statement"
                    && inner.kind() == "statement_block"
                    && assignment.kind() == "assignment_expression"
                    && has_token(assignment, "=")
                    && same_name(target, receiver, bytes)
                    && same_name(index, parameter, bytes))
                .then_some((iterable, parameter, assignment, target, value))
            })() else {
                continue;
            };
            let copied = if let Some(source) = base {
                let Some((read, index)) = computed_parts(value) else {
                    continue;
                };
                if !same_name(read, source, bytes) || !same_name(index, parameter, bytes) {
                    continue;
                }
                self.span(read)
            } else {
                if !matches!(value.kind(), "function_expression" | "arrow_function")
                    || value.has_error()
                {
                    continue;
                }
                None
            };
            if found.is_some() {
                return Ok(None);
            }
            found = (|| {
                Some(TypeScriptComputedRegistration {
                    receiver: self.span(target)?,
                    base: copied,
                    value: self.span(value)?,
                    iterable: self.span(iterable)?,
                    parameter: self.span(parameter)?,
                    assignment: self.span(assignment)?,
                })
            })();
        }
        Ok(found)
    }
}

fn computed_parts(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let receiver = node.child_by_field_name("object")?;
    let key = node.child_by_field_name("index")?;
    (node.kind() == "subscript_expression"
        && !optional(node)
        && receiver.kind() == "identifier"
        && key.kind() == "identifier")
        .then_some((receiver, key))
}

fn iteration<'tree>(
    call: Node<'tree>,
    bytes: &[u8],
) -> Option<(Node<'tree>, Node<'tree>, Node<'tree>)> {
    let member = call.child_by_field_name("function")?;
    let iterable = member.child_by_field_name("object")?;
    let method = member.child_by_field_name("property")?;
    let callback = only_child(call.child_by_field_name("arguments")?)?;
    if call.kind() != "call_expression"
        || optional(call)
        || member.kind() != "member_expression"
        || optional(member)
        || iterable.kind() != "identifier"
        || bytes.get(method.byte_range())? != b"forEach"
        || !matches!(callback.kind(), "function_expression" | "arrow_function")
        || callback.has_error()
    {
        return None;
    }
    let parameter = if let Some(parameter) = callback.child_by_field_name("parameter") {
        parameter
    } else {
        only_child(callback.child_by_field_name("parameters")?)?.child_by_field_name("pattern")?
    };
    (parameter.kind() == "identifier").then_some((iterable, callback, parameter))
}

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    let mut children = node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

fn same_name(left: Node<'_>, right: Node<'_>, bytes: &[u8]) -> bool {
    left.kind() == "identifier"
        && right.kind() == "identifier"
        && bytes.get(left.byte_range()) == bytes.get(right.byte_range())
}

fn optional(node: Node<'_>) -> bool {
    has_token(node, "?.") || has_token(node, "optional_chain")
}
