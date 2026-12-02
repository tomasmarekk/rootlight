//! Finds source-backed Vitest setup selectors and written global installations.

use super::*;

/// The default configuration call and its single setup-file selector.
#[derive(Clone, Copy)]
pub struct TypeScriptVitestSetup {
    /// The callee that must resolve to Vitest's configuration entry point.
    pub configure: SourceSpan,
    /// The written quoted local path.
    pub path: SourceSpan,
    /// The optional written callee that computes the path.
    pub resolver: Option<SourceSpan>,
}

/// One plain top-level assignment to a property of the host global object.
#[derive(Clone, Copy)]
pub struct TypeScriptGlobalInstallation {
    /// The written global receiver token.
    pub receiver: SourceSpan,
    /// The written member name.
    pub name: SourceSpan,
    /// The extent of the entire assignment.
    pub assignment: SourceSpan,
    /// The written right-hand side.
    pub value: SourceSpan,
}

impl TypeScriptValueSyntax {
    /// Finds a single static setup file in a default Vitest configuration call.
    ///
    /// The caller still verifies the imported configuration helper and any local path resolver.
    ///
    /// # Errors
    /// Returns cancellation while traversing configuration syntax.
    pub fn vitest_setup(
        &self,
        source: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptVitestSetup>, AdapterError> {
        cancellation.check()?;
        let Some(TypeScriptDefaultValue::Expression { source: call, .. }) =
            self.default_value(work, cancellation)?
        else {
            return Ok(None);
        };
        Ok(self.vitest_setup_call(call, source))
    }

    fn vitest_setup_call(&self, call: SourceSpan, source: &[u8]) -> Option<TypeScriptVitestSetup> {
        let (configure, [config]) = bare_call(self.node(call)?)?;
        let [_, _, Some(test)] = object_values(config, source, &[b"resolve", b"define", b"test"])?
        else {
            return None;
        };
        let [Some(globals), _, Some(mut setup)] =
            object_values(test, source, &[b"globals", b"environment", b"setupFiles"])?
        else {
            return None;
        };
        if globals.kind() != "true" {
            return None;
        }
        if setup.kind() == "array" {
            [setup] = syntax_children(setup)?;
        }
        let (path, resolver) = if setup.kind() == "string" {
            (setup, None)
        } else {
            let (resolver, [path]) = bare_call(setup)?;
            (path, Some(self.span(resolver)?))
        };
        (path.kind() == "string").then_some(TypeScriptVitestSetup {
            configure: self.span(configure)?,
            path: self.span(path)?,
            resolver,
        })
    }

    /// Finds the imported resolver and directory operand of a transparent path helper.
    #[must_use]
    pub fn vitest_path_resolver(
        &self,
        declaration: SourceSpan,
        source: &[u8],
    ) -> Option<(SourceSpan, SourceSpan)> {
        let arrow = self.const_initializer(declaration)?;
        if arrow.kind() != "arrow_function" || has_token(arrow, "async") {
            return None;
        }
        let parameter = if let Some(parameters) = arrow.child_by_field_name("parameters") {
            let [required] = syntax_children(parameters)?;
            if required.kind() != "required_parameter"
                || required.child_by_field_name("value").is_some()
            {
                return None;
            }
            required.child_by_field_name("pattern")?
        } else {
            arrow.child_by_field_name("parameter")?
        };
        let (resolver, [directory, value]) = bare_call(arrow.child_by_field_name("body")?)?;
        let bytes = |node: Node<'_>| source.get(node.byte_range());
        (parameter.kind() == "identifier"
            && value.kind() == "identifier"
            && directory.kind() == "identifier"
            && bytes(directory)? == b"__dirname"
            && bytes(parameter)? != b"__dirname"
            && bytes(parameter)? != bytes(resolver)?
            && bytes(parameter)? == bytes(value)?)
        .then_some((self.span(resolver)?, self.span(directory)?))
    }

    /// Lists plain direct writes to the host global object in source order.
    ///
    /// # Errors
    /// Returns cancellation while traversing top-level syntax.
    pub fn global_installations(
        &self,
        source: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<Vec<TypeScriptGlobalInstallation>>, AdapterError> {
        let root = self.tree.root_node();
        let mut cursor = root.walk();
        let mut writes = Vec::new();
        for statement in root.named_children(&mut cursor) {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            if statement.kind() == "expression_statement"
                && let Some(write) = statement
                    .named_child(0)
                    .and_then(|assignment| self.global_installation(assignment, source))
            {
                writes
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                writes.push(write);
            }
        }
        Ok(Some(writes))
    }

    fn global_installation(
        &self,
        assignment: Node<'_>,
        source: &[u8],
    ) -> Option<TypeScriptGlobalInstallation> {
        if assignment.kind() != "assignment_expression" || !has_token(assignment, "=") {
            return None;
        }
        let access = assignment.child_by_field_name("left")?;
        if access.kind() != "member_expression" || has_token(access, "?.") {
            return None;
        }
        let receiver = access.child_by_field_name("object")?;
        let name = access.child_by_field_name("property")?;
        (receiver.kind() == "identifier"
            && matches!(
                source.get(receiver.byte_range())?,
                b"global" | b"globalThis"
            )
            && name.kind() == "property_identifier")
            .then_some(TypeScriptGlobalInstallation {
                receiver: self.span(receiver)?,
                name: self.span(name)?,
                assignment: self.span(assignment)?,
                value: self.span(assignment.child_by_field_name("right")?)?,
            })
    }
}

fn object_values<'tree, const N: usize>(
    object: Node<'tree>,
    source: &[u8],
    allowed: &[&[u8]; N],
) -> Option<[Option<Node<'tree>>; N]> {
    if object.kind() != "object" {
        return None;
    }
    let mut values = [None; N];
    let mut cursor = object.walk();
    for field in object
        .named_children(&mut cursor)
        .filter(|field| !field.is_extra())
    {
        if field.kind() != "pair" {
            return None;
        }
        let key = field.child_by_field_name("key")?;
        let key = match (key.kind(), source.get(key.byte_range())?) {
            ("property_identifier", key) => key,
            ("string", [b'\'' | b'"', key @ .., b'\'' | b'"']) => key,
            _ => return None,
        };
        let index = allowed.iter().position(|allowed| *allowed == key)?;
        let value = field.child_by_field_name("value")?;
        if values[index].replace(value).is_some() {
            return None;
        }
    }
    Some(values)
}

fn bare_call<const N: usize>(call: Node<'_>) -> Option<(Node<'_>, [Node<'_>; N])> {
    if call.kind() != "call_expression" || has_token(call, "?.") {
        return None;
    }
    let callee = call.child_by_field_name("function")?;
    (callee.kind() == "identifier").then_some((
        callee,
        syntax_children(call.child_by_field_name("arguments")?)?,
    ))
}

fn syntax_children<'tree, const N: usize>(node: Node<'tree>) -> Option<[Node<'tree>; N]> {
    let mut cursor = node.walk();
    let mut children = node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    let mut result = [node; N];
    for slot in &mut result {
        *slot = children.next()?;
    }
    children.next().is_none().then_some(result)
}
