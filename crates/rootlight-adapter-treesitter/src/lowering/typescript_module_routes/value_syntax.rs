//! Reads exact runtime import and export syntax from an admitted TypeScript source.

use super::*;
use std::ops::ControlFlow;
use tree_sitter::{Node, ParseOptions, Tree};

mod assigned_callables;
mod callable_alternatives;
mod captured_callables;
mod class_fields;
mod computed_registration;
mod indexed_accessors;
mod queued_calls;
mod returned_objects;
mod vitest_setup;
mod vue_options;

pub use assigned_callables::TypeScriptAssignedCallable;
pub use captured_callables::{
    TypeScriptCapturedCallbackAssignment, TypeScriptSuppliedCallbackValue,
};
pub use computed_registration::{TypeScriptComputedIteration, TypeScriptComputedRegistration};
pub use indexed_accessors::{
    TypeScriptAccessorParameter, TypeScriptForwardedArgument, TypeScriptIndexedProperty,
    TypeScriptReturnedPropertyRegistration,
};
pub use queued_calls::TypeScriptQueuedCall;
pub use returned_objects::{
    TypeScriptBooleanFactoryReturn, TypeScriptMemberCallableValue, TypeScriptReturnedCallableMember,
};
pub use vitest_setup::{TypeScriptGlobalInstallation, TypeScriptVitestSetup};
pub use vue_options::{TypeScriptOptionMember, TypeScriptSubclassOptionFactory};

/// The written operand of one unambiguous default export.
#[derive(Clone, Copy)]
pub enum TypeScriptDefaultValue {
    /// A directly written name, with optional erased assertions.
    Identifier(SourceSpan),
    /// A named class or function declaration with a written implementation.
    Declaration {
        /// The declaration extent in its export statement.
        source: SourceSpan,
        /// The written name token.
        name: SourceSpan,
    },
    /// The exact value expression, with an optional directly called factory name.
    Expression {
        /// The physical operand extent.
        source: SourceSpan,
        /// A bare callee from the expression's outermost call.
        factory: Option<SourceSpan>,
    },
}

/// Runtime import syntax for an exact local binding.
#[derive(Clone, Copy)]
pub enum TypeScriptValueImport {
    /// The default binding of a static import.
    Default(SourceSpan),
    /// The named binding of a static import.
    Named {
        /// The complete written import statement.
        statement: SourceSpan,
        /// The remote name token.
        name: SourceSpan,
    },
    /// The namespace binding of a static import.
    Namespace(SourceSpan),
}

impl TypeScriptValueImport {
    /// Returns the complete written import statement.
    #[must_use]
    pub fn statement(self) -> SourceSpan {
        match self {
            Self::Default(statement)
            | Self::Named { statement, .. }
            | Self::Namespace(statement) => statement,
        }
    }
}

/// The written spans of a top-level assignment to a nested named member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypeScriptNestedMemberWrite {
    /// The bare root binding read by the assignment.
    pub receiver: SourceSpan,
    /// The first written property name after the root.
    pub qualifier: SourceSpan,
    /// The final property name written by the assignment.
    pub name: SourceSpan,
    /// The complete assignment expression.
    pub assignment: SourceSpan,
    /// The written value expression.
    pub value: SourceSpan,
    /// The exact function extent when the value directly installs an anonymous callable.
    pub callable: Option<SourceSpan>,
}

/// A clean native parse tied to one already authenticated TypeScript file.
pub struct TypeScriptValueSyntax {
    file: FileId,
    tree: Tree,
}

impl TypeScriptModuleRoutes<'_> {
    /// Parses only the exact observed module source under the supplied work budget.
    ///
    /// # Errors
    /// Returns cancellation or a grammar initialization failure.
    pub fn value_syntax(
        &self,
        bytes: &[u8],
        jsx: bool,
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptValueSyntax>, AdapterError> {
        cancellation.check()?;
        if !charge(work, bytes.len().div_ceil(256))
            || rootlight_ids::content_hash(bytes) != self.source_hash
        {
            return Ok(None);
        }
        let language = if jsx {
            tree_sitter_typescript::LANGUAGE_TSX
        } else {
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT
        };
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language.into())
            .map_err(|_| provider_failure("typescript-value-route-grammar"))?;
        let mut progress = |_: &tree_sitter::ParseState| {
            if cancellation.check().is_ok() && charge(work, 1) {
                ControlFlow::Continue(())
            } else {
                ControlFlow::Break(())
            }
        };
        let mut input = |offset, _: tree_sitter::Point| bytes.get(offset..).unwrap_or_default();
        let tree = parser.parse_with_options(
            &mut input,
            None,
            Some(ParseOptions::new().progress_callback(&mut progress)),
        );
        cancellation.check()?;
        Ok(tree
            .filter(|tree| {
                let root = tree.root_node();
                root.kind() == "program"
                    && root.end_byte() == bytes.len()
                    && !root.has_error()
                    && !root.is_missing()
            })
            .map(|tree| TypeScriptValueSyntax {
                file: self.file,
                tree,
            }))
    }
}

impl TypeScriptValueSyntax {
    fn span(&self, node: Node<'_>) -> Option<SourceSpan> {
        SourceSpan::new(
            self.file,
            u64::try_from(node.start_byte()).ok()?,
            u64::try_from(node.end_byte()).ok()?,
        )
        .ok()
    }

    fn node(&self, span: SourceSpan) -> Option<Node<'_>> {
        if span.file() != self.file {
            return None;
        }
        let node = self.tree.root_node().named_descendant_for_byte_range(
            usize::try_from(span.start_byte()).ok()?,
            usize::try_from(span.end_byte()).ok()?,
        )?;
        (self.span(node) == Some(span)).then_some(node)
    }

    /// Finds the nearest written callable enclosing a bare invocation.
    ///
    /// # Errors
    /// Returns cancellation while traversing the source ancestry.
    pub fn invocation_owner(
        &self,
        callee: SourceSpan,
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<SourceSpan>, AdapterError> {
        let Some(mut node) = self.node(callee) else {
            return Ok(None);
        };
        if !node.parent().is_some_and(|parent| {
            parent.kind() == "call_expression"
                && parent.child_by_field_name("function") == Some(node)
        }) {
            return Ok(None);
        }
        while let Some(parent) = node.parent() {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            match parent.kind() {
                "function_declaration"
                | "function_expression"
                | "generator_function_declaration"
                | "generator_function"
                | "arrow_function"
                | "method_definition" => {
                    return Ok((parent.child_by_field_name("body") == Some(node))
                        .then(|| self.span(parent))
                        .flatten());
                }
                "class_body"
                | "class_static_block"
                | "class_declaration"
                | "ambient_declaration" => {
                    return Ok(None);
                }
                _ => node = parent,
            }
        }
        Ok(None)
    }

    /// Returns the one supported written default operand when it is present.
    ///
    /// # Errors
    /// Returns cancellation while examining top-level statements.
    pub fn default_value(
        &self,
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptDefaultValue>, AdapterError> {
        let root = self.tree.root_node();
        let mut cursor = root.walk();
        let mut value = None;
        let mut seen = false;
        for statement in root.named_children(&mut cursor) {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            if statement.kind() != "export_statement" || !has_token(statement, "default") {
                continue;
            }
            if seen {
                return Ok(None);
            }
            seen = true;
            if let Some(declaration) = statement.child_by_field_name("declaration") {
                value = self.default_declaration(declaration);
                continue;
            }
            value = statement.child_by_field_name("value").and_then(|mut node| {
                while matches!(node.kind(), "as_expression" | "parenthesized_expression") {
                    if !charge(work, 1) {
                        return None;
                    }
                    node = node.named_child(0)?;
                }
                let source = self.span(node)?;
                match node.kind() {
                    "identifier" => Some(TypeScriptDefaultValue::Identifier(source)),
                    "object" | "arrow_function" | "array" | "ternary_expression" => {
                        Some(TypeScriptDefaultValue::Expression {
                            source,
                            factory: None,
                        })
                    }
                    "call_expression" => Some(TypeScriptDefaultValue::Expression {
                        source,
                        factory: node
                            .child_by_field_name("function")
                            .filter(|callee| callee.kind() == "identifier")
                            .and_then(|callee| self.span(callee)),
                    }),
                    _ => None,
                }
            });
        }
        Ok(value)
    }

    fn default_declaration(&self, node: Node<'_>) -> Option<TypeScriptDefaultValue> {
        if !matches!(
            node.kind(),
            "class_declaration"
                | "abstract_class_declaration"
                | "function_declaration"
                | "generator_function_declaration"
        ) {
            return None;
        }
        Some(TypeScriptDefaultValue::Declaration {
            source: self.span(node)?,
            name: self.span(node.child_by_field_name("name")?)?,
        })
    }

    /// Selects a direct runtime import field at its exact local name.
    #[must_use]
    pub fn import_binding(&self, local: SourceSpan) -> Option<TypeScriptValueImport> {
        let local = self.node(local)?;
        if local.kind() != "identifier" {
            return None;
        }
        let parent = local.parent()?;
        let imported = match parent.kind() {
            "import_clause" if parent.named_child(0) == Some(local) => None,
            "namespace_import" if parent.named_child(0) == Some(local) => None,
            "import_specifier" if !has_token(parent, "type") => {
                let remote = parent.child_by_field_name("name")?;
                if parent.child_by_field_name("alias").unwrap_or(remote) != local {
                    return None;
                }
                Some(self.span(remote)?)
            }
            _ => return None,
        };
        let mut ancestor = parent;
        loop {
            if ancestor.kind() == "import_statement" {
                if has_token(ancestor, "type") {
                    return None;
                }
                let statement = self.span(ancestor)?;
                return Some(match imported {
                    Some(name) => TypeScriptValueImport::Named { statement, name },
                    None if parent.kind() == "namespace_import" => {
                        TypeScriptValueImport::Namespace(statement)
                    }
                    None => TypeScriptValueImport::Default(statement),
                });
            }
            if !matches!(
                ancestor.kind(),
                "import_clause" | "import_specifier" | "named_imports" | "namespace_import"
            ) {
                return None;
            }
            ancestor = ancestor.parent()?;
        }
    }

    /// Finds the direct identifier receiver of the exact member token.
    #[must_use]
    pub fn member_receiver(&self, member: SourceSpan) -> Option<SourceSpan> {
        let member = self.node(member)?;
        let expression = member.parent()?;
        if expression.kind() != "member_expression"
            || expression.child_by_field_name("property") != Some(member)
        {
            return None;
        }
        let receiver = expression.child_by_field_name("object")?;
        (receiver.kind() == "identifier").then_some(self.span(receiver)?)
    }

    /// Returns the complete access and named property on a written primary receiver.
    #[must_use]
    pub fn property_access(&self, receiver: SourceSpan) -> Option<(SourceSpan, SourceSpan)> {
        let written = self.node(receiver)?;
        let access = written.parent()?;
        if !matches!(written.kind(), "new_expression" | "identifier")
            || access.kind() != "member_expression"
            || access.child_by_field_name("object") != Some(written)
            || has_token(access, "?.")
        {
            return None;
        }
        let name = access.child_by_field_name("property")?;
        if name.kind() != "property_identifier" {
            return None;
        }
        Some((self.span(access)?, self.span(name)?))
    }

    /// Returns the invocation whose direct operand is the written member access.
    #[must_use]
    pub fn direct_member_invocation(&self, access: SourceSpan) -> Option<SourceSpan> {
        let written = self.node(access)?;
        let invocation = written.parent()?;
        (written.kind() == "member_expression"
            && invocation.kind() == "call_expression"
            && invocation.child_by_field_name("function") == Some(written)
            && !has_token(invocation, "?.")
            && !has_token(invocation, "optional_chain"))
        .then(|| self.span(invocation))
        .flatten()
    }

    /// Returns the immutable local name initialized by this exact construction.
    #[must_use]
    pub fn construction_binding(&self, construction: SourceSpan) -> Option<SourceSpan> {
        let written = self.node(construction)?;
        let declaration = written.parent()?;
        if written.kind() != "new_expression"
            || self.const_initializer(self.span(declaration)?)? != written
        {
            return None;
        }
        self.span(declaration.child_by_field_name("name")?)
    }

    /// Lists plain, top-level writes shaped like `binding.qualifier.name = value`.
    ///
    /// # Errors
    /// Returns cancellation during the source scan.
    pub fn top_level_nested_member_writes(
        &self,
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<Vec<TypeScriptNestedMemberWrite>>, AdapterError> {
        let root = self.tree.root_node();
        let mut cursor = root.walk();
        let mut writes = Vec::new();
        for statement in root.named_children(&mut cursor) {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            if statement.kind() != "expression_statement" {
                continue;
            }
            if let Some(write) = statement
                .named_child(0)
                .and_then(|assignment| self.nested_member_write(assignment))
            {
                writes.push(write);
            }
        }
        Ok(Some(writes))
    }

    fn nested_member_write(&self, assignment: Node<'_>) -> Option<TypeScriptNestedMemberWrite> {
        if assignment.kind() != "assignment_expression" || !has_token(assignment, "=") {
            return None;
        }
        let access = assignment.child_by_field_name("left")?;
        let nested = access.child_by_field_name("object")?;
        let name = access.child_by_field_name("property")?;
        let qualifier = nested.child_by_field_name("property")?;
        let receiver = nested.child_by_field_name("object")?;
        if access.kind() != "member_expression"
            || nested.kind() != "member_expression"
            || receiver.kind() != "identifier"
            || qualifier.kind() != "property_identifier"
            || name.kind() != "property_identifier"
            || has_token(access, "?.")
            || has_token(nested, "?.")
        {
            return None;
        }
        let value = assignment.child_by_field_name("right")?;
        let directly_callable = value.kind() == "arrow_function"
            || value.kind() == "function_expression" && value.child_by_field_name("name").is_none();
        Some(TypeScriptNestedMemberWrite {
            receiver: self.span(receiver)?,
            qualifier: self.span(qualifier)?,
            name: self.span(name)?,
            assignment: self.span(assignment)?,
            value: self.span(value)?,
            callable: directly_callable.then(|| self.span(value)).flatten(),
        })
    }

    fn const_initializer(&self, source: SourceSpan) -> Option<Node<'_>> {
        let binding = self.node(source)?;
        let parent = binding.parent()?;
        if binding.kind() != "variable_declarator"
            || binding.child_by_field_name("name")?.kind() != "identifier"
            || parent.kind() != "lexical_declaration"
            || !has_token(parent, "const")
        {
            return None;
        }
        binding.child_by_field_name("value")
    }

    fn const_assigned_value(&self, source: SourceSpan) -> Option<Node<'_>> {
        let mut value = self.const_initializer(source)?;
        for _ in 0..32 {
            if let Some(inner) = crate::query_pack::ecmascript::transparent_value(value) {
                value = inner;
            } else if value.kind() == "assignment_expression" && has_token(value, "=") {
                // A plain assignment evaluates to its right operand even if the target has a setter.
                value = value.child_by_field_name("right")?;
            } else {
                return Some(value);
            }
        }
        None
    }

    /// Returns the written function that supplies the value of a const binding.
    #[must_use]
    pub fn const_function_initializer(&self, source: SourceSpan) -> Option<SourceSpan> {
        let initializer = self.const_assigned_value(source)?;
        matches!(initializer.kind(), "arrow_function" | "function_expression")
            .then_some(self.span(initializer)?)
    }

    /// Returns the conditional initializer and both written alternatives.
    #[must_use]
    pub fn const_conditional_initializer(
        &self,
        source: SourceSpan,
    ) -> Option<(SourceSpan, SourceSpan, SourceSpan)> {
        let value = self.const_initializer(source)?;
        if value.kind() != "ternary_expression" || value.has_error() {
            return None;
        }
        let condition = value.child_by_field_name("condition")?;
        if matches!(condition.kind(), "true" | "false") {
            return None;
        }
        Some((
            self.span(value)?,
            self.span(value.child_by_field_name("consequence")?)?,
            self.span(value.child_by_field_name("alternative")?)?,
        ))
    }

    /// Identifies a call expression that supplies the value of a const binding.
    #[must_use]
    pub fn const_call_initializer(&self, source: SourceSpan) -> Option<SourceSpan> {
        let call = self.const_assigned_value(source)?;
        (call.kind() == "call_expression").then_some(self.span(call)?)
    }

    /// Finds the bare callee whose result supplies the value of a const binding.
    #[must_use]
    pub fn const_factory_callee(&self, source: SourceSpan) -> Option<SourceSpan> {
        let call = self.const_assigned_value(source)?;
        if call.kind() != "call_expression" || has_token(call, "?.") {
            return None;
        }
        let callee = call.child_by_field_name("function")?;
        (callee.kind() == "identifier").then_some(self.span(callee)?)
    }

    /// Proves a unique authored property of a direct object literal in a const binding.
    ///
    /// # Errors
    /// Returns cancellation while scanning the written properties.
    pub fn const_object_property(
        &self,
        declaration: SourceSpan,
        mut matches_name: impl FnMut(SourceSpan) -> bool,
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<(SourceSpan, SourceSpan)>, AdapterError> {
        let Some(object) = self
            .const_initializer(declaration)
            .filter(|value| value.kind() == "object")
        else {
            return Ok(None);
        };
        let mut property = None;
        let mut cursor = object.walk();
        for child in object
            .named_children(&mut cursor)
            .filter(|child| !child.is_extra())
        {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            let name = match child.kind() {
                "pair" => child.child_by_field_name("key"),
                "method_definition" if !has_token(child, "get") && !has_token(child, "set") => {
                    child.child_by_field_name("name")
                }
                "shorthand_property_identifier" => Some(child),
                _ => return Ok(None),
            };
            let Some(name) = name
                .filter(|name| {
                    matches!(
                        name.kind(),
                        "property_identifier" | "identifier" | "shorthand_property_identifier"
                    )
                })
                .and_then(|name| self.span(name))
            else {
                return Ok(None);
            };
            if matches_name(name) && property.replace(name).is_some() {
                return Ok(None);
            }
        }
        Ok(self.span(object).zip(property))
    }

    /// Distinguishes a file-level function body from a written signature.
    #[must_use]
    pub fn function_body(&self, source: SourceSpan) -> Option<bool> {
        let node = self.node(source)?;
        node.child_by_field_name("name")?;
        let mut parent = node.parent()?;
        if node.kind() == "function_signature" && parent.kind() == "ambient_declaration" {
            parent = parent.parent()?;
        }
        if parent.kind() != "program"
            && !(parent.kind() == "export_statement" && parent.parent()?.kind() == "program")
        {
            return None;
        }
        match node.kind() {
            "function_signature" => Some(false),
            "function_declaration" if node.child_by_field_name("body").is_some() => Some(true),
            _ => None,
        }
    }

    /// Proves a single terminal return of a directly written callable from a plain factory.
    ///
    /// # Errors
    /// Returns cancellation while scanning the factory body.
    pub fn returned_function(
        &self,
        factory: SourceSpan,
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<SourceSpan>, AdapterError> {
        Ok(self
            .terminal_factory_value(
                factory,
                &["arrow_function", "function_expression"],
                work,
                cancellation,
            )?
            .and_then(|node| self.span(node)))
    }

    fn terminal_factory_value(
        &self,
        factory: SourceSpan,
        kinds: &[&str],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<Node<'_>>, AdapterError> {
        let Some(factory) = self.node(factory) else {
            return Ok(None);
        };
        if !matches!(
            factory.kind(),
            "function_declaration" | "function_expression" | "arrow_function"
        ) || has_token(factory, "async")
            || has_token(factory, "*")
        {
            return Ok(None);
        }
        let Some(body) = factory.child_by_field_name("body") else {
            return Ok(None);
        };
        let mut siblings = body.walk();
        let Some(last) = body
            .named_children(&mut siblings)
            .filter(|node| !node.is_extra())
            .last()
        else {
            return Ok(None);
        };
        if last.kind() != "return_statement" {
            return Ok(None);
        }
        let mut children = last.walk();
        let Some(mut callable) = last
            .named_children(&mut children)
            .find(|node| !node.is_extra())
        else {
            return Ok(None);
        };
        while let Some(value) = crate::query_pack::ecmascript::transparent_value(callable) {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            callable = value;
        }
        if !kinds.contains(&callable.kind()) {
            return Ok(None);
        }
        let mut cursor = body.walk();
        loop {
            cancellation.check()?;
            if !charge(work, 1) {
                return Ok(None);
            }
            let node = cursor.node();
            if node.kind() == "return_statement" && node != last {
                return Ok(None);
            }
            let nested = matches!(
                node.kind(),
                "function_declaration"
                    | "function_expression"
                    | "arrow_function"
                    | "generator_function"
                    | "generator_function_declaration"
                    | "method_definition"
            );
            if !nested && cursor.goto_first_child() {
                continue;
            }
            while cursor.node() != body && !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return Ok(None);
                }
            }
            if cursor.node() == body {
                return Ok(Some(callable));
            }
        }
    }
}

fn has_token(node: Node<'_>, kind: &str) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor).any(|child| child.kind() == kind)
}

fn charge(work: &mut usize, amount: usize) -> bool {
    let Some(remaining) = work.checked_sub(amount) else {
        *work = 0;
        return false;
    };
    *work = remaining;
    true
}
