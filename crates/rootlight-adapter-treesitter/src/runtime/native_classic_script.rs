//! Physical binding evidence from complete ECMAScript sources.

use std::collections::BTreeMap;
use std::ops::Range;

use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
/// A literal path passed to an unshadowed Node-compatible require or require.resolve.
pub struct NativeCommonJsPath {
    /// The exact byte range of the quoted specifier.
    pub literal: Range<usize>,
    /// Whether the written operation loads the module.
    pub loads: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Physical identifier evidence from one complete classic script.
pub struct NativeClassicScriptNames {
    /// Authored tokens grouped by their canonical ECMAScript spelling.
    pub names: BTreeMap<String, Vec<NativeClassicScriptName>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// An authored token and its native syntactic role.
pub struct NativeClassicScriptName {
    /// The exact physical byte range of the identifier.
    pub token: Range<usize>,
    /// How the written token participates in the script.
    pub kind: NativeClassicScriptNameKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Source evidence used to distinguish a binding from a competing spelling.
pub enum NativeClassicScriptNameKind {
    /// A variable declared directly in the program body.
    DirectVariable {
        /// The full variable declarator, including any initializer.
        declaration: Range<usize>,
        /// The written anonymous function expression when it is constructible.
        ordinary_initializer: Option<Range<usize>>,
    },
    /// The object operand of a written property or element read.
    Receiver {
        /// The full member or subscript expression.
        operation: Range<usize>,
    },
    /// The callee token of a written `new` expression.
    Constructor {
        /// The full construction expression.
        operation: Range<usize>,
    },
    /// A spelling that requires context beyond this source certificate.
    Other,
}

impl TreeSitterProvider {
    /// Classifies exact written names in the classic-script subset without evaluating code.
    ///
    /// The caller supplies the authenticated browser load order. Each name retains
    /// every lexical spelling competitor from the complete source window.
    ///
    /// # Errors
    /// Returns cancellation or native parse and resource errors.
    pub fn native_classic_script_names(
        &self,
        request: &ParseRequest<'_>,
        cancellation: &Cancellation,
    ) -> Result<Option<NativeClassicScriptNames>, AdapterError> {
        cancellation.check()?;
        if request.language().as_str() != "javascript" {
            return Ok(None);
        }
        let Some(tree) = self.complete_ecmascript_tree(request, cancellation)? else {
            return Ok(None);
        };
        let root = tree.root_node();
        let bytes = request.source().bytes();
        let mut names = BTreeMap::<String, Vec<NativeClassicScriptName>>::new();
        let mut cursor = root.walk();
        let mut remaining = request.limits().syntax_stream().max_records();
        loop {
            cancellation.check()?;
            let node = cursor.node();
            if matches!(
                node.kind(),
                "import_statement" | "export_statement" | "with_statement"
            ) {
                return Ok(None);
            }
            if matches!(
                node.kind(),
                "identifier"
                    | "property_identifier"
                    | "shorthand_property_identifier"
                    | "shorthand_property_identifier_pattern"
            ) {
                let Some(name) = bytes
                    .get(node.byte_range())
                    .and_then(|bytes| std::str::from_utf8(bytes).ok())
                    .and_then(|text| {
                        rootlight_adapter_sdk::canonical_ecmascript_identifier(text, text.len())
                    })
                else {
                    return Ok(None);
                };
                if matches!(name.as_ref(), "eval" | "Function" | "defaultView")
                    || escaped_global_object(node, &name)
                    || remaining == 0
                {
                    return Ok(None);
                }
                remaining -= 1;
                let kind = classify_name(node);
                let rows = names.entry(name.into_owned()).or_default();
                rows.try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                rows.push(NativeClassicScriptName {
                    token: node.byte_range(),
                    kind,
                });
            }
            if cursor.goto_first_child() {
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    return Ok(Some(NativeClassicScriptNames { names }));
                }
            }
        }
    }

    /// Reads literal uses of the require binding from a complete ECMAScript source.
    ///
    /// The caller authenticates the execution context and resolves the paths.
    ///
    /// # Errors
    /// Returns cancellation or native parse and resource errors.
    pub fn native_commonjs_paths(
        &self,
        request: &ParseRequest<'_>,
        cancellation: &Cancellation,
    ) -> Result<Option<Vec<NativeCommonJsPath>>, AdapterError> {
        let typescript = request.language().as_str() == "typescript";
        let Some(tree) = self.complete_ecmascript_tree(request, cancellation)? else {
            return Ok(None);
        };
        let bytes = request.source().bytes();
        let mut paths = Vec::new();
        let mut cursor = tree.root_node().walk();
        let mut remaining = request.limits().syntax_stream().max_records();
        loop {
            cancellation.check()?;
            let node = cursor.node();
            if node.kind() == "with_statement"
                || (!typescript
                    && (matches!(node.kind(), "import_statement" | "export_statement")
                        || (node.kind() == "meta_property"
                            && node
                                .child(0)
                                .is_some_and(|keyword| keyword.kind() == "import"))))
            {
                return Ok(None);
            }
            if matches!(
                node.kind(),
                "identifier"
                    | "shorthand_property_identifier"
                    | "shorthand_property_identifier_pattern"
            ) {
                let Some(name) = bytes
                    .get(node.byte_range())
                    .and_then(|bytes| std::str::from_utf8(bytes).ok())
                    .and_then(|text| {
                        rootlight_adapter_sdk::canonical_ecmascript_identifier(text, text.len())
                    })
                else {
                    return Ok(None);
                };
                // Direct eval and writes through the wrapper's arguments can replace require.
                if matches!(name.as_ref(), "arguments" | "eval") || remaining == 0 {
                    return Ok(None);
                }
                remaining -= 1;
                if name == "require" {
                    let Some((callee, loads)) = commonjs_callee(node, bytes) else {
                        return Ok(None);
                    };
                    if let Some(literal) = commonjs_literal(callee)
                        && (!typescript
                            || crate::query_pack::ecmascript::is_runtime_value(
                                callee,
                                cancellation,
                            )?)
                    {
                        paths
                            .try_reserve(1)
                            .map_err(|_| SinkError::AllocationFailed)?;
                        paths.push(NativeCommonJsPath { literal, loads });
                    }
                }
            }
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                cancellation.check()?;
                if !cursor.goto_parent() {
                    return Ok(Some(paths));
                }
            }
        }
    }

    fn complete_ecmascript_tree(
        &self,
        request: &ParseRequest<'_>,
        cancellation: &Cancellation,
    ) -> Result<Option<tree_sitter::Tree>, AdapterError> {
        cancellation.check()?;
        if !matches!(request.language().as_str(), "javascript" | "typescript")
            || request.encoding().as_str() != "utf-8"
            || !request.included_ranges().is_empty()
        {
            return Ok(None);
        }
        let source = self.native_source_view(request, cancellation)?;
        if !source.is_identity() {
            return Ok(None);
        }
        let parsed = self.prepare_tree(
            request,
            None,
            &[],
            self.config.default_settings(),
            &source,
            cancellation,
            None,
        )?;
        let root = parsed.tree.root_node();
        Ok((parsed.traversal.fully_traversed
            && parsed.traversal.primary_diagnostic.is_none()
            && !root.has_error()
            && root.kind() == "program"
            && root.end_byte() == request.source().bytes().len())
        .then_some(parsed.tree))
    }
}

fn commonjs_callee<'tree>(
    node: tree_sitter::Node<'tree>,
    bytes: &[u8],
) -> Option<(tree_sitter::Node<'tree>, bool)> {
    let parent = node.parent()?;
    if node.kind() != "identifier" {
        return None;
    }
    if parent.kind() == "call_expression" && parent.child_by_field_name("function") == Some(node) {
        return Some((node, true));
    }
    if parent.kind() == "member_expression"
        && parent.child_by_field_name("object") == Some(node)
        && parent
            .child_by_field_name("property")
            .and_then(|property| bytes.get(property.byte_range()))
            == Some(b"resolve".as_slice())
        && parent.parent().is_some_and(|call| {
            call.kind() == "call_expression" && call.child_by_field_name("function") == Some(parent)
        })
    {
        return Some((parent, false));
    }
    None
}

fn commonjs_literal(callee: tree_sitter::Node<'_>) -> Option<Range<usize>> {
    let call = callee.parent()?;
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let mut operands = arguments
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    let (Some(literal), None) = (operands.next(), operands.next()) else {
        return None;
    };
    (literal.kind() == "string" && !literal.is_missing()).then_some(literal.byte_range())
}

fn escaped_global_object(node: tree_sitter::Node<'_>, name: &str) -> bool {
    node.kind() == "identifier"
        && matches!(
            name,
            "window" | "globalThis" | "self" | "top" | "parent" | "frames"
        )
        && node.parent().is_none_or(|parent| {
            parent.kind() != "member_expression"
                || parent.child_by_field_name("object") != Some(node)
        })
}

fn classify_name(node: tree_sitter::Node<'_>) -> NativeClassicScriptNameKind {
    use NativeClassicScriptNameKind as Kind;
    let Some(parent) = node.parent() else {
        return Kind::Other;
    };
    if node.kind() != "identifier" {
        return Kind::Other;
    }
    match parent.kind() {
        "variable_declarator"
            if parent.child_by_field_name("name") == Some(node)
                && parent.parent().is_some_and(|statement| {
                    matches!(
                        statement.kind(),
                        "variable_declaration" | "lexical_declaration"
                    ) && statement
                        .parent()
                        .is_some_and(|scope| scope.kind() == "program")
                }) =>
        {
            let ordinary_initializer = parent.child_by_field_name("value").filter(|initializer| {
                initializer.kind() == "function_expression"
                    && initializer
                        .child(0)
                        .is_some_and(|keyword| keyword.kind() == "function")
                    && initializer.child_by_field_name("name").is_none()
                    && initializer
                        .child_by_field_name("body")
                        .is_some_and(|body| body.kind() == "statement_block")
            });
            Kind::DirectVariable {
                declaration: parent.byte_range(),
                ordinary_initializer: ordinary_initializer
                    .map(|initializer| initializer.byte_range()),
            }
        }
        "member_expression" | "subscript_expression"
            if parent.child_by_field_name("object") == Some(node) =>
        {
            Kind::Receiver {
                operation: parent.byte_range(),
            }
        }
        "new_expression" if parent.child_by_field_name("constructor") == Some(node) => {
            Kind::Constructor {
                operation: parent.byte_range(),
            }
        }
        _ => Kind::Other,
    }
}
