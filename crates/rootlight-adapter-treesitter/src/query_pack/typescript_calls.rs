//! Prove narrow immutable module calls and direct constructions from native syntax.
//! Every binder and write is inspected before any invocation receives a proof label;
//! missing capacity or an unknown spelling withholds proof rather than implying absence.

use std::{borrow::Cow, collections::HashMap};

use rootlight_adapter_sdk::{AdapterError, SinkError, canonical_ecmascript_identifier};
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::ecmascript;

#[derive(Default)]
struct Binding {
    declarations: usize,
    generic_type_names: usize,
    module_function: bool,
    module_class_end: Option<usize>,
    module_constructor_function_end: Option<usize>,
    block_constructor: Option<BlockConstructor>,
    written: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ConstructorBinding {
    Class,
    Function,
    BlockClass,
    BlockFunction,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Caller {
    NamedFunction,
    AnonymousFunction,
    Site,
}

struct BlockConstructor {
    block: std::ops::Range<usize>,
    declaration_end: usize,
    kind: ConstructorBinding,
}

pub(super) struct CaptureCache<'source> {
    source: &'source [u8],
    bindings: HashMap<Cow<'source, str>, Binding>,
    maximum: usize,
    complete: bool,
    initialized: bool,
    allowed: bool,
    exhausted: bool,
}

impl<'source> CaptureCache<'source> {
    pub(super) fn new(source: &'source [u8], maximum: usize, complete: bool) -> Self {
        Self {
            source,
            bindings: HashMap::new(),
            maximum,
            complete,
            initialized: false,
            allowed: false,
            exhausted: false,
        }
    }

    pub(super) const fn exhausted(&self) -> bool {
        self.exhausted
    }

    fn name(&self, node: Node<'_>) -> Option<Cow<'source, str>> {
        let text = std::str::from_utf8(self.source.get(node.byte_range())?).ok()?;
        canonical_ecmascript_identifier(text, text.len())
    }

    fn initialize(
        &mut self,
        node: Node<'_>,
        cancellation: &Cancellation,
    ) -> Result<(), AdapterError> {
        self.initialized = true;
        let mut root = node;
        while let Some(parent) = root.parent() {
            cancellation.check()?;
            root = parent;
        }
        if !self.complete
            || root.kind() != "program"
            || root.has_error()
            || root.is_missing()
            || root.end_byte() != self.source.len()
            || !(root.start_byte() == 0
                || (root.start_byte() == 3 && self.source.starts_with(b"\xef\xbb\xbf")))
        {
            return Ok(());
        }
        let mut children = root.walk();
        if !root
            .named_children(&mut children)
            .any(|child| matches!(child.kind(), "import_statement" | "export_statement"))
        {
            return Ok(());
        }
        let mut cursor = root.walk();
        let mut visited = 0usize;
        loop {
            cancellation.check()?;
            if visited >= self.maximum {
                self.exhausted = true;
                return Ok(());
            }
            visited += 1;
            let current = cursor.node();
            if matches!(
                current.kind(),
                "with_statement" | "internal_module" | "module" | "namespace_declaration"
            ) {
                return Ok(());
            }
            if matches!(
                current.kind(),
                "identifier" | "type_identifier" | "shorthand_property_identifier_pattern"
            ) {
                let binding = ecmascript::binding_kind(current, cancellation)?.is_some()
                    || current
                        .parent()
                        .is_some_and(|parent| parent.child_by_field_name("name") == Some(current));
                let written = written_target(current, cancellation)?;
                if binding || written || current.kind() == "identifier" {
                    let Some(name) = self.name(current) else {
                        return Ok(());
                    };
                    // Even a shadowed eval name is conservatively a dynamic-scope barrier.
                    if name == "eval" {
                        return Ok(());
                    }
                    if binding || written {
                        self.bindings
                            .try_reserve(1)
                            .map_err(|_| SinkError::AllocationFailed)?;
                        let row = self.bindings.entry(name).or_default();
                        if binding {
                            row.declarations = row.declarations.saturating_add(1);
                            if current
                                .parent()
                                .is_some_and(|parent| parent.kind() == "generic_type")
                            {
                                row.generic_type_names = row.generic_type_names.saturating_add(1);
                            }
                            if let Some(function) = module_function_declaration(current, root) {
                                row.module_function = true;
                                row.module_constructor_function_end =
                                    ordinary_function_end(function, cancellation)?;
                            }
                            if let Some(end) = module_class_end(current, root) {
                                row.module_class_end = Some(end);
                            }
                            if let Some(constructor) = block_constructor(current, cancellation)? {
                                row.block_constructor = Some(constructor);
                            }
                        }
                        row.written |= written;
                    }
                }
            }
            if cursor.goto_first_child() {
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    self.allowed = true;
                    return Ok(());
                }
            }
        }
    }

    /// Return true only after the entire module proves one unwritten function binding.
    pub(super) fn direct_call(
        &mut self,
        node: Node<'_>,
        cancellation: &Cancellation,
    ) -> Result<bool, AdapterError> {
        cancellation.check()?;
        if !self.initialized {
            self.initialize(node, cancellation)?;
        }
        if !self.allowed || node.kind() != "identifier" {
            return Ok(false);
        }
        let Some(call) = node.parent().filter(|parent| {
            parent.kind() == "call_expression"
                && parent.child_by_field_name("function") == Some(node)
                && parent
                    .child_by_field_name("arguments")
                    .is_some_and(|arguments| arguments.kind() == "arguments")
        }) else {
            return Ok(false);
        };
        let mut children = call.walk();
        if call
            .children(&mut children)
            .any(|child| matches!(child.kind(), "optional_chain" | "?."))
        {
            return Ok(false);
        }
        let Some(name) = self.name(node) else {
            return Ok(false);
        };
        Ok(self.bindings.get(name.as_ref()).is_some_and(|binding| {
            binding.declarations == 1 && binding.module_function && !binding.written
        }))
    }

    /// Certify a completed, unwritten constructor with module or same-block visibility.
    pub(super) fn direct_constructor(
        &mut self,
        node: Node<'_>,
        cancellation: &Cancellation,
    ) -> Result<Option<ConstructorBinding>, AdapterError> {
        cancellation.check()?;
        if !self.initialized {
            self.initialize(node, cancellation)?;
        }
        if !self.allowed
            || node.kind() != "identifier"
            || !node.parent().is_some_and(|parent| {
                parent.kind() == "new_expression"
                    && parent.child_by_field_name("constructor") == Some(node)
                    && parent
                        .child_by_field_name("arguments")
                        .is_some_and(|arguments| arguments.kind() == "arguments")
            })
        {
            return Ok(None);
        }
        let Some(name) = self.name(node) else {
            return Ok(None);
        };
        let Some(binding) = self
            .bindings
            .get(name.as_ref())
            .filter(|binding| !binding.written)
        else {
            return Ok(None);
        };
        if binding.declarations == 1 {
            if binding
                .module_class_end
                .is_some_and(|end| end <= node.start_byte())
            {
                return Ok(Some(ConstructorBinding::Class));
            }
            if binding
                .module_constructor_function_end
                .is_some_and(|end| end <= node.start_byte())
            {
                return Ok(Some(ConstructorBinding::Function));
            }
        }
        // A generic type's written head is a use, while all other existing
        // conservative binding counts still fence this nested proof.
        let Some(constructor) = binding.block_constructor.as_ref().filter(|constructor| {
            binding.declarations.checked_sub(binding.generic_type_names) == Some(1)
                && constructor.declaration_end <= node.start_byte()
        }) else {
            return Ok(None);
        };
        let mut ancestor = node.parent();
        while let Some(parent) = ancestor {
            cancellation.check()?;
            if parent.kind() == "statement_block" {
                return Ok((parent.byte_range() == constructor.block).then_some(constructor.kind));
            }
            // Expression-bodied lambdas and parameter initializers can defer
            // execution without introducing a nested statement block.
            if matches!(
                parent.kind(),
                "arrow_function"
                    | "function_expression"
                    | "generator_function"
                    | "function_declaration"
                    | "generator_function_declaration"
                    | "method_definition"
                    | "class"
                    | "class_declaration"
                    | "abstract_class_declaration"
                    | "class_body"
                    | "class_static_block"
            ) {
                return Ok(None);
            }
            ancestor = parent.parent();
        }
        Ok(None)
    }

    /// Certify the innermost executable function body that contains this call.
    pub(super) fn caller(
        &mut self,
        node: Node<'_>,
        cancellation: &Cancellation,
    ) -> Result<Caller, AdapterError> {
        cancellation.check()?;
        if !self.allowed {
            return Ok(Caller::Site);
        }
        let mut child = node;
        for _ in 0..self.maximum {
            cancellation.check()?;
            let Some(parent) = child.parent() else {
                return Ok(Caller::Site);
            };
            if parent.has_error()
                || parent.is_missing()
                || parent.start_byte() > child.start_byte()
                || parent.end_byte() < child.end_byte()
                || parent.end_byte() > self.source.len()
            {
                return Ok(Caller::Site);
            }
            let contains_body = || {
                parent.child_by_field_name("body").is_some_and(|body| {
                    !body.is_missing()
                        && body.start_byte() <= node.start_byte()
                        && body.end_byte() >= node.end_byte()
                })
            };
            match parent.kind() {
                "function_declaration" | "generator_function_declaration" => {
                    return Ok(
                        if parent
                            .child_by_field_name("name")
                            .is_some_and(|name| name.kind() == "identifier")
                            && parent
                                .child_by_field_name("body")
                                .is_some_and(|body| body.kind() == "statement_block")
                            && contains_body()
                        {
                            Caller::NamedFunction
                        } else {
                            Caller::Site
                        },
                    );
                }
                "arrow_function" | "function_expression" | "generator_function" => {
                    return Ok(
                        if parent.child_by_field_name("name").is_none() && contains_body() {
                            Caller::AnonymousFunction
                        } else {
                            Caller::Site
                        },
                    );
                }
                "method_definition"
                | "function_signature"
                | "method_signature"
                | "abstract_method_signature"
                | "function_type"
                | "constructor_type"
                | "call_signature"
                | "construct_signature"
                | "class"
                | "class_declaration"
                | "abstract_class_declaration"
                | "class_body"
                | "public_field_definition"
                | "class_static_block"
                | "program"
                | "internal_module"
                | "module"
                | "namespace_declaration" => return Ok(Caller::Site),
                _ => child = parent,
            }
        }
        self.exhausted = true;
        Ok(Caller::Site)
    }
}

fn module_function_declaration<'tree>(node: Node<'tree>, root: Node<'tree>) -> Option<Node<'tree>> {
    let function = written_function(node)?;
    (function.parent() == Some(root)
        || function.parent().is_some_and(|parent| {
            parent.kind() == "export_statement"
                && parent.parent() == Some(root)
                && parent.child_by_field_name("declaration") == Some(function)
        }))
    .then_some(function)
}

fn written_function(node: Node<'_>) -> Option<Node<'_>> {
    node.parent().filter(|parent| {
        parent.kind() == "function_declaration"
            && parent.child_by_field_name("name") == Some(node)
            && parent.child_by_field_name("body").is_some()
    })
}

fn ordinary_function_end(
    function: Node<'_>,
    cancellation: &Cancellation,
) -> Result<Option<usize>, AdapterError> {
    if !function
        .child_by_field_name("body")
        .is_some_and(|body| body.kind() == "statement_block")
    {
        return Ok(None);
    }
    // Async declarations are valid ordinary call targets, while construction
    // requires their own ordinary runtime Function shape.
    let mut children = function.walk();
    for child in function.children(&mut children) {
        cancellation.check()?;
        if child.kind() == "async" {
            return Ok(None);
        }
    }
    Ok(Some(function.end_byte()))
}

fn module_class_end(node: Node<'_>, root: Node<'_>) -> Option<usize> {
    let class = written_class(node)?;
    (class.parent() == Some(root)
        || class.parent().is_some_and(|parent| {
            parent.kind() == "export_statement"
                && parent.parent() == Some(root)
                && parent.child_by_field_name("declaration") == Some(class)
                && parent.child_by_field_name("decorator").is_none()
        }))
    .then(|| class.end_byte())
}

fn written_class(node: Node<'_>) -> Option<Node<'_>> {
    node.parent().filter(|parent| {
        parent.kind() == "class_declaration"
            && parent.child_by_field_name("name") == Some(node)
            && parent
                .child_by_field_name("body")
                .is_some_and(|body| body.kind() == "class_body")
            && parent.child_by_field_name("decorator").is_none()
    })
}

fn block_constructor(
    name: Node<'_>,
    cancellation: &Cancellation,
) -> Result<Option<BlockConstructor>, AdapterError> {
    let Some(declaration) = name.parent() else {
        return Ok(None);
    };
    let Some(block) = declaration.parent().filter(|block| {
        block.kind() == "statement_block"
            && block.parent().is_some_and(|parent| {
                matches!(
                    parent.kind(),
                    "arrow_function"
                        | "function_declaration"
                        | "function_expression"
                        | "method_definition"
                ) && parent.child_by_field_name("body") == Some(*block)
            })
    }) else {
        return Ok(None);
    };
    let kind = if written_class(name).is_some() {
        ConstructorBinding::BlockClass
    } else if written_function(name).is_some()
        && ordinary_function_end(declaration, cancellation)?.is_some()
    {
        ConstructorBinding::BlockFunction
    } else {
        return Ok(None);
    };
    Ok(Some(BlockConstructor {
        block: block.byte_range(),
        declaration_end: declaration.end_byte(),
        kind,
    }))
}

fn written_target(node: Node<'_>, cancellation: &Cancellation) -> Result<bool, AdapterError> {
    let mut ancestor = node.parent();
    while let Some(parent) = ancestor {
        cancellation.check()?;
        let target = match parent.kind() {
            "assignment_expression" | "augmented_assignment_expression" | "for_in_statement" => {
                parent.child_by_field_name("left")
            }
            "update_expression" => parent.child_by_field_name("argument"),
            "unary_expression"
                if parent
                    .child_by_field_name("operator")
                    .is_some_and(|operator| operator.kind() == "delete") =>
            {
                parent.child_by_field_name("argument")
            }
            _ => None,
        };
        // Include every identifier in a write target conservatively, including
        // destructuring and writes in nested closures; no source-order guess is used.
        if target.is_some_and(|target| {
            target.start_byte() <= node.start_byte() && node.end_byte() <= target.end_byte()
        }) {
            return Ok(true);
        }
        ancestor = parent.parent();
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_cancel::CancellationReason;

    #[test]
    fn direct_constructor_requires_the_complete_unwritten_runtime_class() {
        for (source, expected) in [
            ("export class Box {} const result = new Box();", true),
            ("class Box {} export {}; const result = new Box();", true),
            (
                "export default class Box {} const result = new Box();",
                true,
            ),
            ("class Box {} const result = new Box();", false),
            ("const result = new Box(); export class Box {}", false),
            (
                "export declare class Box {} const result = new Box();",
                false,
            ),
            (
                "export abstract class Box {} const result = new Box();",
                false,
            ),
            (
                "@replace class Box {} export {}; const result = new Box();",
                false,
            ),
            (
                "export class Box {} Box = replacement; const result = new Box();",
                false,
            ),
            (
                "export class Box {} function make(Box: any) { return new Box(); }",
                false,
            ),
            (
                "export class Box {} mutate(() => { ({slot: Box} = value); }); const result = new Box();",
                false,
            ),
            (
                "export class Box {} for (Box of values) {} const result = new Box();",
                false,
            ),
            (
                "export class Box {} eval(text); const result = new Box();",
                false,
            ),
        ] {
            let raw = source.as_bytes();
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
                .unwrap();
            let tree = parser.parse(raw, None).unwrap();
            let root = tree.root_node();
            assert!(!root.has_error(), "{source}");
            let start = source.find("new Box").unwrap() + "new ".len();
            let callee = root.descendant_for_byte_range(start, start + 3).unwrap();
            let cancellation = Cancellation::new();
            assert_eq!(
                matches!(
                    CaptureCache::new(raw, 1_024, true)
                        .direct_constructor(callee, &cancellation)
                        .unwrap(),
                    Some(ConstructorBinding::Class)
                ),
                expected,
                "{source}"
            );
            assert!(
                CaptureCache::new(raw, 1_024, false)
                    .direct_constructor(callee, &cancellation)
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn direct_constructor_admits_only_a_completed_ordinary_module_function() {
        for (source, expected) in [
            ("export function Box() {} const result = new Box();", true),
            (
                "export default function Box() {} const result = new Box();",
                true,
            ),
            (
                "export async function Box() {} const result = new Box();",
                false,
            ),
            ("export function* Box() {} const result = new Box();", false),
            (
                "export {}; function example() { function Box() {} return new Box(); }",
                false,
            ),
            (
                "export function Box() {} Box = value; const result = new Box();",
                false,
            ),
            (
                "export function Box() {} function example(Box: any) { return new Box(); }",
                false,
            ),
            ("function Box() {} const result = new Box();", false),
            ("export function Box() {} const result = new Box;", false),
            ("const result = new Box(); export function Box() {}", false),
        ] {
            let raw = source.as_bytes();
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
                .unwrap();
            let tree = parser.parse(raw, None).unwrap();
            let root = tree.root_node();
            assert!(!root.has_error(), "{source}");
            let start = source.find("new Box").unwrap() + "new ".len();
            let callee = root.descendant_for_byte_range(start, start + 3).unwrap();
            let proof = CaptureCache::new(raw, 1_024, true)
                .direct_constructor(callee, &Cancellation::new())
                .unwrap();
            assert_eq!(
                matches!(proof, Some(ConstructorBinding::Function)),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    fn direct_constructor_requires_one_visible_unwritten_block_binding() {
        use ConstructorBinding::{BlockClass, BlockFunction};
        for (source, expected) in [
            (
                "export const run = () => { class Item {} return new Item() }",
                Some(BlockClass),
            ),
            (
                "export function run() { function Item() {} return new Item() }",
                Some(BlockFunction),
            ),
            (
                "export class Scope { run() { class Item<T> {} return new Item<string>() } }",
                Some(BlockClass),
            ),
            (
                "export const run = () => { class Item {} } ; new Item()",
                None,
            ),
            (
                "export const run = () => { new Item(); class Item {} }",
                None,
            ),
            (
                "export const run = () => { class Item {} Item = other; return new Item() }",
                None,
            ),
            (
                "export const run = () => { class Item {} return () => new Item() }",
                None,
            ),
            (
                "export const run = () => { class Item {} return ((Item: any) => new Item())(other) }",
                None,
            ),
            (
                "export const run = () => { async function Item() {} return new Item() }",
                None,
            ),
            (
                "export const run = () => { function* Item() {} return new Item() }",
                None,
            ),
        ] {
            let raw = source.as_bytes();
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
                .unwrap();
            let tree = parser.parse(raw, None).unwrap();
            let root = tree.root_node();
            assert!(!root.has_error(), "{source}");
            let start = source.find("new Item").unwrap() + 4;
            let callee = root.descendant_for_byte_range(start, start + 4).unwrap();
            assert_eq!(
                CaptureCache::new(raw, 1024, true)
                    .direct_constructor(callee, &Cancellation::new())
                    .unwrap(),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    fn complete_native_module_proof_obeys_capacity_and_typed_cancellation() {
        let source = b"export function target(){} export function caller(){target()}";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        let mut cursor = root.walk();
        let mut call = None;
        loop {
            let node = cursor.node();
            if node.kind() == "identifier"
                && node
                    .parent()
                    .is_some_and(|parent| parent.kind() == "call_expression")
            {
                call = Some(node);
                break;
            }
            if cursor.goto_first_child() {
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    break;
                }
            }
            if cursor.node() == root {
                break;
            }
        }
        let call = call.unwrap();
        let cancellation = Cancellation::new();
        let mut partial = CaptureCache::new(source, 1024, false);
        assert!(!partial.direct_call(call, &cancellation).unwrap());
        assert!(!partial.exhausted());
        let mut bounded = CaptureCache::new(source, 1, true);
        assert!(!bounded.direct_call(call, &cancellation).unwrap());
        assert!(bounded.exhausted());
        let mut admitted = CaptureCache::new(source, 1024, true);
        assert!(admitted.direct_call(call, &cancellation).unwrap());
        assert_eq!(
            admitted.caller(call, &cancellation).unwrap(),
            Caller::NamedFunction
        );
        assert!(!admitted.exhausted());
        assert!(cancellation.cancel(CancellationReason::ClientRequest));
        assert_eq!(
            admitted.direct_call(call, &cancellation),
            Err(AdapterError::Cancelled {
                reason: CancellationReason::ClientRequest
            })
        );
        assert_eq!(
            admitted.caller(call, &cancellation),
            Err(AdapterError::Cancelled {
                reason: CancellationReason::ClientRequest
            })
        );
    }

    #[test]
    fn native_caller_certificate_stops_at_callable_and_class_boundaries() {
        struct Case {
            source: &'static str,
            callers: &'static [Caller],
        }
        for case in [
            Case {
                source: "export function target(){} export function outer(){if(true){target()}}",
                callers: &[Caller::NamedFunction],
            },
            Case {
                source: "export function target(){} export function outer(){queue(()=>target()); function nested(){target()}}",
                callers: &[Caller::AnonymousFunction, Caller::NamedFunction],
            },
            Case {
                source: "export function target(){} export function outer(){queue(function local(){target()}); function nested(){target()}}",
                callers: &[Caller::Site, Caller::NamedFunction],
            },
            Case {
                source: "export function target(){} export function outer(){return class{[key]=target()}}",
                callers: &[Caller::Site],
            },
            Case {
                source: "export function target(){} export function outer(){return {invoke(){target()}}}",
                callers: &[Caller::Site],
            },
            Case {
                source: "export function target(){} export function* outer(){target()}",
                callers: &[Caller::NamedFunction],
            },
            Case {
                source: "export function target(){} const value=target();",
                callers: &[Caller::Site],
            },
            Case {
                source: "export function target(){} export function outer(value=target()){}",
                callers: &[Caller::Site],
            },
            Case {
                source: "export function target(){} export function outer(){return function local(){function nested(){target()}}}",
                callers: &[Caller::NamedFunction],
            },
        ] {
            let source = case.source.as_bytes();
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let root = tree.root_node();
            assert!(!root.has_error(), "{}", case.source);
            let cancellation = Cancellation::new();
            let mut cache = CaptureCache::new(source, 1024, true);
            let mut cursor = root.walk();
            let mut callers = Vec::new();
            loop {
                let node = cursor.node();
                if node.kind() == "identifier"
                    && source.get(node.byte_range()) == Some(b"target".as_slice())
                    && node.parent().is_some_and(|parent| {
                        parent.kind() == "call_expression"
                            && parent.child_by_field_name("function") == Some(node)
                    })
                {
                    assert!(cache.direct_call(node, &cancellation).unwrap());
                    callers.push(cache.caller(node, &cancellation).unwrap());
                }
                if cursor.goto_first_child() {
                    continue;
                }
                loop {
                    if cursor.goto_next_sibling() {
                        break;
                    }
                    if !cursor.goto_parent() {
                        break;
                    }
                }
                if cursor.node() == root {
                    break;
                }
            }
            assert_eq!(callers.as_slice(), case.callers, "{}", case.source);
        }
    }
}
