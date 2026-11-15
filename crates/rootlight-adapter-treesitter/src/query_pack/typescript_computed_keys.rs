//! Local computed keys require an explicit unique-symbol declaration and a complete raw census.
//! Rejected or nested binders still block proof; source-owned Fields do not depend on this proof.

use std::{borrow::Cow, collections::HashMap};

use rootlight_adapter_sdk::{AdapterError, SinkError, canonical_ecmascript_identifier};
use rootlight_cancel::Cancellation;
use tree_sitter::Node;

use super::{QueryCandidate, StructuralRole, ecmascript};

#[derive(Clone, Copy)]
struct Target<'tree> {
    declaration: Node<'tree>,
    annotation: Node<'tree>,
}

#[derive(Default)]
struct Binding<'tree> {
    count: usize,
    written: bool,
    target: Option<Target<'tree>>,
}

#[derive(Clone, Copy)]
struct Proof<'tree> {
    reference: Node<'tree>,
    target: Target<'tree>,
}

pub(super) struct CaptureCache<'source, 'tree> {
    source: &'source [u8],
    root: Node<'tree>,
    maximum: usize,
    complete: bool,
    initialized: bool,
    proofs: HashMap<usize, Proof<'tree>>,
}

impl<'source, 'tree> CaptureCache<'source, 'tree> {
    pub(super) fn new(
        source: &'source [u8],
        root: Node<'tree>,
        maximum: usize,
        complete: bool,
    ) -> Self {
        Self {
            source,
            root,
            maximum,
            complete,
            initialized: false,
            proofs: HashMap::new(),
        }
    }

    fn name(&self, node: Node<'_>) -> Option<Cow<'source, str>> {
        let text = std::str::from_utf8(self.source.get(node.byte_range())?).ok()?;
        canonical_ecmascript_identifier(text, text.len())
    }

    fn initialize(&mut self, cancellation: &Cancellation) -> Result<(), AdapterError> {
        self.initialized = true;
        cancellation.check()?;
        if !self.complete
            || self.root.kind() != "program"
            || self.root.has_error()
            || self.root.is_missing()
            || self.root.end_byte() != self.source.len()
        {
            return Ok(());
        }
        let Some(preamble) = self.source.get(..self.root.start_byte()) else {
            return Ok(());
        };
        let preamble = preamble.strip_prefix(b"\xef\xbb\xbf").unwrap_or(preamble);
        for chunk in preamble.chunks(256) {
            cancellation.check()?;
            if !chunk.iter().all(u8::is_ascii_whitespace) {
                return Ok(());
            }
        }
        let mut external_module = false;
        for (index, child) in self.root.named_children(&mut self.root.walk()).enumerate() {
            cancellation.check()?;
            if index >= self.maximum {
                return Ok(());
            }
            if matches!(child.kind(), "import_statement" | "export_statement") {
                external_module = true;
                break;
            }
        }
        if !external_module {
            return Ok(());
        }
        let mut bindings = HashMap::<Cow<'source, str>, Binding<'tree>>::new();
        let mut references = Vec::new();
        let mut cursor = self.root.walk();
        let mut visited = 0usize;
        loop {
            cancellation.check()?;
            if visited >= self.maximum {
                return Ok(());
            }
            visited += 1;
            let node = cursor.node();
            if matches!(
                node.kind(),
                "with_statement" | "internal_module" | "module" | "namespace_declaration"
            ) || (node.kind() == "ambient_declaration"
                && node
                    .named_children(&mut node.walk())
                    .any(|child| matches!(child.kind(), "statement_block" | "property_identifier")))
                || (node.kind() == "export_statement"
                    && node
                        .children(&mut node.walk())
                        .any(|child| child.kind() == "namespace"))
            {
                return Ok(());
            }
            if matches!(
                node.kind(),
                "identifier" | "type_identifier" | "shorthand_property_identifier_pattern"
            ) {
                let Some(name) = self.name(node) else {
                    return Ok(());
                };
                if name == "eval" {
                    return Ok(());
                }
                let binding = raw_binding(node, cancellation)?;
                let written = written_target(node, cancellation)?;
                if binding || written {
                    bindings
                        .try_reserve(1)
                        .map_err(|_| SinkError::AllocationFailed)?;
                    let row = bindings.entry(name).or_default();
                    if binding {
                        row.count = row
                            .count
                            .checked_add(1)
                            .ok_or(SinkError::AccountingOverflow)?;
                        if let Some(target) =
                            unique_symbol_target(node, self.root, self.source, cancellation)?
                        {
                            row.target = Some(target);
                        }
                    }
                    row.written |= written;
                } else if node.kind() == "identifier"
                    && ecmascript::type_shapes::computed_key_site(node, self.source, cancellation)?
                {
                    references
                        .try_reserve(1)
                        .map_err(|_| SinkError::AllocationFailed)?;
                    references.push((node, name));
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
                    // No proof is published until every raw binder and write was visited.
                    for (reference, name) in references {
                        cancellation.check()?;
                        let Some(target) = bindings
                            .get(name.as_ref())
                            .filter(|row| row.count == 1 && !row.written)
                            .and_then(|row| row.target)
                            .filter(|target| {
                                target.declaration.end_byte() <= reference.start_byte()
                            })
                        else {
                            continue;
                        };
                        self.proofs
                            .try_reserve(1)
                            .map_err(|_| SinkError::AllocationFailed)?;
                        self.proofs
                            .insert(reference.id(), Proof { reference, target });
                    }
                    return Ok(());
                }
            }
        }
    }

    pub(super) fn candidates(
        &mut self,
        node: Node<'tree>,
        role: StructuralRole,
        cancellation: &Cancellation,
    ) -> Result<Vec<QueryCandidate>, AdapterError> {
        if node.kind() != "computed_property_name" || role != StructuralRole::Definition {
            cancellation.check()?;
            return Ok(Vec::new());
        }
        if !self.initialized {
            self.initialize(cancellation)?;
        }
        cancellation.check()?;
        let mut result = Vec::new();
        let Some(proof) = node
            .named_child(0)
            .and_then(|reference| self.proofs.get(&reference.id()))
            .filter(|proof| proof.reference.parent() == Some(node))
        else {
            return Ok(result);
        };
        result
            .try_reserve_exact(4)
            .map_err(|_| SinkError::AllocationFailed)?;
        for (source, role, syntax) in [
            (
                proof.target.declaration,
                StructuralRole::Signature,
                "typescript.unique_symbol_const",
            ),
            (
                proof.target.annotation,
                StructuralRole::Signature,
                "typescript.unique_symbol_type",
            ),
            (
                proof.reference,
                StructuralRole::Reference,
                "typescript.computed_unique_symbol_key",
            ),
        ] {
            result.push(QueryCandidate {
                start: source.start_byte(),
                end: source.end_byte(),
                role,
                syntax,
                required: true,
                native_depth: super::native_depth(source, cancellation)?,
            });
        }
        result.push(QueryCandidate {
            start: proof.target.declaration.start_byte(),
            end: proof.reference.end_byte(),
            role: StructuralRole::Signature,
            syntax: "typescript.computed_unique_symbol_target",
            required: true,
            native_depth: 0,
        });
        Ok(result)
    }

    pub(super) fn refine(
        &mut self,
        node: Node<'tree>,
        role: StructuralRole,
        candidate: &mut QueryCandidate,
        cancellation: &Cancellation,
    ) -> Result<(), AdapterError> {
        if role != StructuralRole::Reference
            || node.kind() != "identifier"
            || !ecmascript::type_shapes::computed_key_site(node, self.source, cancellation)?
        {
            cancellation.check()?;
            return Ok(());
        }
        if !self.initialized {
            self.initialize(cancellation)?;
        }
        cancellation.check()?;
        if role == StructuralRole::Reference
            && self
                .proofs
                .get(&node.id())
                .is_some_and(|proof| proof.reference == node)
        {
            candidate.syntax = "typescript.computed_unique_symbol_key";
            candidate.required = true;
            candidate.native_depth = super::native_depth(node, cancellation)?;
        } else if candidate.syntax == "typescript.identifier" {
            // A written computed key needs binding evidence before any generic
            // same-spelling lookup can select a symbol from another file.
            candidate.syntax = "typescript.computed_source_key";
            candidate.required = true;
            candidate.native_depth = super::native_depth(node, cancellation)?;
        }
        Ok(())
    }
}

fn raw_binding(node: Node<'_>, cancellation: &Cancellation) -> Result<bool, AdapterError> {
    if ecmascript::binding_kind(node, cancellation)?.is_some() {
        return Ok(true);
    }
    let Some(parent) = node.parent() else {
        return Ok(false);
    };
    if parent.kind() == "infer_type" {
        for child in parent.named_children(&mut parent.walk()) {
            cancellation.check()?;
            if child.kind() != "comment" {
                return Ok(child == node);
            }
        }
        return Ok(false);
    }
    Ok(matches!(
        parent.kind(),
        "function_declaration"
            | "function_signature"
            | "generator_function_declaration"
            | "function_expression"
            | "generator_function"
            | "class_declaration"
            | "abstract_class_declaration"
            | "class"
            | "type_alias_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "type_parameter"
            | "mapped_type_clause"
    ) && parent.child_by_field_name("name") == Some(node))
}

fn unique_symbol_target<'tree>(
    name: Node<'tree>,
    root: Node<'tree>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<Target<'tree>>, AdapterError> {
    cancellation.check()?;
    if name.kind() != "identifier"
        || source
            .get(name.byte_range())
            .is_none_or(|raw| raw.contains(&b'\\'))
    {
        return Ok(None);
    }
    let Some(declaration) = name.parent().filter(|node| {
        node.kind() == "variable_declarator"
            && node.child_by_field_name("name") == Some(name)
            && node.child_by_field_name("value").is_none()
    }) else {
        return Ok(None);
    };
    let Some(lexical) = declaration.parent().filter(|node| {
        node.kind() == "lexical_declaration"
            && node
                .child_by_field_name("kind")
                .is_some_and(|kind| kind.kind() == "const")
    }) else {
        return Ok(None);
    };
    let mut count = 0usize;
    for child in lexical.named_children(&mut lexical.walk()) {
        cancellation.check()?;
        if child.kind() != "comment" {
            count += 1;
        }
    }
    if count != 1 {
        return Ok(None);
    }
    let Some(ambient) = lexical
        .parent()
        .filter(|node| node.kind() == "ambient_declaration")
    else {
        return Ok(None);
    };
    if ambient.parent() != Some(root)
        && !ambient.parent().is_some_and(|export| {
            export.kind() == "export_statement"
                && export.parent() == Some(root)
                && export.child_by_field_name("declaration") == Some(ambient)
        })
    {
        return Ok(None);
    }
    let Some(annotation) = declaration
        .child_by_field_name("type")
        .filter(|node| node.kind() == "type_annotation")
    else {
        return Ok(None);
    };
    let mut selected = None;
    for child in annotation.named_children(&mut annotation.walk()) {
        cancellation.check()?;
        if child.kind() == "comment" {
            continue;
        }
        if selected.replace(child).is_some() {
            return Ok(None);
        }
    }
    let Some(annotation) = selected.filter(|node| {
        node.kind() == "predefined_type"
            // The pinned grammar aliases both anonymous keyword children to
            // `unique symbol`; exact token slices distinguish the two parts.
            && node.child_count() == 2
            && node
                .child(0)
                .is_some_and(|child| !child.is_named() && child.kind() == "unique symbol"
                    && source.get(child.byte_range()) == Some(b"unique".as_slice()))
            && node
                .child(1)
                .is_some_and(|child| !child.is_named() && child.kind() == "unique symbol"
                    && source.get(child.byte_range()) == Some(b"symbol".as_slice()))
    }) else {
        return Ok(None);
    };
    Ok(Some(Target {
        declaration,
        annotation,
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
                    .is_some_and(|node| node.kind() == "delete") =>
            {
                parent.child_by_field_name("argument")
            }
            _ => None,
        };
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

    fn candidates(source: &str, maximum: usize, complete: bool) -> Vec<QueryCandidate> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut cache = CaptureCache::new(source.as_bytes(), tree.root_node(), maximum, complete);
        let mut cursor = tree.root_node().walk();
        let mut result = Vec::new();
        loop {
            result.extend(
                cache
                    .candidates(
                        cursor.node(),
                        StructuralRole::Definition,
                        &Cancellation::new(),
                    )
                    .unwrap(),
            );
            if cursor.goto_first_child() {
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    return result;
                }
            }
        }
    }

    #[test]
    fn local_computed_key_certificates_cover_exact_unique_symbol_parts() {
        let source = concat!(
            "export declare const marker: unique symbol;\n",
            "type First = Base & { [marker]?: true };\n",
            "type Second<T> = T extends { [marker]?: never } ? T : never;\n",
        );
        let facts = candidates(source, 16_384, true);
        let references: Vec<_> = facts
            .iter()
            .filter(|fact| fact.role == StructuralRole::Reference)
            .collect();
        assert_eq!(references.len(), 2);
        assert!(facts.iter().all(|fact| fact.required));
        for reference in references {
            assert_eq!(reference.syntax, "typescript.computed_unique_symbol_key");
            assert_eq!(&source[reference.start..reference.end], "marker");
        }
        for fact in facts
            .iter()
            .filter(|fact| fact.syntax == "typescript.unique_symbol_type")
        {
            assert_eq!(&source[fact.start..fact.end], "unique symbol");
        }
        for fact in facts
            .iter()
            .filter(|fact| fact.syntax == "typescript.unique_symbol_const")
        {
            assert_eq!(&source[fact.start..fact.end], "marker: unique symbol");
        }
        let links: Vec<_> = facts
            .iter()
            .filter(|fact| fact.syntax == "typescript.computed_unique_symbol_target")
            .collect();
        assert_eq!(links.len(), 2);
        assert!(
            links
                .iter()
                .all(|fact| fact.start == source.find("marker:").unwrap()
                    && &source[fact.end - "marker".len()..fact.end] == "marker")
        );
    }

    #[test]
    fn raw_shadows_and_unavailable_censuses_withhold_local_key_proof() {
        let original = "export declare const marker: unique symbol; type Written = Base & { [marker]?: true };";
        for shadow in [
            "{ let marker: unknown; }",
            "function hidden(marker: unknown) {}",
            "function hidden({ marker }: { marker: unknown }) {}",
            "class Rejected { method(marker: unknown) {} }",
            "function marker() {}",
            "class marker {}",
            "import { other as marker } from './peer';",
            "import type { marker } from './peer';",
            "marker = other;",
            "({ marker } = other);",
            "namespace N { const unrelated = 0; }",
            "declare global { interface Window {} }",
            "eval('marker');",
            "function broken(",
        ] {
            let source = format!("{original}\n{shadow}");
            assert!(candidates(&source, 16_384, true).is_empty(), "{shadow}");
        }
        for declaration in [
            "export declare let marker: unique symbol;",
            "export declare const marker: symbol;",
            "export const marker: unique symbol = Symbol();",
            "export const marker = Symbol();",
            r"export declare const m\u0061rker: unique symbol;",
            "import { marker } from './peer';",
        ] {
            let source = format!("{declaration} type Written = Base & {{ [marker]?: true }};");
            assert!(
                candidates(&source, 16_384, true).is_empty(),
                "{declaration}"
            );
        }
        assert!(candidates(original, 1, true).is_empty());
        assert!(candidates(original, 16_384, false).is_empty());
        assert!(
            candidates(
                "declare const marker: unique symbol; type Written = { [marker]: true };",
                16_384,
                true
            )
            .is_empty()
        );
        assert!(
            candidates(
                "type Written = { [marker]: true }; export declare const marker: unique symbol;",
                16_384,
                true
            )
            .is_empty()
        );
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let tree = parser.parse(original, None).unwrap();
        let start = original.find("[marker]").unwrap();
        let node = tree
            .root_node()
            .named_descendant_for_byte_range(start, start + "[marker]".len())
            .unwrap();
        let mut cache = CaptureCache::new(original.as_bytes(), tree.root_node(), 16_384, true);
        let cancellation = Cancellation::new();
        assert!(cancellation.cancel(CancellationReason::ClientRequest));
        assert!(matches!(
            cache.candidates(node, StructuralRole::Definition, &cancellation),
            Err(AdapterError::Cancelled {
                reason: CancellationReason::ClientRequest
            })
        ));
    }
}
