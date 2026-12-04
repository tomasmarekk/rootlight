//! Lexical visibility of local bindings that can shadow module imports.
//! Native scope ancestry and var-statement metadata distinguish function bodies
//! from parameter initializers and sibling blocks without guessing from names.

use super::*;

#[derive(Default)]
pub(in crate::project_semantics) struct LocalBindings {
    by_scope: BTreeMap<SourceSpan, BTreeMap<String, Vec<LocalBinding>>>,
    scope_spans: BTreeMap<SymbolId, SourceSpan>,
    parents: BTreeMap<SourceSpan, SourceSpan>,
}

pub(in crate::project_semantics) struct LocalBinding {
    pub(in crate::project_semantics) declaration: u64,
    pub(in crate::project_semantics) kind: EntityKind,
    pub(in crate::project_semantics) hoisted_var: bool,
    visible_in: Option<[SourceSpan; 2]>,
}

pub(in crate::project_semantics) fn is_binding_metadata(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && matches!(
            fact.syntax_kind().as_str(),
            "javascript.hoisted_binding.signature" | "typescript.hoisted_binding.signature"
        )
}

impl LocalBindings {
    /// Registers the file scope for modules whose source has no nested scopes.
    pub(in crate::project_semantics) fn register_module(
        &mut self,
        symbol: SymbolId,
        facts: &[SyntaxFact],
    ) {
        let mut roots = facts
            .iter()
            .filter(|fact| fact.kind() == SyntaxFactKind::Root && fact.parent().is_none());
        if let (Some(root), None) = (roots.next(), roots.next()) {
            self.scope_spans.insert(symbol, root.span());
        }
    }

    pub(in crate::project_semantics) fn register_scope(
        &mut self,
        fact: &SyntaxFact,
        symbol: SymbolId,
        facts: &BTreeMap<u64, &SyntaxFact>,
        cancellation: &Cancellation,
    ) -> Result<(), AdapterError> {
        self.scope_spans.insert(symbol, fact.span());
        let mut parent = fact.parent();
        let mut enclosing = None;
        let mut root = None;
        for _ in 0..facts.len() {
            cancellation.check()?;
            let Some(ancestor) = parent.and_then(|id| facts.get(&id).copied()) else {
                break;
            };
            if enclosing.is_none()
                && ancestor.kind() == SyntaxFactKind::Scope
                && ancestor.span() != fact.span()
            {
                enclosing = Some(ancestor.span());
            }
            root = Some(ancestor.span());
            parent = ancestor.parent();
        }
        if let Some(parent) = enclosing.or(root).filter(|parent| *parent != fact.span()) {
            self.parents.insert(fact.span(), parent);
        }
        Ok(())
    }

    /// Inserts the native binding and reports aliases requiring lexical lookup.
    /// Unrooted alias ancestry is withheld from both lexical and spelling-based admission.
    pub(in crate::project_semantics) fn insert(
        &mut self,
        draft: &DeclarationDraft,
        fact: &SyntaxFact,
        facts: &BTreeMap<u64, &SyntaxFact>,
        hoisted_bindings: &BTreeMap<u64, SourceSpan>,
        inference: Option<rootlight_adapter_sdk::TypeScriptInferBinding>,
        cancellation: &Cancellation,
    ) -> Result<bool, AdapterError> {
        let runtime_import = draft.kind == EntityKind::Import
            && matches!(
                fact.syntax_kind().as_str(),
                "typescript.import_binding.declaration" | "javascript.import_binding.declaration"
            );
        if matches!(
            draft.kind,
            EntityKind::Method
                | EntityKind::Field
                | EntityKind::Export
                | EntityKind::MarkupElement
                | EntityKind::MarkupAttribute
        ) || fact.syntax_kind().as_str() == "javascript.bound_constructor_function.declaration"
            || (fact.syntax_kind().as_str().contains("import_binding") && !runtime_import)
        {
            return Ok(false);
        }
        let mut parent = fact.parent();
        let mut scopes = Vec::new();
        let mut root = None;
        let type_alias = draft.kind == EntityKind::TypeAlias
            && fact.syntax_kind().as_str() == "typescript.type_alias.declaration";
        let mut rooted = false;
        let variable = fact
            .syntax_kind()
            .as_str()
            .ends_with(".variable.declaration");
        let mut hoisted =
            variable && hoisted_bindings.get(&fact.span().start_byte()) == Some(&fact.span());
        let mut binding_ancestry = variable;
        for _ in 0..facts.len() {
            cancellation.check()?;
            let Some(ancestor) = parent.and_then(|id| facts.get(&id).copied()) else {
                break;
            };
            if type_alias && !contains_span(ancestor.span(), fact.span()) {
                return Ok(true);
            }
            rooted = ancestor.kind() == SyntaxFactKind::Root && ancestor.parent().is_none();
            if binding_ancestry {
                hoisted |=
                    hoisted_bindings.get(&ancestor.span().start_byte()) == Some(&ancestor.span());
                binding_ancestry = ancestor.kind() != SyntaxFactKind::Scope;
            }
            if ancestor.kind() == SyntaxFactKind::Scope {
                // Named function and class expressions bind only inside their
                // own same-span scope; declarations bind in the surrounding block.
                if ancestor.span() != fact.span()
                    || ancestor.syntax_kind().as_str().ends_with(".lambda.scope")
                    || ancestor.syntax_kind().as_str() == "typescript.class_expression.scope"
                {
                    scopes.push(ancestor);
                }
            }
            root = Some(ancestor.span());
            parent = ancestor.parent();
        }
        if type_alias && (!rooted || parent.is_some()) {
            // Missing or cyclic ancestry cannot supply either a lexical binding or file-wide fallback.
            return Ok(true);
        }
        if runtime_import && (!rooted || parent.is_some()) {
            return Ok(false);
        }
        let scope = if fact.syntax_kind().as_str() == "typescript.infer_parameter.declaration" {
            inference.and_then(|binding| facts.get(&binding.scope()).map(|scope| scope.span()))
        } else if hoisted {
            let boundary = scopes.iter().position(|scope| is_var_scope(scope));
            if let Some(index) = boundary {
                // Body vars are not visible while parameter defaults execute.
                scopes
                    .get(..index)
                    .and_then(|inner| {
                        inner
                            .iter()
                            .rev()
                            .find(|scope| scope.syntax_kind().as_str().ends_with(".block.scope"))
                    })
                    .map(|scope| scope.span())
                    .or_else(|| scopes.get(index).map(|scope| scope.span()))
            } else {
                root
            }
        } else {
            scopes.first().map(|scope| scope.span()).or(root)
        };
        if let Some(scope) = scope {
            self.by_scope
                .entry(scope)
                .or_default()
                .entry(draft.name.clone())
                .or_default()
                .push(LocalBinding {
                    declaration: draft.local_id,
                    kind: draft.kind,
                    hoisted_var: hoisted && rooted && parent.is_none(),
                    visible_in: inference.map(|binding| [binding.consequence(), fact.span()]),
                });
        }
        Ok(type_alias && !scopes.is_empty())
    }

    pub(in crate::project_semantics) fn visible(
        &self,
        occurrence: &OccurrenceDraft,
        name: &str,
        include_runtime_imports: bool,
        cancellation: &Cancellation,
    ) -> Result<Vec<&LocalBinding>, AdapterError> {
        let mut scope = occurrence
            .enclosing
            .and_then(|symbol| self.scope_spans.get(&symbol).copied());
        for _ in 0..=self.parents.len() {
            cancellation.check()?;
            let Some(current) = scope else { break };
            let mut selected = Vec::new();
            for binding in self
                .by_scope
                .get(&current)
                .and_then(|names| names.get(name))
                .into_iter()
                .flatten()
            {
                cancellation.check()?;
                if binding.kind == EntityKind::Import && !include_runtime_imports {
                    continue;
                }
                if binding.visible_in.is_some_and(|regions| {
                    let span = occurrence.source.span();
                    // Infer binds in its own constraint, but not in a sibling
                    // infer's constraint or the rest of the extends operand.
                    !regions.into_iter().any(|visible| {
                        visible.file() == span.file()
                            && visible.start_byte() <= span.start_byte()
                            && visible.end_byte() >= span.end_byte()
                    })
                }) {
                    continue;
                }
                let namespace_position = occurrence.role == OccurrenceRole::TypeUse
                    && occurrence.qualifier.is_some()
                    || matches!(
                        occurrence.syntax_kind.as_str(),
                        "typescript.type_namespace_root.reference"
                            | "typescript.type_namespace_member.reference"
                    );
                // A qualified type root is a namespace lookup. A type parameter
                // or local class can shadow a type without shadowing that namespace.
                let admitted = if namespace_position {
                    matches!(
                        binding.kind,
                        EntityKind::Namespace | EntityKind::Module | EntityKind::Enum
                    )
                } else if occurrence.role == OccurrenceRole::TypeUse {
                    matches!(
                        binding.kind,
                        EntityKind::Class
                            | EntityKind::Enum
                            | EntityKind::Interface
                            | EntityKind::TypeAlias
                            | EntityKind::TypeParameter
                    )
                } else {
                    !matches!(
                        binding.kind,
                        EntityKind::Interface | EntityKind::TypeAlias | EntityKind::TypeParameter
                    )
                };
                if admitted {
                    selected.push(binding);
                }
            }
            if !selected.is_empty() {
                return Ok(selected);
            }
            scope = self.parents.get(&current).copied();
        }
        Ok(Vec::new())
    }
}

fn is_var_scope(fact: &SyntaxFact) -> bool {
    [
        ".function.scope",
        ".lambda.scope",
        ".method.scope",
        ".static_block.scope",
    ]
    .iter()
    .any(|suffix| fact.syntax_kind().as_str().ends_with(suffix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_adapter_sdk::SyntaxKindLabel;
    use rootlight_ids::{GenerationId, RepositoryId};

    #[test]
    fn type_alias_fallback_requires_rooted_ancestry_without_a_local_scope() {
        let file = FileId::from_bytes([1; 20]);
        let span = |start, end| SourceSpan::new(file, start, end).unwrap();
        let fact = |id, parent, kind, full, label| {
            SyntaxFact::new(
                id,
                parent,
                kind,
                full,
                0,
                SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let root = fact(1, None, SyntaxFactKind::Root, span(0, 100), "root");
        let alias = |parent| {
            fact(
                3,
                parent,
                SyntaxFactKind::Declaration,
                span(20, 60),
                "typescript.type_alias.declaration",
            )
        };
        let classify = |facts: &[SyntaxFact]| {
            let declaration = facts.iter().find(|fact| fact.local_id() == 3).unwrap();
            let draft = DeclarationDraft {
                local_id: 3,
                file,
                span: declaration.span(),
                name: "Local".to_owned(),
                header: String::new(),
                typescript_bases: vec![],
                python_bases: vec![],
                python_plain_class: false,
                signature: String::new(),
                identity_discriminator: None,
                kind: EntityKind::TypeAlias,
                visibility: EntityVisibility::Unknown,
                parent_declaration: None,
                formal_owner: None,
                scope_identity: None,
                jsx_written_site: false,
                declaring_type: None,
                arity: None,
                computed_method: None,
                quoted_interface_name: None,
                is_test: false,
                synthetic: false,
                rust_local: false,
                python_local: false,
                typescript_class_member: false,
                typescript_ambient_function: false,
                named_type_method_definition: None,
                typescript_type_alias_field: false,
                typescript_function_type_return_field: false,
                typescript_interface_field: false,
                typescript_class_field: false,
                typescript_alias_field: false,
                typescript_variable_field: false,
                typescript_function_return_field: false,
                typescript_parameter_field: false,
                typescript_lexical_type_alias: false,
                typescript_class_expression: false,
                source: SourceRef::new(
                    RepositoryId::from_bytes([1; 16]),
                    GenerationId::from_bytes([2; 20]),
                    declaration.span(),
                    content_hash(b"scope-input"),
                    None,
                ),
            };
            let by_id = facts
                .iter()
                .map(|fact| (fact.local_id(), fact))
                .collect::<BTreeMap<_, _>>();
            let mut bindings = LocalBindings::default();
            let lexical_only = bindings
                .insert(
                    &draft,
                    declaration,
                    &by_id,
                    &BTreeMap::new(),
                    None,
                    &Cancellation::new(),
                )
                .unwrap();
            (lexical_only, bindings.by_scope)
        };
        let (lexical_only, bindings) = classify(&[root.clone(), alias(Some(1))]);
        assert!(!lexical_only);
        assert_eq!(bindings[&root.span()]["Local"][0].declaration, 3);
        let generic = fact(
            2,
            Some(1),
            SyntaxFactKind::Scope,
            span(20, 60),
            "typescript.type_alias.scope",
        );
        let (lexical_only, bindings) = classify(&[root.clone(), generic, alias(Some(2))]);
        assert!(
            !lexical_only,
            "an alias's own generic Scope does not make it local"
        );
        assert_eq!(bindings[&root.span()]["Local"][0].declaration, 3);
        let block = fact(
            2,
            Some(1),
            SyntaxFactKind::Scope,
            span(0, 100),
            "typescript.block.scope",
        );
        let (lexical_only, bindings) = classify(&[root.clone(), block, alias(Some(2))]);
        assert!(
            lexical_only,
            "a full-file statement block still requires lexical lookup"
        );
        assert_eq!(bindings[&root.span()]["Local"][0].declaration, 3);
        let cyclic = fact(
            2,
            Some(2),
            SyntaxFactKind::Scope,
            span(0, 100),
            "typescript.block.scope",
        );
        let foreign = fact(
            1,
            None,
            SyntaxFactKind::Root,
            SourceSpan::new(FileId::from_bytes([9; 20]), 0, 100).unwrap(),
            "root",
        );
        let short = fact(1, None, SyntaxFactKind::Root, span(0, 30), "root");
        for facts in [
            vec![root, alias(Some(99))],
            vec![cyclic, alias(Some(2))],
            vec![alias(None)],
            vec![foreign, alias(Some(1))],
            vec![short, alias(Some(1))],
        ] {
            let (lexical_only, bindings) = classify(&facts);
            assert!(
                lexical_only,
                "incomplete native ancestry must exclude spelling fallback"
            );
            assert!(
                bindings.is_empty(),
                "incomplete ancestry must not create a lexical binding"
            );
        }
    }
}
